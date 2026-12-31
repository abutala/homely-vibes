#!/usr/bin/env python3
"""List metadata for photos and videos selected from Google Photos.

In Google Cloud, enable the Google Photos Picker API and create a Desktop OAuth
client ID. Then run:
    python -m PhotoMesh.google_photos_album --client-secrets ~/Downloads/client_secret.json

The Picker API requires you to select the album's items in Google Photos; it
does not support looking up an existing album by name or URL. It allows up to
2,000 selected items per session.
"""

from __future__ import annotations

import argparse
import csv
import math
import re
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

import requests
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow

from lib.secure_io import write_secret_atomic

API_ROOT = "https://photospicker.googleapis.com/v1"
SCOPES = ["https://www.googleapis.com/auth/photospicker.mediaitems.readonly"]
TOKEN_PATH = Path.home() / ".config" / "google-photos-picker" / "token.json"
DURATION_PATTERN = re.compile(r"^(?:\d+(?:\.\d*)?|\.\d+)s$")


class JsonResponse(Protocol):
    def json(self) -> Any: ...

    def raise_for_status(self) -> None: ...


class HttpSession(Protocol):
    def request(self, method: str, url: str, **kwargs: Any) -> JsonResponse: ...


def load_credentials(client_secrets: Path) -> Credentials:
    credentials: Credentials | None = None
    if TOKEN_PATH.exists():
        credentials = Credentials.from_authorized_user_file(str(TOKEN_PATH), SCOPES)

    if credentials and credentials.expired and credentials.refresh_token:
        credentials.refresh(Request())
    elif not credentials or not credentials.valid:
        flow = InstalledAppFlow.from_client_secrets_file(str(client_secrets), SCOPES)
        credentials = flow.run_local_server(port=0)

    if credentials.refresh_token:
        write_secret_atomic(TOKEN_PATH, credentials.to_json())
    return credentials


def parse_duration(value: object, default: str) -> float:
    duration = value if isinstance(value, str) else default
    if not DURATION_PATTERN.fullmatch(duration):
        raise ValueError(f"Unexpected Google Photos duration: {duration!r}")
    seconds = float(duration[:-1])
    if not math.isfinite(seconds):
        raise ValueError(f"Unexpected Google Photos duration: {duration!r}")
    return seconds


class PickerApi:
    def __init__(self, token: str, session: HttpSession | None = None) -> None:
        self._token = token
        self._session = session or requests.Session()

    def _send(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> JsonResponse:
        response = self._session.request(
            method,
            f"{API_ROOT}/{path}",
            headers={"Authorization": f"Bearer {self._token}"},
            params=params,
            json=body,
            timeout=30,
        )
        response.raise_for_status()
        return response

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = self._send(method, path, params=params, body=body).json()
        if not isinstance(payload, dict):
            raise RuntimeError("Google Photos returned an unexpected response.")
        return payload

    def create_session(self) -> dict[str, Any]:
        return self._request("POST", "sessions", body={})

    def get_session(self, session_id: str) -> dict[str, Any]:
        return self._request("GET", f"sessions/{quote(session_id, safe='')}")

    def wait_for_selection(self, session: dict[str, Any]) -> None:
        session_id = session.get("id")
        if not isinstance(session_id, str) or not session_id:
            raise RuntimeError("Google Photos did not return a picker session ID.")

        config = session.get("pollingConfig")
        if not isinstance(config, dict):
            config = {}
        timeout = parse_duration(config.get("timeoutIn"), "600s")
        interval = parse_duration(config.get("pollInterval"), "1s")
        if timeout <= 0 or interval <= 0:
            raise TimeoutError("Google Photos picker session expired before selection.")

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for Google Photos selection.")
            time.sleep(min(interval, remaining))
            session = self.get_session(session_id)
            if session.get("mediaItemsSet") is True:
                return

            config = session.get("pollingConfig")
            if isinstance(config, dict) and config.get("pollInterval") is not None:
                interval = parse_duration(config["pollInterval"], "1s")
                if interval <= 0:
                    raise RuntimeError("Google Photos returned a zero polling interval.")

    def list_media_items(self, session_id: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        params = {"sessionId": session_id, "pageSize": "100"}
        while True:
            page = self._request("GET", "mediaItems", params=params)
            media_items = page.get("mediaItems", [])
            if not isinstance(media_items, list) or not all(
                isinstance(item, dict) for item in media_items
            ):
                raise RuntimeError("Google Photos returned an invalid media item list.")
            items.extend(media_items)

            next_page_token = page.get("nextPageToken")
            if not next_page_token:
                return items
            if not isinstance(next_page_token, str):
                raise RuntimeError("Google Photos returned an invalid page token.")
            params["pageToken"] = next_page_token

    def delete_session(self, session_id: str) -> None:
        self._send("DELETE", f"sessions/{quote(session_id, safe='')}")


def print_media_items(items: list[dict[str, Any]]) -> None:
    writer = csv.writer(sys.stdout)
    writer.writerow(("created", "type", "filename", "mime_type"))
    for item in items:
        media_file = item.get("mediaFile")
        if not isinstance(media_file, dict):
            media_file = {}
        writer.writerow(
            (
                item.get("createTime", ""),
                item.get("type", ""),
                media_file.get("filename", ""),
                media_file.get("mimeType", ""),
            )
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "List items you select from Google Photos. Open the album in the Picker "
            "and select its photos/videos; album URL/name lookup is not supported."
        )
    )
    parser.add_argument(
        "--client-secrets",
        type=Path,
        required=True,
        help="Google OAuth Desktop client JSON file",
    )
    args = parser.parse_args()

    if not args.client_secrets.is_file():
        parser.error(f"OAuth client file not found: {args.client_secrets}")

    credentials = load_credentials(args.client_secrets)
    if not credentials.token:
        raise RuntimeError("Google OAuth completed without an access token.")
    api = PickerApi(credentials.token)
    session = api.create_session()
    session_id = session.get("id")
    picker_uri = session.get("pickerUri")
    if not isinstance(session_id, str) or not isinstance(picker_uri, str):
        raise RuntimeError("Google Photos did not return a valid picker session.")

    print(
        "Open this Google Photos picker, select the album's items, then finish selection:",
        file=sys.stderr,
    )
    print(picker_uri, file=sys.stderr)
    webbrowser.open(picker_uri)

    api.wait_for_selection(session)
    items = api.list_media_items(session_id)
    api.delete_session(session_id)
    print_media_items(items)
    print(f"Listed {len(items)} selected items.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
