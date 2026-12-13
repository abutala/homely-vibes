"""Read and write Alexa routines through the Alexa web API, with an alexa-cookie2 session."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import requests

ROUTINES_VERSION = "3.0.264101"


@dataclass(frozen=True)
class AlexaSession:
    """Cookie and CSRF token from AlexaRoutines/login.cjs."""

    cookie: str
    csrf: str

    @classmethod
    def from_token_file(cls, path: Path) -> "AlexaSession":
        data = json.loads(path.read_text())
        return cls(cookie=data["localCookie"], csrf=data["csrf"])


class AlexaClient:
    """Thin client over the endpoints recorded in my-bin alexa_routines.md."""

    def __init__(self, session: AlexaSession, base_url: str, http: requests.Session) -> None:
        self._base = base_url.rstrip("/")
        self._http = http
        self._http.headers.update(
            {"Cookie": session.cookie, "csrf": session.csrf, "Accept": "application/json"}
        )

    def _get(self, path: str) -> Any:
        res = self._http.get(f"{self._base}{path}", timeout=30)
        res.raise_for_status()
        return res.json()

    def routines(self) -> list[dict]:
        return cast(list[dict], self._get("/api/behaviors/v2/automations?limit=200"))

    def groups(self) -> Any:
        return self._get("/api/phoenix/group")

    def endpoints(self) -> list[dict]:
        query = "query { endpoints { items { id friendlyName legacyAppliance { applianceId } } } }"
        res = self._http.post(f"{self._base}/nexus/v1/graphql", json={"query": query}, timeout=30)
        res.raise_for_status()
        return cast(list[dict], res.json()["data"]["endpoints"]["items"])

    def endpoints_with_entity_ids(self) -> list[dict]:
        query = "query { endpoints { items { friendlyName legacyAppliance { entityId } } } }"
        res = self._http.post(f"{self._base}/nexus/v1/graphql", json={"query": query}, timeout=30)
        res.raise_for_status()
        return cast(list[dict], res.json()["data"]["endpoints"]["items"])

    def write_routine(self, body: dict, automation_id: str | None) -> dict:
        headers = {"Routines-Version": ROUTINES_VERSION, "Content-Type": "application/json"}
        if automation_id is None:
            res = self._http.post(
                f"{self._base}/api/behaviors/automations", json=body, headers=headers, timeout=30
            )
        else:
            res = self._http.put(
                f"{self._base}/api/behaviors/automations/{automation_id}",
                json=body,
                headers=headers,
                timeout=30,
            )
        res.raise_for_status()
        return cast(dict, res.json())

    def delete_routine(self, automation_id: str) -> None:
        res = self._http.delete(
            f"{self._base}/api/behaviors/automations/{automation_id}", timeout=30
        )
        res.raise_for_status()
