from __future__ import annotations

from typing import Any

import pytest

from PhotoMesh.google_photos_album import PickerApi, parse_duration


class FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    def json(self) -> dict[str, Any]:
        return self._payload

    def raise_for_status(self) -> None:
        return


class PagedSession:
    def __init__(self) -> None:
        self.page_tokens: list[str | None] = []

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        assert method == "GET"
        assert url.endswith("/mediaItems")
        params = kwargs["params"]
        page_token = params.get("pageToken")
        self.page_tokens.append(page_token)
        if page_token is None:
            return FakeResponse({"mediaItems": [{"id": "first"}], "nextPageToken": "next"})
        return FakeResponse({"mediaItems": [{"id": "second"}]})


def test_list_media_items_follows_all_pages() -> None:
    session = PagedSession()
    api = PickerApi("token", session)

    items = api.list_media_items("session")

    assert items == [{"id": "first"}, {"id": "second"}]
    assert session.page_tokens == [None, "next"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [("2s", 2.0), ("0.25s", 0.25), (None, 5.0)],
)
def test_parse_duration(value: object, expected: float) -> None:
    assert parse_duration(value, "5s") == expected


def test_parse_duration_rejects_unexpected_format() -> None:
    with pytest.raises(ValueError, match="Unexpected Google Photos duration"):
        parse_duration("five seconds", "5s")
