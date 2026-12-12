"""Read soil moisture probes from the Ecowitt cloud API (v3).

The gateway uploads to ecowitt.net; `GET /api/v3/device/real_time` returns its
latest upload. Soil probes (WH51, WH51L) appear as `soil_ch<n>.soilmoisture`,
each with its own upload time. The cloud, not the LAN, so the gateway can be
isolated from the LAN in the Deco app.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, List

import requests

from lib.logger import get_logger

logger = get_logger(__name__)

REAL_TIME_URL = "https://api.ecowitt.net/api/v3/device/real_time"


@dataclass(frozen=True)
class SoilReading:
    channel: int
    name: str  # always "": the cloud API returns no channel names
    moisture_pct: float
    read_at: datetime


def parse_soil(data: dict[str, Any]) -> List[SoilReading]:
    """Soil readings from a `real_time` payload's `data`. `read_at` is the upload
    time, so a gateway that stops uploading repeats one moment, not fresh rows."""
    readings: List[SoilReading] = []
    for key, value in sorted(data.items()):
        if not key.startswith("soil_ch"):
            continue
        try:
            moisture = value["soilmoisture"]
            readings.append(
                SoilReading(
                    channel=int(key.removeprefix("soil_ch")),
                    name="",
                    moisture_pct=float(moisture["value"]),
                    read_at=datetime.fromtimestamp(int(moisture["time"])),
                )
            )
        except (KeyError, TypeError, ValueError):
            logger.warning(f"Skipping unreadable Ecowitt soil entry {key}: {value}")
    return readings


class EcowittClient:
    """Cloud-API client for one Ecowitt gateway, by its MAC."""

    def __init__(
        self,
        mac: str,
        application_key: str,
        api_key: str,
        get: Callable[..., Any] = requests.get,
        timeout: float = 15,
    ) -> None:
        self.params = {
            "application_key": application_key,
            "api_key": api_key,
            "mac": mac.replace("-", ":").upper(),
            "call_back": "soil_ch1,soil_ch2,soil_ch3,soil_ch4,soil_ch5,soil_ch6,soil_ch7,soil_ch8",
        }
        self._get = get
        self.timeout = timeout

    def soil_readings(self) -> List[SoilReading]:
        response = self._get(REAL_TIME_URL, params=self.params, timeout=self.timeout)
        response.raise_for_status()
        body = response.json()
        if body.get("code") != 0:
            raise RuntimeError(f"Ecowitt API error {body.get('code')}: {body.get('msg')}")
        return parse_soil(body.get("data") or {})
