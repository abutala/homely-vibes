"""Soil moisture from the Ecowitt cloud API: parsed, stored each poll, summarized weekly.

DATA is the shape `device/real_time` returned on 2026-12-12 (time and MAC replaced) for two soil probes
(trimmed to the soil keys plus one other).
"""

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
import requests

from RachioFlume import report_format as rf
from RachioFlume.collector import WaterTrackingCollector
from RachioFlume.data_storage import WaterTrackingDB
from RachioFlume.ecowitt_client import REAL_TIME_URL, EcowittClient, SoilReading, parse_soil
from RachioFlume.flume_client import FlumeClient
from RachioFlume.rachio_client import RachioClient
from RachioFlume.reporter import (
    ReportSummary,
    SoilStats,
    WaterUsageReport,
    WeeklyReporter,
    soil_stats,
)

NOW = datetime(2026, 11, 7, 18)
UPLOADED = 1762560000


def _soil(pct: str, at: int = UPLOADED) -> dict[str, Any]:
    return {
        "soilmoisture": {"time": str(at), "unit": "%", "value": pct},
        "ad": {"time": str(at), "unit": "", "value": "322"},
    }


DATA: dict[str, Any] = {
    "indoor": {"humidity": {"time": str(UPLOADED), "unit": "%", "value": "58"}},
    "soil_ch2": _soil("40"),
    "soil_ch1": _soil("70"),
}


class FakeResponse:
    def __init__(self, payload: dict[str, Any], status: int = 200) -> None:
        self.payload = payload
        self.status = status

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise requests.HTTPError(f"{self.status}")

    def json(self) -> dict[str, Any]:
        return self.payload


class TestParse:
    def test_reads_each_channel_at_its_upload_time(self) -> None:
        at = datetime.fromtimestamp(UPLOADED)
        assert parse_soil(DATA) == [
            SoilReading(channel=1, name="", moisture_pct=70.0, read_at=at),
            SoilReading(channel=2, name="", moisture_pct=40.0, read_at=at),
        ]

    def test_no_soil_sensors_is_empty(self) -> None:
        assert parse_soil({"indoor": DATA["indoor"]}) == []

    def test_skips_a_channel_with_no_value(self) -> None:
        data = {"soil_ch1": {"soilmoisture": {"time": "1", "value": "--"}}, "soil_ch2": _soil("40")}
        assert [r.channel for r in parse_soil(data)] == [2]


class TestClient:
    def test_calls_real_time_with_keys_and_colon_mac(self) -> None:
        seen: list[tuple[str, dict[str, str]]] = []

        def get(url: str, params: dict[str, str], timeout: float) -> FakeResponse:
            seen.append((url, params))
            return FakeResponse({"code": 0, "msg": "success", "data": DATA})

        readings = EcowittClient("aa-bb-cc-dd-ee-ff", "app", "api", get=get).soil_readings()
        url, params = seen[0]
        assert url == REAL_TIME_URL
        assert (params["mac"], params["application_key"], params["api_key"]) == (
            "AA:BB:CC:DD:EE:FF",
            "app",
            "api",
        )
        assert len(readings) == 2

    def test_http_error_raises(self) -> None:
        client = EcowittClient(
            "m", "a", "b", get=lambda url, params, timeout: FakeResponse({}, 500)
        )
        with pytest.raises(requests.HTTPError):
            client.soil_readings()

    def test_api_error_code_raises(self) -> None:
        bad = FakeResponse({"code": 40010, "msg": "Illegal Application_Key Parameter"})
        client = EcowittClient("m", "a", "b", get=lambda url, params, timeout: bad)
        with pytest.raises(RuntimeError, match="40010"):
            client.soil_readings()


def _reading(channel: int, pct: float, hours_ago: float, name: str = "") -> SoilReading:
    return SoilReading(channel, name, pct, NOW - timedelta(hours=hours_ago))


class TestStats:
    def test_latest_low_high_per_channel(self) -> None:
        period = [
            _reading(1, 70, 48),
            _reading(1, 85, 24),
            _reading(1, 80, 1, name="Bed 4in"),
            _reading(2, 60, 2),
        ]
        last = [_reading(2, 60, 2), _reading(1, 80, 1, name="Bed 4in")]
        assert soil_stats(period, last, {}) == [
            SoilStats(1, "Bed 4in", 80.0, 70.0, 85.0, NOW - timedelta(hours=1)),
            SoilStats(2, "Soil CH2", 60.0, 60.0, 60.0, NOW - timedelta(hours=2)),
        ]

    def test_channel_silent_all_period_keeps_its_row(self) -> None:
        last = [_reading(1, 75, 24 * 10)]
        assert soil_stats([], last, {}) == [
            SoilStats(1, "Soil CH1", 75.0, None, None, NOW - timedelta(days=10))
        ]

    def test_none_is_empty(self) -> None:
        assert soil_stats([], [], {}) == []

    def test_configured_name_beats_gateway_name_and_default(self) -> None:
        last = [_reading(1, 80, 1, name="from app"), _reading(2, 60, 1), _reading(3, 50, 1)]
        names = {1: "Fig 4in", 2: "Fig 12in"}
        assert [s.label for s in soil_stats([], last, names)] == ["Fig 4in", "Fig 12in", "Soil CH3"]


@pytest.fixture
def db(tmp_path: Path) -> WaterTrackingDB:
    return WaterTrackingDB(str(tmp_path / "water.db"))


class TestStorage:
    def test_round_trip_within_period(self, db: WaterTrackingDB) -> None:
        db.save_soil_readings([_reading(1, 70, 24 * 8), _reading(1, 80, 1)])
        rows = db.get_soil_readings(NOW - timedelta(days=7), NOW)
        assert rows == [_reading(1, 80, 1)]

    def test_same_moment_twice_is_one_row(self, db: WaterTrackingDB) -> None:
        db.save_soil_readings([_reading(1, 80, 1)])
        db.save_soil_readings([_reading(1, 81, 1)])
        assert [r.moisture_pct for r in db.get_soil_readings(NOW - timedelta(days=1), NOW)] == [
            81.0
        ]

    def test_last_reading_per_channel_has_no_lower_bound(self, db: WaterTrackingDB) -> None:
        db.save_soil_readings(
            [_reading(1, 70, 24 * 30), _reading(1, 72, 24 * 20), _reading(2, 50, 1)]
        )
        assert db.get_last_soil_readings(NOW) == [_reading(1, 72, 24 * 20), _reading(2, 50, 1)]

    def _report(self, db: WaterTrackingDB, host: str = "AA:BB:CC:DD:EE:FF") -> WaterUsageReport:
        return WeeklyReporter(str(db.db_path)).generate_period_report_with_dates(
            NOW - timedelta(days=7),
            NOW,
            zone_thresholds={},
            schedule_zones={},
            soil_gateway_mac=host,
            soil_channel_names={2: "Fig 12in"},
        )

    def test_weekly_report_carries_soil(self, db: WaterTrackingDB) -> None:
        db.save_soil_readings([_reading(1, 70, 30), _reading(1, 80, 1)])
        report = self._report(db)
        assert [(s.channel, s.latest_pct, s.min_pct) for s in report.soil] == [(1, 80.0, 70.0)]
        assert report.soil_expected

    def test_weekly_report_uses_configured_names(self, db: WaterTrackingDB) -> None:
        db.save_soil_readings([_reading(1, 70, 1), _reading(2, 40, 1)])
        assert [s.label for s in self._report(db).soil] == ["Soil CH1", "Fig 12in"]

    def test_probe_silent_all_week_is_a_problem(self, db: WaterTrackingDB) -> None:
        db.save_soil_readings([_reading(1, 70, 24 * 10), _reading(2, 60, 1)])
        found = rf.problems(self._report(db))
        assert [(p.zone, p.detail) for p in found] == [("Soil CH1", "no soil reading since 10/28")]

    def test_gateway_set_but_never_read_is_a_problem(self, db: WaterTrackingDB) -> None:
        found = rf.problems(self._report(db))
        assert [(p.zone, p.detail) for p in found] == [
            ("Soil", "no readings from the soil gateway")
        ]

    def test_no_gateway_no_soil_problem(self, db: WaterTrackingDB) -> None:
        assert rf.problems(self._report(db, host="")) == []

    def test_gateway_unset_drops_old_probes(self, db: WaterTrackingDB) -> None:
        db.save_soil_readings([_reading(1, 70, 24 * 10)])
        report = self._report(db, host="")
        assert report.soil == []
        assert rf.problems(report) == []


class FakeEcowitt:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    def soil_readings(self) -> list[SoilReading]:
        if self.fail:
            raise requests.ConnectionError("Ecowitt cloud down")
        return parse_soil(DATA)


class TestCollector:
    def _collector(self, tmp_path: Path, soil: FakeEcowitt) -> WaterTrackingCollector:
        return WaterTrackingCollector(
            str(tmp_path / "water.db"),
            rachio_client=cast(RachioClient, object()),
            flume_client=cast(FlumeClient, object()),
            soil_client=cast(EcowittClient, soil),
        )

    @staticmethod
    def _stored(collector: WaterTrackingCollector) -> list[SoilReading]:
        return collector.db.get_soil_readings(datetime(2000, 1, 1), datetime(2100, 1, 1))

    @pytest.mark.asyncio
    async def test_saves_each_poll(self, tmp_path: Path) -> None:
        collector = self._collector(tmp_path, FakeEcowitt())
        await collector.collect_soil_data()
        assert [r.channel for r in self._stored(collector)] == [1, 2]

    @pytest.mark.asyncio
    async def test_gateway_down_saves_nothing_and_does_not_raise(self, tmp_path: Path) -> None:
        collector = self._collector(tmp_path, FakeEcowitt(fail=True))
        await collector.collect_soil_data()
        assert self._stored(collector) == []


def _report_with(soil: list[SoilStats], expected: bool = True) -> WaterUsageReport:
    return WaterUsageReport(
        report_generated=NOW,
        period_start=NOW - timedelta(days=7),
        period_end=NOW,
        summary=ReportSummary(0, 0.0, 0.0, 0),
        zones=[],
        soil=soil,
        soil_expected=expected,
    )


class TestFormat:
    FRESH = SoilStats(1, "Bed 4in", 80.0, 70.0, 85.0, NOW - timedelta(hours=1))
    STALE = SoilStats(2, "Bed 12in", 60.0, 55.0, 62.0, NOW - timedelta(days=2))

    def test_text_shows_now_and_range(self) -> None:
        text = rf.format_text(_report_with([self.FRESH]))
        assert "Soil moisture" in text
        assert "Bed 4in: 80% now, range 70–85%" in text

    def test_html_shows_soil_lines(self) -> None:
        html = rf.format_html(_report_with([self.FRESH]))
        assert "Bed 4in: 80% now, range 70–85%" in html

    def test_silent_all_period_line(self) -> None:
        old = SoilStats(3, "Bed 8in", 75.0, None, None, NOW - timedelta(days=10))
        text = rf.format_text(_report_with([old]))
        assert "Bed 8in: no reading this period (last 75% on 10/28)" in text

    def test_silent_sensor_is_a_problem(self) -> None:
        found = rf.problems(_report_with([self.FRESH, self.STALE]))
        assert [(p.zone, p.detail) for p in found] == [("Bed 12in", "no soil reading since 11/05")]

    def test_no_gateway_no_section(self) -> None:
        report = _report_with([], expected=False)
        assert "Soil" not in rf.format_text(report)
        assert "Soil" not in rf.format_html(report)
        assert rf.problems(report) == []
