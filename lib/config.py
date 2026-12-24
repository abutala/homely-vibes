#!/usr/bin/env python3
"""
OmegaConf-based configuration system for homely-vibes.

Replaces the old Constants.py pattern with hierarchical YAML configs:
- config/default.yaml: Safe defaults (checked into git)
- config/local.yaml: Secrets and overrides (gitignored)

Usage:
    from lib.config import get_config

    cfg = get_config()
    email = cfg.tesla.tesla_email
    tokens = cfg.pushover.tokens
"""

import os
import types
from dataclasses import dataclass, field, is_dataclass
from enum import StrEnum
from typing import Dict, get_origin, get_args

from omegaconf import OmegaConf


class NodeType(StrEnum):
    """Node type enumeration"""

    FOSCAM = "foscam"
    WINDOWS = "windows"
    GENERIC = "generic"
    MYLINK = "mylink"
    ARP = "arp"
    SSH = "ssh"
    DECO = "deco"


class OpMode(StrEnum):
    """Tesla Powerwall operation mode"""

    AUTONOMOUS = "autonomous"
    SELF_CONSUMPTION = "self_consumption"


@dataclass
class PathsConfig:
    """File paths and directories"""

    home: str
    logging_dir: str


@dataclass
class EmailConfig:
    """Email configuration"""

    from_addr: str
    to_addr: str
    gmail_username: str
    gmail_password: str


@dataclass
class TwilioConfig:
    """Twilio SMS configuration"""

    sid: str
    auth_token: str
    sms_from: str


@dataclass
class PushoverConfig:
    """Pushover notification configuration"""

    user: str
    delivery_group: str
    default_token: str
    tokens: Dict[str, str]


@dataclass
class NodeConfig:
    """Individual node configuration"""

    ip: str
    node_type: NodeType
    username: str | None = None
    password: str | None = None
    # API-authenticated nodes (e.g. Somfy myLink) use auth_token; port overrides default API port
    auth_token: str | None = None
    port: int | None = None
    # TCP-probed nodes connect to host (when set) instead of ip, e.g. a WAN port forward by DNS name
    host: str | None = None
    # Deco-probed nodes are found by this MAC on the Deco client list
    mac: str | None = None
    # Failed polls in a row before the heartbeat alerts; unset uses the monitor's default
    down_polls_for_alert: int | None = None

    def __post_init__(self) -> None:
        if self.down_polls_for_alert is not None and self.down_polls_for_alert < 1:
            raise ValueError(f"down_polls_for_alert must be 1 or more: {self.down_polls_for_alert}")


@dataclass
class FoscamConfig:
    """Foscam camera configuration"""

    username: str
    password: str
    foscam_dir: str
    purge_after_days: int


@dataclass
class WindowsConfig:
    """Windows node credentials"""

    username: str
    password: str


@dataclass
class NodeCheckConfig:
    """Node monitoring configuration"""

    foscam: FoscamConfig
    windows: WindowsConfig
    node_configs: Dict[str, NodeConfig]
    nodes: Dict[str, dict]


@dataclass
class WaterMonitorConfig:
    """Water monitoring and alerting thresholds"""

    max_zones: int
    max_new_files: int
    logrotate_per_day: int
    days_lookback: int
    start_from_epoch: int
    days_email_report: int
    min_drip_zone_alert_time: int
    min_drip_plot_time: int
    min_misc_zone_alert_time: int
    min_sprinkler_zone_alert_time: int
    alert_thresh: float
    pump_alert: int
    pump_toggles_count: int


@dataclass
class OpModeConfig:
    """Tesla Powerwall operation mode configuration"""

    time_start: int
    time_end: int
    pct_gradient_per_hr: int
    pct_thresh: int
    iff_higher: bool
    pct_min: int
    pct_min_trail_stop: int
    op_mode: OpMode
    reason: str
    always_notify: bool


@dataclass
class TeslaConfig:
    """Tesla Powerwall configuration"""

    powerwall_ip: str
    powerwall_email: str
    powerwall_password: str
    powerwall_sms_rcpt: str
    powerwall_poll_time: int
    tesla_email: str
    tesla_password: str
    tesla_token_file: str
    fleet_client_id: str
    fleet_client_secret: str
    fleet_redirect_uri: str
    fleet_public_key_domain: str
    fleet_region: str
    staleness_alert_after_min: int
    staleness_realert_hours: int
    decision_points: list[OpModeConfig]
    idle_alert_threshold_w: int = 50  # P1 when the night floor rises this much
    idle_report_weekday: int = 0  # weekly heartbeat day, 0 = Monday


@dataclass
class AugustConfig:
    """August Smart Locks configuration"""

    email: str
    password: str
    phone: str
    token_file: str
    # The title on the AugustUnlock screen, built in by its build_ipa.sh.
    screen_title: str = "Doors"


@dataclass
class RheemConfig:
    """Rheem EcoNet water heater configuration"""

    email: str
    password: str
    poll_seconds: int
    # Discrete tank levels: 0/33/66/100. Empty (<=empty) -> P2, low
    # (<=low) -> P1, clear at >= mid.
    empty_threshold: int
    low_threshold: int
    mid_threshold: int


@dataclass
class RingConfig:
    """Ring devices configuration"""

    username: str
    password: str
    token_file: str
    battery_threshold_pct: int


@dataclass
class RingBeamsConfig:
    """Ring Beams / Alarm sensor monitoring via Node sidecar"""

    token_file: str
    battery_threshold_pct: int
    sidecar_timeout_seconds: int
    offline_after_hours: int  # contact sensors poll every 12 h; 3 missed polls


@dataclass
class AlexaConfig:
    """Alexa routines client (AlexaRoutines/), signed in through alexa-cookie2"""

    token_file: str  # alexa-cookie2 result: localCookie, csrf, refresh data
    base_url: str  # Alexa web API host, e.g. https://alexa.amazon.com
    schedules: list[dict]  # schedule routines, as AlexaRoutines/schedules.py specs


@dataclass
class FoscamArmingConfig:
    """Foscam motion and night vision follow the Ring mode (FoscamArming/)"""

    ring_location_id: str  # the Ring location whose mode arms the Foscams
    night_vision_off: list[str]  # node_check names whose night vision stays off in every mode


@dataclass
class FrameAlbumsConfig:
    """The weekly album queue for the Frame TV (SamsungFrame/frame_album.py)"""

    root: str  # photo library: <root>/<year>/<month>/<album>
    data_dir: str  # where index.tsv and upcoming.md live
    picks_csv: str  # file written into an album folder: the pictures dedup kept
    min_pictures: int  # an album needs MORE than this many pictures in its folder
    min_on_tv: int  # fewer usable pictures than this: the album is skipped
    max_on_tv: int  # more usable pictures than this: the album plays in weekly parts
    labelled_album_min: int  # captioned files that make an album "labelled"; fewer are strays
    keep_ratio: float  # guess of usable/folder pictures for an album not measured yet
    top_k: int  # a new album lands at a random slot among the first top_k eligible rows
    home_region: str  # albums from here are less likely to sort early
    away_weight: float  # how much likelier an album from elsewhere is to sort early
    recency_half_life_years: float  # an album this much older is half as likely to sort early
    table_weeks: int  # weeks shown in upcoming.md


@dataclass
class SamsungFrameConfig:
    """Samsung Frame TV configuration"""

    ip: str
    mac: str
    wol_password: str
    smartthings_token: str
    smartthings_device_id: str
    port: int
    token_file: str
    default_matte: str
    supported_formats: list[str]
    max_image_size_mb: int
    min_size_mb: float
    min_images: int
    slideshow_delay_seconds: int
    albums: FrameAlbumsConfig


@dataclass
class RachioDeviceConfig:
    """One Rachio device.

    `type` selects the API surface: 'controller' for traditional Rachio
    Smart Sprinkler Controllers (api.rach.io/1/public/device/*), 'hose_timer'
    for Smart Hose Timer base stations (cloud-rest.rach.io/valve/*).
    `id` is the deviceId for controllers or the baseStationId for hose timers.
    """

    id: str
    label: str
    type: str  # "controller" | "hose_timer"


@dataclass
class RachioConfig:
    """Rachio irrigation system configuration.

    Single shared `api_key` works for both controller and hose-timer endpoints.
    Add one entry per physical device in `devices`.
    """

    api_key: str
    devices: list[RachioDeviceConfig]


@dataclass
class FlumeConfig:
    """Flume water monitoring configuration"""

    client_id: str
    client_secret: str
    user_email: str
    password: str


@dataclass
class AlertRuleConfig:
    """One usage alert rule"""

    name: str
    min_gpm: float
    duration_minutes: int  # window, and the repeat cadence while the rule holds
    max_cv: float | None  # max std/mean over the window; null skips the spread check
    trim_fraction: float  # share of lowest and of highest minutes dropped before the checks


@dataclass
class ZoneThresholdConfig:
    """Per-zone flow threshold for anomaly detection"""

    name: str
    avg_gpm: float


@dataclass
class ZoneAnomalyConfig:
    """Per-zone anomaly check for Rachio-sourced runs (controller + hose timer).

    Fires at zone end when measured flow exceeds the configured baseline:
      threshold = avg_gpm + max(absolute_gpm, percent_above/100 * avg_gpm)
    """

    threshold_mode: str  # "adaptive", "absolute", or "percent" (currently informational)
    absolute_gpm: float  # min deviation above average (GPM)
    percent_above: float  # min deviation above average (%)
    min_runtime_minutes: int  # zone must run this long before anomaly fires
    # device_label -> zone_key -> threshold.
    # For controllers, zone_key is the integer zone_number (as a string for YAML).
    # For hose timers, zone_key is the valve name (matches getValve.name).
    zone_thresholds: Dict[str, Dict[str, ZoneThresholdConfig]]


@dataclass
class FlumeOutageConfig:
    """Watchdog for Flume readings going silent (leak detection blind)."""

    stale_after_minutes: int  # P2 fires when no readings land for this long
    retrigger_minutes: int  # cadence for re-firing while still stale


@dataclass
class RachioOutageConfig:
    """Watchdog for Rachio polling going silent (zone/hose tracking blind).

    Controller and each hose-timer base station are watched independently via
    their last-successful-poll timestamps.
    """

    stale_after_minutes: int  # P1 fires when no successful poll for this long
    retrigger_minutes: int  # cadence for re-firing while still stale


@dataclass
class DeviceOfflineConfig:
    """Health check for Rachio hardware reporting offline.

    Covers the controller (device status OFFLINE) and hose-timer valves
    (reportedState.connected false — dead battery / BLE out of range).
    """

    debounce_minutes: int  # must be offline this long before P1 fires
    retrigger_minutes: int  # cadence for re-firing while still offline


@dataclass
class ValveBatteryConfig:
    """Health check for hose-timer valve batteries.

    Rachio exposes `batteryStatus` as an enum (GOOD / LOW / REPLACE /
    UNKNOWN) and no percentage anywhere, so this is a status alert with no
    threshold to tune -- only how often to repeat itself.
    """

    retrigger_minutes: int  # cadence for re-firing while the battery is low


@dataclass
class RachioFlumeAlertsConfig:
    """Usage alert configuration for RachioFlume.

    Independent alert paths share this block:
    - zone_anomaly: scoped to Rachio events (per-zone, at run end).
    - default_flow_rules: whole-house sustained-flow rules (Flume only);
      each waits until its own window is clear of irrigation.
    - flume_outage: P2 watchdog when Flume readings stop entirely.
    - rachio_outage: P1 watchdog when Rachio polling stops succeeding.
    - device_offline: P1 when a controller/valve reports offline.
    - valve_battery: P1 when a hose valve reports LOW / REPLACE.
    """

    enabled: bool
    irrigation_tail_minutes: int  # flow rules wait this long past the first idle poll
    clear_after_minutes: int  # a flow rule clears after failing this long in a row
    zone_anomaly: ZoneAnomalyConfig
    default_flow_rules: list[AlertRuleConfig]
    flume_outage: FlumeOutageConfig
    rachio_outage: RachioOutageConfig
    device_offline: DeviceOfflineConfig
    valve_battery: ValveBatteryConfig


@dataclass
class RachioFlumeConfig:
    """RachioFlume integration-level configuration"""

    alerts: RachioFlumeAlertsConfig
    # Ecowitt gateway MAC whose soil probes are read from the Ecowitt cloud API with
    # the collector; "" turns soil off. Both keys come from ecowitt.net User Profile.
    soil_gateway_mac: str = ""
    ecowitt_application_key: str = ""
    ecowitt_api_key: str = ""
    # Report label per soil channel; the cloud API returns no names, so a channel
    # left out here shows "Soil CH<n>".
    soil_channel_names: dict[int, str] = field(default_factory=dict)


@dataclass
class UplinkWatchdogConfig:
    """Deco watchdog: detect a sustained fault and reboot the mesh.

    Two symptoms feed one clock -- the WAN plane wedging while the switch
    plane keeps working, and the radios dying while the wired uplink stays
    healthy. Both are the same sick router, so both end in the same reboot.
    """

    enabled: bool
    deco_host: str
    deco_username: str
    deco_password: str
    probe_targets: list[str]
    outage_threshold_secs: int
    retry_interval_secs: int
    # 0 means unlimited. A cap stops a multi-day ISP outage from becoming an
    # all-night reboot loop; unlimited is safe while only the soft reboot runs.
    max_actions_per_day: int
    # Exercise the Deco credential on a healthy cycle. Only fires when the
    # client census is off -- with it on, every healthy cycle already logs in
    # and stamps the same clock. 0 disables.
    auth_check_interval_secs: int
    # Radio-plane check: reboot when the mesh reports fewer than this many
    # wireless clients. An unreadable census counts as zero (fail closed).
    # 0 disables; there is no safe default for someone else's house, so it
    # ships off until the floor is measured with `uplink_watchdog clients`.
    min_wireless_clients: int
    # --- Upstream modem (optional second lever) ---
    # Rebooted first, and only when the *internet* is down: on a radio fault
    # the uplink is by definition working. Empty host disables the stage. A
    # failure here is never fatal -- the Deco reboot follows regardless.
    modem_host: str
    modem_username: str
    modem_password: str
    state_file: str


@dataclass
class IotGatekeeperConfig:
    """Block unknown MACs on the Deco networks named in `enforce_interfaces`.

    Logs in with the uplink watchdog's Deco credential. The allowlist holds
    household MACs, so it lives only in the gitignored local.yaml.
    """

    enabled: bool
    allowed_macs: list[str]
    # Deco `interface` values ("main", "guest", "iot"). Strangers on an enforced
    # network are blocked; on a shadow network they are only pushed.
    enforce_interfaces: list[str]
    shadow_interfaces: list[str]
    # More strangers than this in one tick blocks none of them and alerts:
    # a mass block is far more likely a bad allowlist than an invasion.
    max_blocks_per_tick: int
    # More strangers than the cap refuse the tick only when they are also more
    # than this share of the live wireless clients: a broken allowlist, not intruders.
    max_unknown_share: float
    state_file: str
    # The Deco master's CPU or memory share at or over its limit for
    # `load_alert_ticks` readings in a row pushes a P1 once a day.
    cpu_alert: float
    mem_alert: float
    load_alert_ticks: int


@dataclass
class NewDevicesConfig:
    """Record every device that first joins any SSID; rides on the gatekeeper tick.

    Watched MACs are household data, so they are set only in local.yaml.
    """

    enabled: bool
    state_file: str
    ledger_file: str
    # Online/offline transitions per MAC, one JSON line each, from the same read.
    presence_file: str
    watch_macs: list[str]


@dataclass
class DecoLogConfig:
    """Copies of the Deco's own log, and the restart alert; both ride on the gatekeeper tick."""

    folder: str
    # Days to keep each copy; 0 turns the save off.
    keep_days: int
    # Needs a Linux host whose firewall logs blocked IGMP queries (ufw does).
    restart_alert: bool
    state_file: str


@dataclass
class NetworkCheckConfig:
    """Network bandwidth monitoring configuration"""

    min_dl_bw: int
    min_ul_bw: int
    uplink_watchdog: UplinkWatchdogConfig
    iot_gatekeeper: IotGatekeeperConfig
    new_devices: NewDevicesConfig
    deco_log: DecoLogConfig
    # Deco client labels, MAC -> label; household data, so set only in local.yaml.
    deco_names: dict[str, str] = field(default_factory=dict)
    # Copy of the Deco app's client-isolation list, which the local API cannot read.
    # The gatekeeper tick alerts when a client's reachability disagrees with it.
    isolated_macs: list[str] = field(default_factory=list)


@dataclass
class BrowserAlertConfig:
    """Browser activity monitoring configuration"""

    refresh_delay: int
    min_reporting_gap: int
    hr_start_monitoring: int
    hr_stop_monitoring: int
    hr_email: int
    blacklist: list[str]


@dataclass
class PersonalCalSyncConfig:
    """PersonalCalSync Google Apps Script configuration"""

    script_id: str


@dataclass
class VoiceNotesConfig:
    """VoiceNotes local STT via whisper.cpp configuration"""

    model_id: str
    hotkey: str
    notes_dir: str
    sample_rate: int
    channels: int
    vad_aggressiveness: int
    n_threads: int


@dataclass
class ProdControllerConfig:
    """Prod controller remote DB host configuration"""

    ssh_host: str
    db_path: str


@dataclass
class AppleNotesBackupConfig:
    """Apple Notes backup configuration.

    Exports every note via AppleScript into a dedicated *private* git repo
    (backup_repo_dir). Note content is PII — never point this at a public repo.
    Each run mirrors current Notes state into the repo and commits; git history
    is the recovery mechanism for accidentally-deleted notes.
    """

    backup_repo_dir: str  # dedicated private git repo (already `git init`-ed)
    git_remote: str  # remote name to push to; empty string skips push
    git_branch: str  # branch to commit/push
    osascript_timeout_seconds: int
    lock_file: str  # flock path shared by every run of the script
    lock_wait_seconds: int  # how long a run waits for another to finish


@dataclass
class SshTunnelConfig:
    """SSH server that forwards the saved connection's local port to the remote VNC port"""

    host: str  # FQDN or IP of the SSH server, e.g. a dynamic DNS name
    port: int = 22
    user: str | None = None  # default: ~/.ssh/config, then the login name
    remote_port: int = 5900  # VNC port, as seen from the SSH server
    local_port: int = 5901  # tunnel end on this Mac; 5900 is this Mac's own Screen Sharing


@dataclass
class ScreenShareAppConfig:
    """One launcher app for a saved Screen Sharing connection"""

    connection: str  # name in Screen Sharing's All Connections list, or its address
    name: str | None = None  # default "VNC <Host Name>"
    ssh_tunnel: SshTunnelConfig | None = None  # reach the connection's host through SSH
    fallback_app: str | None = None  # offered when the connection fails, e.g. "Splashtop Personal"


@dataclass
class ScreenShareConfig:
    """Screen Sharing launcher apps (ScreenShare/build_app.py)"""

    apps: list[ScreenShareAppConfig]


@dataclass
class Config:
    """Root configuration for homely-vibes"""

    paths: PathsConfig
    email: EmailConfig
    twilio: TwilioConfig
    pushover: PushoverConfig
    node_check: NodeCheckConfig
    water_monitor: WaterMonitorConfig
    tesla: TeslaConfig
    august: AugustConfig
    rheem: RheemConfig
    ring: RingConfig
    ring_beams: RingBeamsConfig
    foscam_arming: FoscamArmingConfig
    alexa: AlexaConfig
    samsung_frame: SamsungFrameConfig
    rachio: RachioConfig
    flume: FlumeConfig
    rachio_flume: RachioFlumeConfig
    network_check: NetworkCheckConfig
    browser_alert: BrowserAlertConfig
    personal_cal_sync: PersonalCalSyncConfig
    voice_notes: VoiceNotesConfig
    prod_controller: ProdControllerConfig
    apple_notes_backup: AppleNotesBackupConfig
    screen_share: ScreenShareConfig
    seconds_in_day: int


# Singleton configuration instance
_config: Config | None = None


def get_config() -> Config:
    """
    Get application configuration singleton.

    Loads from config/default.yaml with optional config/local.yaml overrides.
    Config is cached after first load.

    Returns:
        Config: Application configuration
    """
    global _config
    if _config is None:
        config_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../config"))

        # Load default config
        default_path = os.path.join(config_dir, "default.yaml")
        local_path = os.path.join(config_dir, "local.yaml")

        # Load default configuration
        cfg_omega = OmegaConf.load(default_path)

        # Merge with local config if it exists
        if os.path.exists(local_path):
            local_cfg = OmegaConf.load(local_path)
            cfg_omega = OmegaConf.merge(cfg_omega, local_cfg)

        # Convert OmegaConf to Config dataclass
        # We use to_container to get a dict, then instantiate the dataclass
        cfg_dict = OmegaConf.to_container(cfg_omega, resolve=True)

        # Create Config instance from dict
        # Note: We need to manually construct nested dataclasses
        _config = _dict_to_config(cfg_dict)
        _validate_shared_invariants(_config)

    return _config


def _validate_shared_invariants(cfg: Config) -> None:
    """Cross-section invariants the code relies on but YAML cannot express.

    RingSecurity and RingBeams both serialize on a POSIX flock derived from
    their own ``token_file``, and they share one Ring OAuth refresh token that
    rotates on every use. If the two paths ever diverge, each process locks a
    private sentinel, mutual exclusion disappears with no error, and the loser
    surfaces a spurious ``invalid_grant`` days later. Fail loudly at load time
    instead.
    """
    if cfg.ring.token_file != cfg.ring_beams.token_file:
        raise ValueError(
            "ring.token_file and ring_beams.token_file must name the same file: "
            "RingSecurity and RingBeams share one rotating Ring OAuth token and "
            "serialize on a lock derived from this path. Got "
            f"{cfg.ring.token_file!r} and {cfg.ring_beams.token_file!r}."
        )


def _dict_to_config(cfg_dict: dict) -> Config:  # type: ignore
    """
    Convert configuration dictionary to Config dataclass.

    Handles nested dataclass construction.
    """

    # Helper to convert nested dicts to dataclasses
    def build_nested(data: dict, cls: type) -> object:  # type: ignore
        """Recursively build nested dataclasses"""
        kwargs = {}
        for field_name, field_type in cls.__annotations__.items():
            if field_name not in data:
                continue

            value = data[field_name]

            # Check if it's a generic type like list[OpModeConfig]
            origin = get_origin(field_type)

            if origin is list:
                # Handle list[SomeDataclass]
                args = get_args(field_type)
                if args and is_dataclass(args[0]):
                    # Convert each dict in the list to the dataclass
                    item_class = args[0]
                    kwargs[field_name] = [build_nested(item, item_class) for item in value]
                else:
                    # Plain list (e.g., list[str])
                    kwargs[field_name] = value
            elif origin is dict:
                # Handle Dict[K, SomeDataclass] types
                args = get_args(field_type)
                if len(args) >= 2 and is_dataclass(args[1]):
                    value_class: type = args[1]  # type: ignore[assignment]
                    key_type = args[0]
                    converted = {}
                    for k, v in value.items():
                        # Convert key type (e.g., str "1" -> int 1)
                        ck = key_type(k) if key_type is not str and isinstance(k, str) else k
                        converted[ck] = build_nested(v, value_class)
                    kwargs[field_name] = converted
                else:
                    # Dict[K, primitive]: still convert a quoted key ("1" -> 1) to K
                    key_type = args[0] if args else str
                    kwargs[field_name] = {
                        (key_type(k) if key_type is not str and isinstance(k, str) else k): v
                        for k, v in value.items()
                    }
            elif is_dataclass(field_type):
                # Nested dataclass
                kwargs[field_name] = build_nested(value, field_type)
            elif (inner := _optional_dataclass(field_type)) is not None:
                kwargs[field_name] = None if value is None else build_nested(value, inner)
            elif isinstance(field_type, type) and issubclass(field_type, StrEnum):
                # StrEnum - convert string to enum
                kwargs[field_name] = field_type(value)
            else:
                # Primitive type
                kwargs[field_name] = value

        return cls(**kwargs)

    return build_nested(cfg_dict, Config)  # type: ignore


def _optional_dataclass(field_type: object) -> type | None:
    """The dataclass in `SomeDataclass | None`, else None."""
    if get_origin(field_type) is not types.UnionType:
        return None
    members = [a for a in get_args(field_type) if a is not type(None)]
    if len(members) == 1 and isinstance(members[0], type) and is_dataclass(members[0]):
        return members[0]
    return None


def reset_config() -> None:
    """Reset configuration singleton (useful for testing)"""
    global _config
    _config = None
