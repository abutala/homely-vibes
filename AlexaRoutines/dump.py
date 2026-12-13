"""Save the raw Alexa routines and smart-home endpoints to a local folder, for design and backup.

Usage: uv run python AlexaRoutines/dump.py <out_dir>
"""

import json
import sys
from pathlib import Path

import requests

from AlexaRoutines.alexa_client import AlexaClient, AlexaSession
from lib.config import get_config


def main() -> int:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    cfg = get_config().alexa
    client = AlexaClient(
        AlexaSession.from_token_file(Path(cfg.token_file)), cfg.base_url, requests.Session()
    )
    for name, data in (
        ("routines", client.routines()),
        ("endpoints", client.endpoints()),
        ("groups", client.groups()),
    ):
        (out / f"{name}.json").write_text(json.dumps(data, indent=2))
        print(f"{name}: {len(data) if isinstance(data, list) else 'saved'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
