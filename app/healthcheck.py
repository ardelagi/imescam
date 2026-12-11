"""Docker healthcheck: the bot refreshes a heartbeat file while connected and the DB answers."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

MAX_AGE_SECONDS = 150


def main() -> int:
    temp_dir = Path(os.environ.get("TEMP_DIR", "/tmp/ime-anti-scam"))
    heartbeat = temp_dir / "heartbeat"
    try:
        age = time.time() - float(heartbeat.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        print("unhealthy: no heartbeat")
        return 1
    if age > MAX_AGE_SECONDS:
        print(f"unhealthy: heartbeat {age:.0f}s old")
        return 1
    print(f"healthy: heartbeat {age:.0f}s old")
    return 0


if __name__ == "__main__":
    sys.exit(main())
