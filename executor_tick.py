"""
Optional local executor tick loop for timed rollbacks and guarded self-healing processing.
"""

from __future__ import annotations

import os
import time

from app import current_status, privileged_executor


def main():
    interval = max(int(os.environ.get("DOKTRIN_EXECUTOR_TICK_SECONDS", "15")), 5)
    while True:
        current_status()
        privileged_executor.tick_timed_rollbacks("executor-daemon")
        time.sleep(interval)


if __name__ == "__main__":
    main()
