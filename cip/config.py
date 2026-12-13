"""Runtime configuration. All secrets come from environment variables only."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import timedelta, timezone
from pathlib import Path

# Korea has no DST, so a fixed +09:00 offset is exact and avoids a tzdata
# dependency on Windows runners.
KST = timezone(timedelta(hours=9), "KST")

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    db_path: Path = field(default_factory=lambda: Path(os.environ.get("CIP_DB_PATH", ROOT / "data" / "cip.db")))
    raw_dir: Path = field(default_factory=lambda: Path(os.environ.get("CIP_RAW_DIR", ROOT / "data" / "raw")))
    export_dir: Path = field(default_factory=lambda: Path(os.environ.get("CIP_EXPORT_DIR", ROOT / "data" / "export")))
    # Data bundle consumed by the static web UI (generated; not committed).
    site_dir: Path = field(default_factory=lambda: Path(os.environ.get("CIP_SITE_DIR", ROOT / "web" / "public" / "data")))
    nvd_api_key: str | None = field(default_factory=lambda: os.environ.get("NVD_API_KEY") or None)
    user_agent: str = field(default_factory=lambda: os.environ.get(
        "CIP_USER_AGENT", "CIP-Collector/0.1 (+public cyber threat intelligence; non-commercial)"))
    # How many days of raw EPSS daily files to keep on disk.
    raw_retention_days: int = field(default_factory=lambda: int(os.environ.get("CIP_RAW_RETENTION_DAYS", "7")))
    # Rolling Critical window (Watchlist A).
    critical_window_days: int = 30
    critical_threshold: float = 9.0


def load() -> Settings:
    return Settings()
