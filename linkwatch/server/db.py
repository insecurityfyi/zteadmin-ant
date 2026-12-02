"""Engine, sessions and first-run seeding."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .models import AlertRule, Base, Setting

DEFAULT_RULES = [
    # key, name, description, severity, threshold, polls
    ("device_down", "Device down", "No ping and no SNMP or API answer, or the platform reports it offline", "crit", None, 2),
    ("device_warn", "Platform reports a problem", "An integration reports the object as alerting or degraded", "warn", None, 1),
    ("high_cpu", "High CPU", "CPU above the threshold (%)", "warn", 85, 3),
    ("high_mem", "High memory", "Memory above the threshold (%)", "warn", 90, 3),
    ("port_down", "Port down", "Port is admin up but operationally down (only ports marked 'alert if down')", "crit", None, 1),
    ("port_errors", "Port errors", "In or out errors per poll above the threshold", "warn", 100, 1),
    ("bandwidth", "High bandwidth", "Port utilization above the threshold (%)", "warn", 85, 2),
    ("sensor", "Sensor problem", "A health sensor reports warning or critical, or a temperature is above the threshold (°C)", "warn", 70, 2),
    ("storage_full", "Storage nearly full", "A disk or flash volume is fuller than the threshold (%)", "warn", 90, 1),
    ("integration_failed", "Integration failing", "An API integration could not sync", "warn", None, 1),
    ("poller_offline", "Poller offline", "A poller has not been heard from for three poll intervals", "crit", None, 1),
    ("poller_group_failover", "Poller group failover", "A member of a poller group is offline and the others are polling its devices", "warn", None, 1),
    ("path_loss", "Path loss", "Packet loss to a path probe's target above the threshold (%)", "warn", 20, 2),
    ("path_latency", "Path latency", "Average latency to a path probe's target above the threshold (ms)", "warn", 150, 3),
    ("wifi_low_rssi", "Wi-Fi weak signal", "A wireless client's signal is below the threshold (dBm) for the poll count. -67 dBm or better is good", "warn", -75, 3),
    ("wifi_retries", "Wi-Fi high retries", "A wireless client retries more than the threshold (%) of its frames for the poll count. Above 10-15% hurts", "warn", 15, 3),
    ("wifi_congestion", "Wi-Fi channel congested", "A radio's channel utilization is above the threshold (%) for the poll count. Above 50-60% is congested", "warn", 60, 3),
    ("starlink_obstruction", "Starlink obstructed", "The Starlink dish reports more of its view of the sky obstructed than the threshold (%) for the poll count", "warn", 2, 3),
    ("starlink_drops", "Starlink dropping packets", "Starlink ping drops over the last 15 minutes are above the threshold (%) for the poll count", "warn", 5, 2),
    ("starlink_latency", "Starlink latency high", "Starlink's average latency over the last 15 minutes is above the threshold (ms) for the poll count", "warn", 100, 3),
    ("path_change", "Path changed networks", "A path probe's route now crosses different networks (ASNs). Clears once it holds for the poll count", "info", None, 3),
]


def make_engine(url: str) -> Engine:
    kw: dict = {"future": True, "pool_pre_ping": True}
    if url.startswith("sqlite"):
        path = url.split("///", 1)[-1]
        if path and path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        kw["connect_args"] = {"check_same_thread": False}
        if path in ("", ":memory:"):
            from sqlalchemy.pool import StaticPool
            kw["poolclass"] = StaticPool
    engine = create_engine(url, **kw)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _fk(conn, _rec):  # enforce ON DELETE CASCADE in SQLite
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()
    return engine


class Database:
    def __init__(self, url: str):
        self.engine = make_engine(url)
        self.Session = sessionmaker(self.engine, expire_on_commit=False)

    def init(self) -> None:
        Base.metadata.create_all(self.engine)
        self.add_missing_columns()
        with self.session() as s:
            have = set(s.scalars(select(AlertRule.key)))
            for key, name, desc, sev, thr, polls in DEFAULT_RULES:
                if key not in have:
                    s.add(AlertRule(key=key, name=name, description=desc, severity=sev, threshold=thr, polls=polls))
        with self.session() as s:
            # older versions saved integration objects (Zscaler locations, tunnels, SSE sites...) as devices
            from .intobjects import reclassify
            reclassify(s)

    def add_missing_columns(self) -> None:
        """create_all() makes new tables but not new columns on old ones. Add nullable columns that are missing."""
        insp = inspect(self.engine)
        existing_tables = set(insp.get_table_names())
        with self.engine.begin() as conn:
            for table in Base.metadata.sorted_tables:
                if table.name not in existing_tables:
                    continue
                have = {c["name"] for c in insp.get_columns(table.name)}
                for col in table.columns:
                    if col.name in have or not col.nullable or col.primary_key:
                        continue
                    ddl = col.type.compile(dialect=self.engine.dialect)
                    conn.execute(text(f'ALTER TABLE {table.name} ADD COLUMN {col.name} {ddl}'))

    @contextmanager
    def session(self) -> Iterator[Session]:
        s = self.Session()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()


def get_setting(s: Session, key: str, default: str | None = None) -> str | None:
    row = s.get(Setting, key)
    return row.value if row else default


def set_setting(s: Session, key: str, value: str) -> None:
    row = s.get(Setting, key)
    if row:
        row.value = value
    else:
        s.add(Setting(key=key, value=value))
