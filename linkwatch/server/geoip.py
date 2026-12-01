"""Where a path hop is: city and coordinates for an address, for the geographic view of the path map.

Two sources, used in this order:

1. **A city database on the server** (MaxMind DB format, ``.mmdb``): the free DB-IP "IP to City Lite" file, which
   Administration can download (and refresh monthly) with one button, or any GeoLite2/GeoIP2 City or DB-IP file an
   admin uploads. Lookups are local and instant; nothing leaves the server.
2. **An online lookup** (RIPEstat's ``maxmind-geo-lite`` data call, the same service that already names each hop's
   network), cached in the database for 30 days. Off with one checkbox; used only for addresses the file doesn't have.

Private and CGNAT addresses have no location of their own: the path map places them with the poller (located from
the public address it connects from) or with the public hop before them.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import shutil
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .db import get_setting, set_setting
from .models import GeoInfo, utcnow
from .paths import special

try:                                   # optional: without it only the online lookup is used
    import maxminddb
except ImportError:                    # pragma: no cover
    maxminddb = None

log = logging.getLogger("linkwatch.geoip")

FILE_NAME = "city.mmdb"
INFO_SETTING = "geoip_file"            # {"source": "dbip"|"upload", "name": ..., "built": epoch, "saved": epoch, "type": ...}
ONLINE_SETTING = "geoip_online"        # "on" (default) | "off"
AUTO_SETTING = "geoip_auto"            # "on" (default) | "off": refresh a downloaded DB-IP file every month
RIPESTAT = "https://stat.ripe.net/data/maxmind-geo-lite/data.json"
DBIP_URL = "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz"
GEO_TTL = timedelta(days=30)
GEO_MISS_TTL = timedelta(days=1)
MAX_BYTES = 600 * 1024 * 1024          # unpacked; the DB-IP city lite file is about 130 MB
_backoff_until = 0.0
_reader: dict[str, Any] = {"path": None, "mtime": None, "db": None}
_lock = threading.Lock()


# ------------------------------------------------------------------ the file
def directory(config) -> Path:
    if getattr(config, "geoip_dir", ""):
        return Path(config.geoip_dir)
    url = config.database_url
    if url.startswith("sqlite:///") and url.split("///", 1)[1] not in ("", ":memory:"):
        return Path(url.split("///", 1)[1]).parent / "geoip"
    return Path("./data/geoip")


def file_path(config) -> Path:
    return directory(config) / FILE_NAME


def _open(path: Path):
    """The reader for the file, reopened when the file changes. None when there's no usable file."""
    if maxminddb is None:
        return None
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    with _lock:
        if _reader["path"] != str(path) or _reader["mtime"] != mtime:
            old = _reader["db"]
            try:
                _reader["db"] = maxminddb.open_database(str(path))
            except (OSError, ValueError, maxminddb.InvalidDatabaseError) as exc:
                log.warning("Geo-IP database %s can't be read: %s", path, exc)
                _reader["db"] = None
            _reader["path"], _reader["mtime"] = str(path), mtime
            if old is not None:
                try:
                    old.close()
                except Exception:     # noqa: BLE001 - closing an old reader must never break a lookup
                    pass
        return _reader["db"]


def _name(rec: dict | None) -> str | None:
    names = (rec or {}).get("names") or {}
    return names.get("en") or next(iter(names.values()), None)


def from_record(rec: dict | None) -> dict[str, Any] | None:
    """A GeoIP2/GeoLite2/DB-IP City record -> {city, region, country, lat, lon}. None without coordinates."""
    if not isinstance(rec, dict):
        return None
    loc = rec.get("location") or {}
    lat, lon = loc.get("latitude"), loc.get("longitude")
    if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
        return None
    subs = rec.get("subdivisions") or []
    return {"city": _name(rec.get("city")), "region": _name(subs[0]) if subs else None,
            "country": ((rec.get("country") or rec.get("registered_country") or {}).get("iso_code") or None),
            "lat": round(float(lat), 4), "lon": round(float(lon), 4)}


def file_status(s: Session, config) -> dict[str, Any]:
    """What the Administration card shows about the city database."""
    path = file_path(config)
    info: dict[str, Any] = {}
    try:
        info = json.loads(get_setting(s, INFO_SETTING, "") or "{}")
    except ValueError:
        pass
    out = {"path": str(path), "present": path.exists(), "supported": maxminddb is not None, "info": info,
           "online": online_enabled(s), "auto": get_setting(s, AUTO_SETTING, "on") != "off", "readable": False}
    if out["present"]:
        out["size"] = path.stat().st_size
        db = _open(path)
        if db is not None:
            md = db.metadata()
            out.update(readable=True, type=md.database_type, built=md.build_epoch, built_on=_day(md.build_epoch))
    if info.get("saved"):
        out["saved_on"] = _day(info["saved"])
    return out


def _day(epoch) -> str:
    try:
        return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%d %b %Y")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def online_enabled(s: Session) -> bool:
    return get_setting(s, ONLINE_SETTING, "on") != "off"


def _install(src: Path, config, s: Session, source: str, name: str) -> dict[str, Any]:
    """Check ``src`` is a City database (unpacking .gz first), then move it into place. Raises ValueError if not."""
    dest = file_path(config)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(src, "rb") as f:
        packed = f.read(2) == b"\x1f\x8b"
    plain = src
    if packed:
        fd, tmp = tempfile.mkstemp(dir=dest.parent, suffix=".mmdb")
        os.close(fd)
        plain = Path(tmp)
        try:
            with gzip.open(src, "rb") as gz, open(plain, "wb") as out:
                copied = 0
                while chunk := gz.read(1 << 20):
                    copied += len(chunk)
                    if copied > MAX_BYTES:
                        raise ValueError("The unpacked file is too large to be a city database.")
                    out.write(chunk)
        except (OSError, EOFError) as exc:
            plain.unlink(missing_ok=True)
            raise ValueError(f"Could not unpack the file ({exc}).") from exc
        except ValueError:
            plain.unlink(missing_ok=True)
            raise
    if maxminddb is None:
        raise ValueError("The maxminddb Python package is missing from this server image.")
    try:
        db = maxminddb.open_database(str(plain))
        md = db.metadata()
        sample = db.get("8.8.8.8")
        db.close()
    except (OSError, ValueError, maxminddb.InvalidDatabaseError) as exc:
        if plain != src:
            plain.unlink(missing_ok=True)
        raise ValueError("That isn't a MaxMind DB (.mmdb) file.") from exc
    if "city" not in md.database_type.lower() and from_record(sample) is None:
        if plain != src:
            plain.unlink(missing_ok=True)
        raise ValueError(f"That is a {md.database_type} database; the map needs a City database (with coordinates).")
    staged = dest.with_suffix(".new")
    shutil.move(str(plain), staged)
    os.replace(staged, dest)
    info = {"source": source, "name": name[:120], "type": md.database_type, "built": md.build_epoch, "saved": int(time.time())}
    set_setting(s, INFO_SETTING, json.dumps(info))
    return info


def install_upload(s: Session, config, fileobj, filename: str) -> dict[str, Any]:
    """Save an uploaded .mmdb or .mmdb.gz as the city database."""
    d = directory(config)
    d.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".upload")
    try:
        with os.fdopen(fd, "wb") as out:
            copied = 0
            while chunk := fileobj.read(1 << 20):
                copied += len(chunk)
                if copied > MAX_BYTES:
                    raise ValueError("The file is too large to be a city database.")
                out.write(chunk)
        if not copied:
            raise ValueError("The file is empty.")
        return _install(Path(tmp), config, s, "upload", filename or "uploaded file")
    finally:
        Path(tmp).unlink(missing_ok=True)


def download_dbip(s: Session, config, client: httpx.Client | None = None) -> dict[str, Any]:
    """Fetch this month's DB-IP City Lite file (or last month's, early in a month) and install it."""
    d = directory(config)
    d.mkdir(parents=True, exist_ok=True)
    today = utcnow()
    months = [today.strftime("%Y-%m"), (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")]
    own = client is None
    client = client or httpx.Client(timeout=httpx.Timeout(30.0, read=120.0), follow_redirects=True)
    last = None
    try:
        for month in months:
            url = DBIP_URL.format(month=month)
            fd, tmp = tempfile.mkstemp(dir=d, suffix=".gz")
            try:
                with os.fdopen(fd, "wb") as out, client.stream("GET", url) as r:
                    if r.status_code == 404:
                        last = f"{url} isn't published yet"
                        continue
                    r.raise_for_status()
                    got = 0
                    for chunk in r.iter_bytes(1 << 20):
                        got += len(chunk)
                        if got > MAX_BYTES:
                            raise ValueError("The download is larger than expected.")
                        out.write(chunk)
                return _install(Path(tmp), config, s, "dbip", f"DB-IP City Lite {month}")
            finally:
                Path(tmp).unlink(missing_ok=True)
    finally:
        if own:
            client.close()
    raise ValueError(last or "DB-IP has no file to download right now.")


def remove_file(s: Session, config) -> None:
    file_path(config).unlink(missing_ok=True)
    set_setting(s, INFO_SETTING, "{}")


def refresh_job(app_state) -> None:
    """Background: refresh a downloaded DB-IP file once it's a month old (DB-IP publishes monthly)."""
    with app_state.db.session() as s:
        try:
            info = json.loads(get_setting(s, INFO_SETTING, "") or "{}")
        except ValueError:
            info = {}
        if info.get("source") != "dbip" or get_setting(s, AUTO_SETTING, "on") == "off":
            return
        if time.time() - (info.get("saved") or 0) < 32 * 86400 or not file_path(app_state.config).exists():
            return
        try:
            download_dbip(s, app_state.config)
            log.info("Geo-IP database refreshed from DB-IP")
        except (httpx.HTTPError, ValueError, OSError) as exc:
            log.warning("Geo-IP database refresh failed: %s", exc)
            info["saved"] = int(time.time()) - 31 * 86400      # try again tomorrow
            set_setting(s, INFO_SETTING, json.dumps(info))


# ------------------------------------------------------------------ lookups
def fetch_online(ip: str, timeout: float = 4.0) -> dict[str, Any] | None:
    """City and coordinates for an address from RIPEstat (MaxMind GeoLite data). Raises httpx errors when offline."""
    r = httpx.get(RIPESTAT, params={"resource": ip, "sourceapp": "linkwatch"}, timeout=timeout)
    r.raise_for_status()
    best = None
    for res in (r.json().get("data") or {}).get("located_resources") or []:
        for loc in res.get("locations") or []:
            if not isinstance(loc.get("latitude"), (int, float)) or not isinstance(loc.get("longitude"), (int, float)):
                continue
            if best is None or (loc.get("covered_percentage") or 0) > (best.get("covered_percentage") or 0):
                best = loc
    if best is None:
        return None
    return {"city": best.get("city") or None, "region": None, "country": (best.get("country") or None),
            "lat": round(float(best["latitude"]), 4), "lon": round(float(best["longitude"]), 4)}


def locate(s: Session, config, ips: list[str], budget: int = 16) -> dict[str, dict[str, Any]]:
    """{ip: {city, region, country, lat, lon, src}} for the public addresses that can be placed."""
    global _backoff_until
    want = sorted({ip for ip in ips if ip and special(ip) is None})
    out: dict[str, dict[str, Any]] = {}
    if not want:
        return out
    db = _open(file_path(config))
    if db is not None:
        for ip in want:
            try:
                hit = from_record(db.get(ip))
            except ValueError:
                hit = None
            if hit:
                out[ip] = dict(hit, src="file")
    rest = [ip for ip in want if ip not in out]
    if not rest:
        return out
    have = {g.ip: g for g in s.scalars(select(GeoInfo).where(GeoInfo.ip.in_(rest)))}
    online = online_enabled(s)
    now = utcnow()
    for ip in rest:
        row = have.get(ip)
        fresh = row is not None and now - row.fetched_at < (GEO_TTL if row.lat is not None else GEO_MISS_TTL)
        if not fresh and online and budget > 0 and time.monotonic() >= _backoff_until:
            budget -= 1
            try:
                hit = fetch_online(ip)
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                log.info("Geo lookup for %s failed (%s); trying again in 10 minutes", ip, exc.__class__.__name__)
                _backoff_until = time.monotonic() + 600
                hit = False
            if hit is not False:
                if row is None:
                    row = GeoInfo(ip=ip)
                    s.add(row)
                    have[ip] = row
                hit = hit or {}
                row.city, row.region, row.country = (hit.get("city") or "")[:120] or None, None, (hit.get("country") or "")[:2] or None
                row.lat, row.lon, row.fetched_at = hit.get("lat"), hit.get("lon"), now
        if row is not None and row.lat is not None and row.lon is not None:
            out[ip] = {"city": row.city, "region": row.region, "country": row.country, "lat": row.lat, "lon": row.lon,
                       "src": "online"}
    s.flush()
    return out


def prune(s: Session) -> None:
    s.execute(delete(GeoInfo).where(GeoInfo.fetched_at < utcnow() - timedelta(days=90)))
