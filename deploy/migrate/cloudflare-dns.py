#!/usr/bin/env python3
"""Show or change a Cloudflare A record, for the VisCon1 move (docs/migrate-vps.md). Runs anywhere with Python 3.

    export CF_API_TOKEN=...        # Cloudflare > My Profile > API Tokens > "Edit zone DNS", zone perrego.net only
    python3 cloudflare-dns.py show utilz.perrego.net
    python3 cloudflare-dns.py set  vc1.perrego.net   129.121.160.238 --proxied off --ttl 300   # creates it if missing
    python3 cloudflare-dns.py set  utilz.perrego.net 129.121.160.238                           # keeps proxied/TTL as they are
    python3 cloudflare-dns.py ttl  utilz.perrego.net 60                                        # lower the TTL ahead of the move

--ttl takes seconds (60 or more) or "auto". A proxied (orange cloud) record always uses Cloudflare's own TTL,
and changing its address takes effect at Cloudflare's edge within seconds.
Also prints any AAAA (IPv6) record for the name, which must move or go too.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"


def call(method: str, path: str, body: dict | None = None) -> dict:
    token = os.environ.get("CF_API_TOKEN", "").strip()
    if not token:
        sys.exit("Set CF_API_TOKEN first (a token with Zone > DNS > Edit on the zone).")
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            out = json.load(r)
    except urllib.error.HTTPError as e:
        out = json.load(e)
    if not out.get("success"):
        sys.exit(f"Cloudflare said: {out.get('errors')}")
    return out


def zone_for(name: str) -> tuple[str, str]:
    labels = name.rstrip(".").split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        res = call("GET", f"/zones?name={cand}")["result"]
        if res:
            return res[0]["id"], cand
    sys.exit(f"No Cloudflare zone this token can see contains {name}.")


def records(zid: str, name: str, rtype: str) -> list[dict]:
    return call("GET", f"/zones/{zid}/dns_records?type={rtype}&name={name}")["result"]


def describe(r: dict) -> str:
    ttl = "auto" if r["ttl"] == 1 else f"{r['ttl']}s"
    return f"{r['type']:4} {r['name']} -> {r['content']}  proxied={'on' if r['proxied'] else 'off'}  ttl={ttl}"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("show"); s.add_argument("name")
    s = sub.add_parser("set"); s.add_argument("name"); s.add_argument("ip")
    s.add_argument("--proxied", choices=["on", "off"]); s.add_argument("--ttl")
    s = sub.add_parser("ttl"); s.add_argument("name"); s.add_argument("ttl")
    a = p.parse_args()

    zid, zname = zone_for(a.name)
    current = records(zid, a.name, "A")
    for r in current + records(zid, a.name, "AAAA"):
        print("now:", describe(r))
    if not current:
        print(f"now: no A record for {a.name} in {zname}")

    ttl = getattr(a, "ttl", None)
    ttl_val = None if ttl is None else (1 if ttl == "auto" else max(60, int(ttl)))
    if a.cmd == "show":
        return
    if a.cmd == "ttl":
        if not current:
            sys.exit("Nothing to change.")
        for r in current:
            r2 = call("PATCH", f"/zones/{zid}/dns_records/{r['id']}", {"ttl": ttl_val})["result"]
            print("set:", describe(r2))
        return
    body: dict = {"type": "A", "name": a.name, "content": a.ip}
    if a.proxied:
        body["proxied"] = a.proxied == "on"
    if ttl_val is not None:
        body["ttl"] = ttl_val
    if len(current) > 1:
        sys.exit("More than one A record for this name; tidy them up in the dashboard first.")
    if current:
        r2 = call("PATCH", f"/zones/{zid}/dns_records/{current[0]['id']}", body)["result"]
    else:
        body.setdefault("proxied", False)
        body.setdefault("ttl", 300)
        r2 = call("POST", f"/zones/{zid}/dns_records", body)["result"]
    print("set:", describe(r2))


if __name__ == "__main__":
    main()
