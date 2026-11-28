"""Messages exchanged between a poller and the server over the WebSocket.

Every message is a JSON object with a ``type``. The poller always opens the
connection (outbound HTTPS); the server only ever answers on that connection.

Server -> poller
    config        {"type": "config", "interval": 300, "devices": [...], "integrations": [...]}
                  Each SNMP device carries "oids": the custom OIDs in its scope,
                  [{"id": 3, "oid": "1.3.6...", "mode": "get"|"walk", "label_oid": null, "sys_object_id": "1.3.6.1.4.1.9"}].
                  The poller skips one whose sys_object_id prefix does not match the device's live sysObjectID.
    poll_now      {"type": "poll_now", "device_id": 12}
    speedtest_now {"type": "speedtest_now", "lane": "192.168.20.5" | null}
                  Run a speed test now on one lane (or every lane), whatever the schedule. Poller feature "speedtest".
                  The config's "speedtest" holds the schedule: {"enabled", "interval_h", "jitter_min", "server_ids",
                  "server_json", "lanes": [{"key", "source", "duration", "no_upload", "budget_bytes", "blocked"}]}.
    speedtest_detect {"type": "speedtest_detect", "req": "..."}
                  Look up the public address each interface reaches the internet from (Speed tests > Detect ISPs);
                  answered with speedtest_interfaces. Poller feature "st_ifaces".
    ack           {"type": "ack", "batch_id": "..."}
    ping          {"type": "ping"}
    snmp_test     {"type": "snmp_test", "req": "...", "device_id": 12, "oid": "1.3.6...", "mode": "get"|"walk", "label_oid": null}
                  Read one OID now; answered with snmp_test_result.
                  With "ip" and "snmp" (credentials) instead of a configured device, and "mode": "system", it reads
                  sysName, sysDescr, sysObjectID and sysUpTime: the "Add SNMP" Test button (poller feature "snmp_probe").
    tunnel_open   {"type": "tunnel_open", "sid": "...", "host": "10.0.0.1", "port": 22}
                  The poller opens a second outbound WebSocket to /api/poller/ws/tunnel/<sid> (same Bearer key),
                  connects to host:port, sends {"ok": true} or {"ok": false, "error": "..."} as a text frame,
                  then relays raw TCP bytes as binary frames both ways until either side closes.
    pve_term_open {"type": "pve_term_open", "sid": "...", "integration_id": 3, "node": "pve-01",
                   "vmtype": "lxc" | "qemu" | null, "vmid": 105, "cols": 120, "rows": 40}
                  Like tunnel_open, but the poller opens a Proxmox text console itself (see poller/pveterm.py) and
                  relays terminal bytes; text frames on the tunnel carry {"type": "resize", ...}.
    rpc           {"type": "rpc", "id": "...", "op": "integration_action", "integration_id": 3,
                   "action": "shutdown", "params": {"node": "pve-01", "type": "qemu", "vmid": 101}, "refresh": true}
                  Runs Integration.action(action, params) for an integration assigned to this poller. With
                  "refresh" the poller collects that integration again a few seconds later.
    rpc op status {"type": "rpc", "id": "...", "op": "status"}
                  Answered with {"version", "build", "devices", "integrations", "probes", "configured", ...}; sent after
                  a config to confirm it was applied (Pollers > Reload config). Poller feature "commands".
    rpc op update {"type": "rpc", "id": "...", "op": "update", "request": "u12-ab34cd"}
                  The poller writes the id to control/update.request for the host's update helper (feature
                  "self_update", only when control/helper.json exists). See linkwatch/server/poller_cmds.py.
    rpc op factory_reset {"type": "rpc", "id": "...", "op": "factory_reset"}
                  The poller deletes its key, spool and update state, answers ok, closes the connection and waits to
                  be enrolled again.

Poller -> server
    hello         {"type": "hello", "version": "0.1.0", "build": "sha-0123abcd4567", "hostname": "...", "features": ["mtr", "ssh", "pveterm", "rpc"],
                   "interfaces": [{"name": "eth0", "ipv4": "192.168.10.5", "up": true}]}
                  "interfaces": the host's interfaces a speed test lane could bind to (feature "st_ifaces").
    results       {"type": "results", "batch_id": "...", "items": [DeviceResult | IntegrationResult]}
    pong          {"type": "pong"}
    snmp_test_result {"type": "snmp_test_result", "req": "...", "rows": [{"index": "", "value": 42, "label": null}], "error": null}
    speedtest_interfaces {"type": "speedtest_interfaces", "req": "...", "interfaces": [{"name", "ipv4", "up", "public_ip"}]}
    rpc_result    {"type": "rpc_result", "id": "...", "ok": true, "result": {...}} or {"ok": false, "error": "..."}
    update_result {"type": "update_result", "id": "u12-ab34cd", "ok": true, "changed": true, "image": "...", "error": ""}
                  What the host's update helper wrote to control/update.result, sent once per connection.

A ``DeviceResult`` (kind "device") carries one SNMP/ICMP poll of one device:

    {"kind": "device", "device_id": 12, "ts": 1732590000.0, "ok": true, "error": null,
     "poll_ms": 640,
     "system": {"sys_descr": "...", "sys_object_id": "...", "sys_name": "...",
                "sys_location": "...", "uptime_s": 1234},
     "cpu": 12.0, "mem": 55.0,
     "ping": {"rtt_ms": 1.2, "loss_pct": 0.0},
     "ports": [{"ifindex": 1, "name": "Gi1/0/1", "alias": "", "speed_mbps": 1000,
                "oper": "up", "admin": "up", "in_octets": 0, "out_octets": 0,
                "in_errors": 0, "out_errors": 0, "in_discards": 0, "out_discards": 0}],
     "system_stats": [SensorRow], "disk_io": [SensorRow],
     "custom": [{"id": 3, "index": "", "value": 42, "label": null}]}

A ``SensorRow`` is ``{"key", "kind", "name", "unit", "value"}``, or for a counter ``{..., "counter": true, "raw": 123,
"bits": 32|64, "scale": 1}``: the server turns two raw readings into a per-second rate.

An ``IntegrationResult`` (kind "integration") carries one API collection run:

    {"kind": "integration", "integration_id": 3, "ts": ..., "ok": true, "error": null,
     "records": [Record, ...]}

A ``SpeedTestResult`` (kind "speedtest") carries one librespeed-cli run on one lane:

    {"kind": "speedtest", "ts": ..., "ok": true, "error": null, "skipped": false, "trigger": "schedule" | "manual",
     "lane": {"key": "default", "source": null}, "download_mbps": 512.3, "upload_mbps": 38.1, "ping_ms": 24.5,
     "jitter_ms": 3.1, "loss_pct": 0.0, "latency_from": "icmp" | "http", "public_ip": "203.0.113.7",
     "org": "AS14593 Space Exploration Technologies Corporation", "server": {"name": "...", "url": "..."},
     "bytes_sent": 41000000, "bytes_received": 380000000, "duration_s": 31.2}

A ``Record`` is the normalized shape every integration returns (see
``linkwatch.integrations.base.Record``).
"""

PROTOCOL_VERSION = 1
