# fwctl — Firewalla Policy API

A lightweight Go tool and HTTP API for reading and managing Firewalla firewall policies. It reads directly from the local Redis database that Firewalla uses, so it runs on the Firewalla box itself (or anywhere with Redis access to it).

## Requirements

- Go 1.22+ (to build)
- Access to the Firewalla Redis instance (default: `localhost:6379`)

## Build

```bash
go build -o fwctl .
```

Copy the binary to your Firewalla box, or build it there directly.

## Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `FWCTL_REDIS` | `localhost:6379` | Redis address |
| `--listen` (serve only) | `:8080` | HTTP listen address |

All commands accept `--redis <addr>` to override the Redis address.

---

## CLI Usage

### Start the API server

```bash
fwctl serve
fwctl serve --listen :8080 --redis localhost:6379
```

### List policies

```bash
fwctl list
fwctl list --paused          # only paused rules
fwctl list --active          # only active rules
fwctl list --action block    # filter by action (block|allow|qos)
fwctl list --type category   # filter by type (category|mac|ip|dns)
fwctl list --app youtube     # filter by app name (case-insensitive)
```

Example output:

```
3     active    block      category      youtube   block youtube [category] → device Kids iPad [active] | hits 167 | last hit Jun 27 12:57
45    PAUSED    block      category                block games [category] → group Teens [PAUSED] | hits 1336 | last hit Jun 28 16:38
```

### Get a single policy

```bash
fwctl get 19
```

Shows full details including resolved device names and group names when available.

### Pause / resume policies

Changes are written to Redis and FireMain is notified via the `TO.FireMain` pub/sub channel with a `PolicyEnforcement` event.

```bash
fwctl pause 45
fwctl pause 45 46 47        # multiple PIDs

fwctl resume 45
fwctl resume 45 46
```

### List tags / groups

Shows device groups and network profiles referenced by policies:

```bash
fwctl tags
```

Example output:

```
tag:18                                    Teens
tag:20                                    Kids
intf:c1eb6eae-7658-4dc8-bdd4-f565a688f119 Guest Network
```

### Version

```bash
fwctl version
```

---

## HTTP API

Start the server first with `fwctl serve`, then call the endpoints below.

Base URL examples assume the server is reachable at `http://firewalla:8080`.

### Health check

```bash
curl http://firewalla:8080/api/v1/health
```

```json
{"status":"ok"}
```

### List policies

```bash
curl http://firewalla:8080/api/v1/policies | jq
```

Query parameters:

| Parameter | Example | Description |
|-----------|---------|-------------|
| `paused` | `true` / `false` | Filter by paused state |
| `action` | `block` | Filter by action |
| `type` | `category` | Filter by rule type |
| `app` | `youtube` | Filter by app name (partial match) |

```bash
curl "http://firewalla:8080/api/v1/policies?action=block&app=youtube" | jq
curl "http://firewalla:8080/api/v1/policies?paused=true" | jq
```

Response shape:

```json
{
  "count": 28,
  "policies": [
    {
      "pid": "19",
      "action": "block",
      "type": "category",
      "target": "TLX-fw-tiktok",
      "app_name": "tiktok",
      "tag": "[\"tag:18\"]",
      "tag_groups": [
        {"ref": "tag:18", "name": "Teens"}
      ],
      "hit_count": 17381,
      "last_hit_ts": 1782692413.42,
      "summary": "block tiktok [category] → group Teens [active] | hits 17381 | last hit Jun 28 18:20"
    }
  ]
}
```

Policies scoped to a single device include resolved device info:

```json
{
  "pid": "3",
  "scope": "[\"04:E4:B6:AC:59:38\"]",
  "scope_devices": [
    {"mac": "04:E4:B6:AC:59:38", "name": "Kids iPad", "ip": "192.168.1.42"}
  ],
  "summary": "block youtube [category] → device Kids iPad [active] | hits 167 | last hit Jun 27 12:57"
}
```

### Get a single policy

```bash
curl http://firewalla:8080/api/v1/policies/19 | jq
```

### Pause / resume / toggle

```bash
curl -X POST http://firewalla:8080/api/v1/policies/45/pause
curl -X POST http://firewalla:8080/api/v1/policies/45/resume
curl -X POST http://firewalla:8080/api/v1/policies/45/toggle
```

Response:

```json
{
  "ok": true,
  "message": "policy 45 paused",
  "policy": { "...": "..." }
}
```

### List tags / groups

```bash
curl http://firewalla:8080/api/v1/tags | jq
```

---

## Policy fields

| Field | Description |
|-------|-------------|
| `pid` | Policy ID |
| `action` | `block`, `allow`, `qos`, `address`, etc. |
| `type` | `category`, `mac`, `dns`, `intranet`, etc. |
| `target` | Rule target (app category ID, MAC, domain, etc.) |
| `app_name` | Human-readable app name when available |
| `scope` | JSON array of device MACs the rule applies to |
| `scope_devices` | Resolved device names and IPs from Redis |
| `tag` | JSON array of group/interface refs (e.g. `tag:18`) |
| `tag_groups` | Resolved group names |
| `paused` / `disabled` | Whether the rule is currently disabled |
| `hit_count` / `last_hit_ts` | Traffic hit statistics |
| `summary` | One-line human-readable description |

Device names are resolved from `host:mac:{MAC}` in Redis using the same priority order as Firewalla (user-assigned name, then cloud/detect/bonjour/dhcp names). Group names are resolved from `tag:{id}` or `intf:{uuid}` keys.

---

## Notes

**DAP rules are hidden from lists.** Device Access Portal internal rules (`purpose: dap` or `dap_*` targets) are automatically excluded from `list` and `GET /api/v1/policies`. They can still be fetched directly by PID if needed.

**Pause/resume is live.** Changes write to the `policy:{pid}` Redis hash and publish a `PolicyEnforcement` event to `TO.FireMain`, which tells FireMain to actually remove or apply iptables/dnsmasq rules. No restart required in normal operation.

**Read-only by default for most operations.** Only pause, resume, and toggle modify Firewalla state.

**No authentication.** The API has no built-in auth. Bind to localhost or restrict access at the network level if exposing beyond your LAN.

---

## Running as a service (optional)

Example systemd unit on the Firewalla box:

```ini
[Unit]
Description=fwctl - Firewalla policy manager API
After=network.target redis-server.service
Wants=redis-server.service

[Service]
Type=simple
User=pi
Group=pi
ExecStart=/usr/local/bin/fwctl serve --listen :8080 --redis localhost:6379
Restart=on-failure
RestartSec=5s

# Environment override (optional, uncomment to use)
# Environment=FWCTL_REDIS=localhost:6379

# Logging goes to journald automatically
StandardOutput=journal
StandardError=journal
SyslogIdentifier=fwctl

[Install]
WantedBy=multi-user.target

```

Then:

```bash
sudo systemctl enable --now fwctl
```
