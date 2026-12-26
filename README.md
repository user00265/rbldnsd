# rbldnsd

[![Build](https://github.com/user00265/rbldnsd/actions/workflows/build.yml/badge.svg)](https://github.com/user00265/rbldnsd/actions/workflows/build.yml)
[![Test](https://github.com/user00265/rbldnsd/actions/workflows/test.yml/badge.svg)](https://github.com/user00265/rbldnsd/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Go 1.27+](https://img.shields.io/badge/go-1.27+-blue.svg)](https://golang.org/)

Authoritative UDP DNS server for IP and domain blocklists written in Go.

## Features

- Dataset types: `ip4trie`, `ip4set`, `ip4tset`, `ip6trie`, `ip6tset`, `dnset`, `generic`, and `combined`
- Case-insensitive DNS matching with original query case preserved in responses (0x20 compatible)
- Standard DNS response codes (`NOERROR`/NODATA, `NXDOMAIN`, `REFUSED`, `NOTIMP`, and 512-byte UDP `TC` truncation)
- Per-zone access control lists (inline rules or ACL files)
- Prometheus and OpenTelemetry metrics
- YAML configuration with live config and zone file reloading, plus CLI mode
- Single static binary with no runtime dependencies

## Install

Requires Go 1.27 or newer:

```bash
go build -trimpath -o rbldnsd .
```

## Usage

### Config file

```bash
./rbldnsd -c rbldnsd.yaml
```

Example `rbldnsd.yaml`:

```yaml
server:
  bind: "0.0.0.0:53"
  auto_reload: true

zones:
  - name: bl.example.com
    type: ip4trie
    files:
      - /etc/rbldnsd/blocklist.txt
    ns:
      - ns1.example.com
    soa:
      mname: ns1.example.com
      rname: hostmaster.example.com
      serial: 2024010101

  - name: wl.example.com
    type: generic
    files:
      - /etc/rbldnsd/whitelist.txt
    acl_rules:
      allow:
        - 192.168.0.0/16
      deny:
        - 203.0.113.0/24

metrics:
  prometheus_endpoint: "0.0.0.0:9090"
```

### CLI mode

CLI mode is suited for quick testing or simple setups that do not need ACLs, NS/SOA records, or metrics:

```bash
# Single zone
./rbldnsd -z "bl.local:ip4trie:blocklist.txt"

# Multiple zones (space-separated)
./rbldnsd -z "bl.local:ip4trie:blocklist.txt wl.local:generic:whitelist.txt"

# Custom bind address and port
./rbldnsd -b 127.0.0.1:5300 -z "bl.local:ip4trie:blocklist.txt"
```

### Flags and environment variables

| Flag | Default | Description |
|------|---------|-------------|
| `-c file.yaml` | `""` | Load configuration from a YAML file |
| `-z "zone:type:file"` | `""` | Define space-separated zone specs on the command line |
| `-b addr:port` | `0.0.0.0:53` | Bind address and port (CLI mode) |
| `-n` | `false` | Accepted for compatibility (rbldnsd always runs in the foreground) |
| `-v` | `false` | Print version and exit |

Environment variables read directly by the binary:

- `CONFIG_PATH`: YAML config path used when neither `-c` nor `-z` is passed. Precedence is `-c`, then `-z`, then `CONFIG_PATH`.
- `LOG_LEVEL`: Overrides `logging.level` (`debug`, `info`, `warn`, `error`).

## Zone files

| Type | Use |
|------|-----|
| `ip4trie` | IPv4 CIDR blocklists using a binary trie |
| `ip4set` | IPv4 addresses and CIDRs with longest-prefix matching and exclusions |
| `ip4tset` | IPv4 exact addresses with per-entry values |
| `ip6trie` | IPv6 CIDR blocklists using a 128-bit binary trie |
| `ip6tset` | IPv6 exact addresses with per-entry values |
| `dnset` | Domain blocklists with wildcards and negations |
| `generic` | Standard DNS records (`A`, `AAAA`, `TXT`, `MX`) |
| `combined` | Multiple typed files (`type:path`) or auto-detected files in one zone |

Quick examples:

IPv4 blocklist (`ip4trie`, returns `127.0.0.2` by default):

```text
192.0.2.0/24
203.0.113.0/24 127.0.0.3
!192.0.2.50
```

Generic records (`generic`):

```text
example.com 3600 IN A 192.0.2.1
example.com 3600 IN AAAA 2001:db8::1
example.com 3600 IN TXT "v=spf1 mx -all"
example.com 3600 IN MX 10 mail.example.com
```

Domain blocklist (`dnset`, returns `127.0.0.2` by default):

```text
spam.example.com
badactor.org
*.evil.net
!trusted.evil.net
```

See [ZONE_FORMAT.md](ZONE_FORMAT.md) for the full zone file reference.

## Query examples

```bash
# Reverse IPv4 lookup
dig @localhost 4.3.2.192.bl.local A

# Forward lookups
dig @localhost wl.local A
dig @localhost wl.local MX
```

## Signals

- `SIGHUP`: Reload zones (works in both config-file and CLI modes)
- `SIGTERM`, `SIGINT`: Graceful shutdown, waiting for in-flight UDP handlers up to `shutdown_timeout`

## Docker

Build and run with Docker Compose:

```bash
docker build -t rbldnsd .
docker compose up -d
```

Standalone container using the default `/config/rbldnsd.yaml`:

```bash
docker run -d \
  --name rbldnsd \
  -p 53:53/udp \
  -v $(pwd)/config:/config:ro \
  -v $(pwd)/data:/data:ro \
  rbldnsd:latest
```

Custom config path via `CONFIG_PATH`:

```bash
docker run -d \
  --name rbldnsd \
  -p 53:53/udp \
  -v $(pwd)/config:/my-config:ro \
  -v $(pwd)/data:/data:ro \
  -e CONFIG_PATH=/my-config/rbldnsd.yaml \
  rbldnsd:latest
```

CLI mode without a config file:

```bash
docker run -d \
  --name rbldnsd \
  -p 53:53/udp \
  -v $(pwd)/data:/data:ro \
  rbldnsd:latest -z "bl.local:ip4trie:/data/blocklist.txt"
```

Manual reload inside a container:

```bash
docker kill -s HUP rbldnsd
```

## Configuration

### Server settings

```yaml
server:
  bind: "0.0.0.0:53"         # Listen address
  timeout: 5                  # Query timeout in seconds
  auto_reload: true           # Watch config and zone files for changes
  reload_debounce: 2          # Debounce delay in seconds
  read_timeout: 1             # UDP read timeout in seconds
  shutdown_timeout: 5         # Graceful shutdown timeout in seconds
  udp_buffer_size: 512        # UDP receive buffer size in bytes
  default_ttl: 3600           # Default TTL for records in seconds
  soa_refresh: 3600           # Default SOA refresh interval in seconds
  soa_retry: 600              # Default SOA retry interval in seconds
  soa_expire: 86400           # Default SOA expire time in seconds
  soa_minimum: 3600           # Default SOA minimum TTL in seconds
```

### Logging

```yaml
logging:
  level: "info"               # debug, info, warn, error
```

### Zones and ACLs

```yaml
zones:
  - name: bl.example.com
    type: ip4trie
    files:
      - /data/blocklist.txt
    acl_rules:
      allow:
        - 192.168.0.0/16
      deny:
        - 203.0.113.0/24
    # Or load ACL rules from a file:
    # acl: /etc/rbldnsd/acl.txt
    ns:
      - ns1.example.com
      - ns2.example.com
    soa:
      mname: ns1.example.com
      rname: hostmaster.example.com
      serial: 2024010101
      refresh: 3600
      retry: 600
      expire: 86400
      minimum: 3600
```

ACL file format:

```text
allow:
192.168.0.0/16
10.0.0.0/8
127.0.0.1

deny:
203.0.113.0/24
```

Deny rules take precedence over allow rules. Queries denied by an ACL receive `REFUSED`. Invalid IP or CIDR entries in an ACL file or `acl_rules` fail that zone's load rather than falling back to open access.

### Metrics

```yaml
metrics:
  prometheus_endpoint: "0.0.0.0:9090"
  otel_endpoint: "localhost:4318"
```

### Live reloading

When running with a config file and `auto_reload: true`, rbldnsd watches the parent directories of the config, zone, and ACL files so atomic editor saves and renames are picked up cleanly. Added, removed, and updated zones (including inline `acl_rules` changes) are applied without a restart. Changing `server.bind` still requires a restart.

## Error handling

- Invalid config file on startup: logs the error and exits.
- Invalid config file on reload: logs the error and keeps the previous config active.
- Invalid zone or ACL on startup: skips the failing zone and logs an error; if all configured zones fail in config-file mode, startup fails.
- Invalid zone or ACL on reload: keeps the previous in-memory zone active and retries on the next file change.

## Systemd

```ini
[Unit]
Description=rbldnsd
After=network.target

[Service]
Type=simple
User=rbldnsd
ExecStart=/usr/local/bin/rbldnsd -c /etc/rbldnsd/rbldnsd.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now rbldnsd
sudo systemctl reload rbldnsd
```

## Development

Common tasks are defined in [justfile](justfile):

```bash
just fmt       # Format Go files (gci + gofumpt via golangci-lint)
just lint      # Run golangci-lint
just test      # Run tests with race detector via gotestsum
just vuln      # Run govulncheck
just build     # Build the rbldnsd binary
just hooks     # Install pre-commit and pre-push git hooks
```

## Limitations

- UDP only (no TCP DNS)
- No DNSSEC
- No built-in rate limiting

## License

MIT. See [LICENSE](LICENSE).

## Security

See [SECURITY.md](SECURITY.md).
