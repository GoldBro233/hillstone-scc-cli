# hillstone-scc-cli

Lightweight, headless Rust IPC CLI for driving `HillstoneSecureConnectService` without the Qt5 GUI.

Follows **XDG Base Directory** (default user mode) and **FHS** (`--system` mode) standards, uses TOML profiles with safe secret resolution (`env` / `file` / `stdin`), and implements the verified Hillstone `SocketIPC` framing, heartbeat, and `HSCA0` sensitive-field encoding in pure Rust.

## Build

```bash
cargo build --release
```

Binary output: `target/release/hillstone-scc-cli`

## Directory Layout (XDG & FHS)

| Purpose | User mode (XDG default) | System mode (`--system` / FHS) |
|---|---|---|
| Config file | `$XDG_CONFIG_HOME/hillstone-scc-cli/config.toml` (falls back to `/etc/hillstone-scc-cli/config.toml` if present) | `/etc/hillstone-scc-cli/config.toml` |
| Data (`userDataPath`) | `$XDG_DATA_HOME/hillstone-scc-cli` | `/var/lib/hillstone-scc-cli` |
| State / Logs | `$XDG_STATE_HOME/hillstone-scc-cli` (`logs/`) | `/var/log/hillstone-scc-cli` |
| Cache | `$XDG_CACHE_HOME/hillstone-scc-cli` | `/var/cache/hillstone-scc-cli` |
| Runtime | `$XDG_RUNTIME_DIR/hillstone-scc-cli` | `/run/hillstone-scc-cli` |
| Resources (`serverResourcePath`) | Auto-discovered (`$XDG_DATA_HOME/...`, `/usr/share/hillstone-scc-cli/resources`, `/opt/HillstoneSecureConnect/resources`, or `../unpacked/files/resources`) | Same discovery order or `--resource-dir` |
| Service binary | Auto-discovered (`/usr/libexec/hillstone-scc/HillstoneSecureConnectService`, `/usr/local/libexec/hillstone-scc/...`, `/opt/HillstoneSecureConnect/bin/...`, or `../unpacked/files/bin/...`) | Same discovery order or `--service-bin` |
| IPC port file | `/tmp/HillstoneSecureConnectipc` (override with `--port-file`) | `/tmp/HillstoneSecureConnectipc` |

## Quick Start

```bash
# Inspect resolved paths
hillstone-scc-cli paths
hillstone-scc-cli paths --system

# Generate a starter config (mode 0600 on Unix)
hillstone-scc-cli init-config

# Print an FHS systemd unit file for the headless core service
hillstone-scc-cli service print-systemd

# Check service reachability and heartbeat
hillstone-scc-cli service status
hillstone-scc-cli ping

# Connect using profile + password from environment variable
export HILLSTONE_VPN_PASSWORD='...'
hillstone-scc-cli -p default connect --password-env HILLSTONE_VPN_PASSWORD

# Connect purely via CLI flags
hillstone-scc-cli connect \
  --server vpn.example.com --port 4433 \
  --username alice --password-stdin <<< "$PASSWORD"

# Query status / statistics / disconnect
hillstone-scc-cli status all
hillstone-scc-cli status statistics --json
hillstone-scc-cli disconnect

# Secondary authentication / cert acceptance
hillstone-scc-cli auth sms-code 123456
hillstone-scc-cli auth token-code 654321
hillstone-scc-cli auth accept-server-cert true

# Test HSCA0 sensitive-field encoding/decoding
hillstone-scc-cli crypto encrypt "secret"
```

## Notes

- All diagnostic logs are written to `stderr` so `stdout` stays valid JSON when `--json` is enabled.
- `HillstoneSecureConnectService` only accepts one active IPC client at a time and checks heartbeat every ~200ms (~2s timeout). `connect` stays attached in the foreground maintaining heartbeat until `Ctrl+C` or `SIGTERM`, when it sends `stop` and `Quit`.
- Note the upstream protocol spelling `perferredGatewayName` — this CLI maps `--preferred-gateway` / `preferred_gateway_name` to that exact JSON field name.

## Development & Tests

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## Arch Linux / AUR Packaging

The companion AUR recipe strips the Qt5 GUI, bundled Qt/ICU libraries, and desktop shell from the official Hillstone Linux `.run` installer, keeping only the headless `HillstoneSecureConnectService` daemon and resources alongside this CLI and an FHS `hillstone-scc.service` systemd unit.

## License

This CLI is licensed under the [MIT License](LICENSE). The proprietary `HillstoneSecureConnectService` binary distributed by Hillstone Networks is not included in this repository and remains subject to Hillstone Networks' license terms.
