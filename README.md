# hillstone-scc-cli

Lightweight, headless Rust IPC CLI for driving `HillstoneSecureConnectService` without the Qt5 GUI.

Follows **XDG Base Directory** (default user mode) and **FHS** (`--system` mode) standards, uses TOML profiles with safe secret resolution (`env` / `file` / `stdin`), and implements the verified Hillstone `SocketIPC` framing, heartbeat, and `HSCA0` sensitive-field encoding in pure Rust.

## Build

```bash
cargo build --release
```

Binary output: `target/release/hillstone-scc-cli`

Prebuilt x86_64 Linux binaries are attached to each [GitHub Release](https://github.com/GoldBro233/hillstone-scc-cli/releases), with checksums in `SHA256SUMS`.

## Directory Layout (XDG & FHS)

| Purpose | User mode (XDG default) | System mode (`--system` / FHS) |
|---|---|---|
| Config file | `$XDG_CONFIG_HOME/hillstone-scc-cli/config.toml` (falls back to `/etc/hillstone-scc-cli/config.toml` if present) | `/etc/hillstone-scc-cli/config.toml` |
| Data (`userDataPath`) | `$XDG_DATA_HOME/hillstone-scc-cli` | `/var/lib/hillstone-scc-cli` |
| Credentials fallback (`0700`/`0600`) | `$XDG_DATA_HOME/hillstone-scc-cli/credentials` | `/var/lib/hillstone-scc-cli/credentials` |
| State / Logs | `$XDG_STATE_HOME/hillstone-scc-cli` (`logs/`) | `/var/log/hillstone-scc-cli` |
| Cache | `$XDG_CACHE_HOME/hillstone-scc-cli` | `/var/cache/hillstone-scc-cli` |
| Runtime | `$XDG_RUNTIME_DIR/hillstone-scc-cli` | `/run/hillstone-scc-cli` |
| Resources (`serverResourcePath`) | Auto-discovered (`$XDG_DATA_HOME/...`, `/usr/share/hillstone-scc-cli/resources`, `/opt/HillstoneSecureConnect/resources`, or `../unpacked/files/resources`) | Same discovery order or `--resource-dir` |
| Service binary | Auto-discovered (`/usr/lib/hillstone-scc-cli/HillstoneSecureConnectService`, `/usr/local/lib/hillstone-scc-cli/...`, `/usr/libexec/hillstone-scc/...`, `/opt/HillstoneSecureConnect/bin/...`, or `../unpacked/files/bin/...`) | Same discovery order or `--service-bin` |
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

# Save credentials securely (Freedesktop Secret Service or 0700/0600 fallback)
hillstone-scc-cli -p default cred set
hillstone-scc-cli -p default cred status
hillstone-scc-cli -p default cred delete

# Connect using profile + stored credentials (or prompt without echo on TTY)
hillstone-scc-cli -p default connect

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

## Exit Status of `connect`

`connect` runs until the session ends, so a supervisor such as systemd can restart it:

| Status | Meaning |
|---|---|
| `0` | Disconnected on `Ctrl+C` or `SIGTERM` |
| `77` | The gateway rejected the credentials, or the account is locked or its password expired. Do not retry automatically (`RestartPreventExitStatus=77`) |
| other | The session went offline, or the service is unreachable or closed the connection |

With `enable_auto_reconnect = true` the service first tries to recover a dropped session itself; `connect` exits only once it gives up.

## Credential Storage

Secrets (`password` and `pin`) are never required in plaintext inside `config.toml`. Resolution priority during `connect`:

1. Explicit CLI flags (`--password`, `--password-stdin`, `--password-file`, `--password-env`)
2. **systemd Credentials** (`$CREDENTIALS_DIRECTORY/hillstone-scc-<profile>-<kind>` or `$CREDENTIALS_DIRECTORY/<kind>`, e.g. via `systemd-creds encrypt` and `LoadCredentialEncrypted=`)
3. **Freedesktop Secret Service** (`org.freedesktop.secrets`, e.g. GNOME Keyring / KWallet / KeePassXC, skipped in `--system` mode or when `use_keyring = false`)
4. Config `password_file` / `password_env` (warns if file permissions are looser than `0600`)
5. **Dedicated `0700`/`0600` credential file** (`$XDG_DATA_HOME/hillstone-scc-cli/credentials/<profile>.<kind>` or `/var/lib/hillstone-scc-cli/credentials/<profile>.<kind>`)
6. Legacy plaintext `password` in `config.toml` (logs a warning recommending `cred set`)
7. Interactive no-echo TTY prompt (for password auth when stdin is a terminal)

## Notes

- All diagnostic logs are written to `stderr` so `stdout` stays valid JSON when `--json` is enabled.
- `HillstoneSecureConnectService` only accepts one active IPC client at a time and checks heartbeat every ~200ms (~2s timeout). `connect` stays attached in the foreground maintaining heartbeat until `Ctrl+C` or `SIGTERM`, when it sends `stop` and `Quit`.
- Note the upstream protocol spelling `perferredGatewayName` — this CLI maps `--preferred-gateway` / `preferred_gateway_name` to that exact JSON field name.

## Development & Tests

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

### Releasing

1. Bump `version` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and push to `main`.
2. Wait for the `main` build to finish; it saves the Cargo cache that the tag build restores.
3. Push the matching tag (`vX.Y.Z`). CI builds, tests, and publishes the release.

## Arch Linux / AUR Packaging

The companion AUR recipe strips the Qt5 GUI, bundled Qt/ICU libraries, and desktop shell from the official Hillstone Linux `.run` installer, keeping only the headless `HillstoneSecureConnectService` daemon and resources alongside this CLI and an FHS `hillstone-scc.service` systemd unit.

## License

This CLI is licensed under the [MIT License](LICENSE). The proprietary `HillstoneSecureConnectService` binary distributed by Hillstone Networks is not included in this repository and remains subject to Hillstone Networks' license terms.
