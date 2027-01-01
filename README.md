# rdcli: headless RustDesk client CLI

[![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Release](https://img.shields.io/github/v/release/4nkitd/rustdesk-cli)](https://github.com/4nkitd/rustdesk-cli/releases)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/4nkitd/rustdesk-cli/release.yml?label=release%20builds)](https://github.com/4nkitd/rustdesk-cli/actions)
[![Stars](https://img.shields.io/github/stars/4nkitd/rustdesk-cli?style=social)](https://github.com/4nkitd/rustdesk-cli)

A CLI that speaks the RustDesk wire protocol directly, without the official GUI or binary. Connect to RustDesk peers by ID, name, or tag for file transfers, TCP tunnels, remote shells, and diagnostics. Useful for scripts and CI, AI agents, headless boxes, self-hosted hbbs/hbbr servers, and RDP/SSH jumps through a peer.

![rdcli demo](docs/demo.svg)

```sh
rdcli -c home-pc ls C:/Users/jane
rdcli -c home-pc cp -d up --overwrite ./backup.tar.gz C:/Users/jane/Desktop/
rdcli -c linux-box sh "uname -a"
rdcli -c home-pc tunnel -L 3389:localhost:3389
```

> **AI agents:** read [SKILL.md](SKILL.md) first — it covers install, safety rules, recipes, and the output contract. This README is the short human overview; the full command reference is [docs/USAGE.md](docs/USAGE.md), and hardened automation lives in [docs/REMOTE_EXECUTION.md](docs/REMOTE_EXECUTION.md).

## Install

```sh
# Homebrew
brew tap 4nkitd/tap
brew install 4nkitd/tap/rustdesk-cli

# or from source
go install github.com/4nkitd/rustdesk-cli/cmd/rdcli@latest
```

GitHub releases attach `rdcli-linux-amd64`, `rdcli-linux-arm64`, `rdcli-darwin-amd64`, `rdcli-darwin-arm64`, `rdcli-windows-amd64.exe`, and `rdcli-windows-arm64.exe`, plus `checksums.txt` and `rdcli-licenses.tar.gz`. On Linux/macOS run `chmod +x`; verify `checksums.txt` before running. macOS binaries are unsigned and not notarized.

## Quick start

```sh
rdcli import-gui                                  # optional: import peers and saved passwords from the desktop app
rdcli auth status                                 # check login metadata (rdcli can reuse the desktop app login)
printf '%s' "$PW" | rdcli connect home-pc --password-stdin   # remember a peer password (never pass secrets in argv)
rdcli -c home-pc status                           # health snapshot: config, peer, reachability, probe, hints
rdcli -c home-pc ls C:/Users/jane                 # list remote files (--json for structured output)
```

Refs match an exact configured ID, a case-insensitive name substring, or a tag; an exact raw RustDesk ID or direct IP also works. Multiple matches are an error. Use exact numeric IDs in scripts and for anything consequential.

### WebSocket rendezvous (direct-only)

`--server` / `RDC_SERVER` / config `server` also accept `ws://` or `wss://` URLs (HTTP(S) URLs map to `ws(s)://`; an empty path defaults to `/ws/id`). The server must speak the RustDesk rendezvous protobuf as one binary WebSocket message per frame. This works with the direct-only Cloudflare Worker backup server in [4nkitd/rustdesk-rendezvous-cf](https://github.com/4nkitd/rustdesk-rendezvous-cf):

```sh
SERVER="wss://rustdesk-rendezvous.4nkitd.workers.dev/ws/id"
KEY="$(curl -sS https://rustdesk-rendezvous.4nkitd.workers.dev/key | jq -r .key)"
rdcli ping 1234567890 --server "$SERVER" --key "$KEY"
rdcli -c 1234567890 status --server "$SERVER" --key "$KEY"
```

Or set in `~/.config/rdcli/config.toml`:

```toml
server = "wss://rustdesk-rendezvous.4nkitd.workers.dev/ws/id"
key = "CuZ8ZQjB71VzBNDafztPQoyVdFDTHBazVFaa64hxPdM="
```

WebSocket servers are **direct-only**:

- `PunchHoleResponse` supplies the target's direct address and a server-signed peer identity; `rdcli` then dials the peer's TCP port directly. There is no relay: `--relay` and relay fallback fail with `relay is not supported with a WebSocket rendezvous server (direct-only)`.
- TLS protects the WebSocket transport (no separate SecureConn/TCP rendezvous framing); the server-signed peer identity is still verified with `--key` (the server's Ed25519 public key, base64), and the peer handshake stays encrypted.
- No UDP online probe and no NAT-type probe are attempted for WS servers (`TestNATType` reports unknown). Hostnames in a server URL are required for TLS; credentials in the URL are rejected.
- Targets must be reachable at the direct address/port the server returns. With the Cloudflare Worker, a registered peer advertises its observed IP plus `DIRECT_PORT` (default 21118), or an explicit `?addr=<ip>[:<port>]` query parameter on its WebSocket registration URL (for example `127.0.0.1:<port>`, LAN, or Tailscale).

Benchmark (same macOS arm64 machine, India network, Cloudflare colo `SIN`, public `rs-ny.rustdesk.com` in New York, 20 samples, 2027-01-02):

| Series | Worker WSS median | Public WSS median | Public TCP median |
|---|---:|---:|---:|
| WebSocket handshake | 504.2 ms | 482.0 ms | — |
| OnlineRequest server RTT | 164.4 ms | 152.0 ms | 157.1 ms |
| Online query wall (dial + request) | 701.5 ms | 626.2 ms | 318.7 ms |
| Punch request wall (dial + request) | 642.6 ms | 624.4 ms | 418.3 ms |
| Full direct Connect (Worker, local mock peer) | 626.2 ms | — | local TCP mock baseline 1.1 ms |

From this vantage the Worker is **not latency-better**: it is roughly tied with the public WebSocket endpoint (~3-12% slower on wall/RTT) and ~1.5-1.7x slower on cold wall than public TCP because each operation pays a TLS+WebSocket handshake. Warm WebSocket request RTT is within ~8% of public TCP. Its value is being a private, direct-only backup rendezvous with no relay dependency (and works where outbound 21116 is blocked). Full results and caveats: [Worker benchmark notes](https://github.com/4nkitd/rustdesk-rendezvous-cf#benchmark-worker-vs-public-rustdesk-rendezvous).

## Commands

| Command | Purpose |
|---|---|
| `ls`, `cp`, `mkdir`, `rm`, `rename` | list and transfer/mutate files (`cp -d up\|down`, explicit overwrite/delete consent) |
| `sh` | interactive shell or one-shot command (POSIX sh / Windows PowerShell); `Ctrl+Q` disconnects locally |
| `exec` | fleet one-shot command across `--target` / `--tag` peers with per-host JSON results |
| `session`, `job` | long-lived local owner process holding one terminal connection and tracked jobs |
| `tunnel` | Multiplexed TCP port forwarding (`-L`; automatic raw fallback for older peers), or `--once` stdin/stdout pipe for SSH `ProxyCommand` |
| `status`, `info`, `doctor`, `bench`, `ping` | health snapshot, live probes, latency benchmark, rendezvous online check |
| `devices`, `tag` | address book and local tags |
| `screenshot`, `clipboard` | explicit one-shot screen capture and text clipboard get/set |
| `connect`, `disconnect`, `auth status/trust/forget`, `config`, `import-gui` | credentials, trusted-device enrollment/forget, config inspection, desktop-app import |

Common flags: `-c/--connect <ref>`, `--json`, `--timeout`, `--policy`, `--audit-log`, `--server`, `--key`, `--relay`, `--yes`, `--otp`, `--trust-device`, `--password-stdin`, `--password-file`. Full reference: [docs/USAGE.md](docs/USAGE.md); every command documents its flags under `--help`.

```sh
# one-shot shell with status, cwd, env, or a script
rdcli -c linux-box sh --json -- 'uname -a'
rdcli -c windows-box sh --script ./report.ps1 --interpreter powershell
rdcli -c linux-box sh --stdin --cd /srv/app --env MODE=readonly 'wc -c' < local.txt

# fleet execution (Linux/macOS sh, Windows PowerShell; select matching peers)
rdcli exec --tag prod --online --parallel 4 --json -- df -h /

# copy with explicit direction and verification
rdcli -c home-pc cp -d up --overwrite --verify ./backup.zip C:/Users/jane/Desktop/

# SSH/ProxyCommand or RDP
rdcli -c home-pc tunnel -L 3389:localhost:3389
ssh -o ProxyCommand="rdcli -c home-pc tunnel --once --to localhost:22" host

# inspect before you act
rdcli status home-pc
rdcli doctor home-pc --json
rdcli bench home-pc --samples 5 --json
```

Interactive `sh`: type `exit`, or press `Ctrl+Q` to disconnect locally even when the peer stops responding (`--disconnect-key ctrl-<letter>|none`). On Windows peers reporting RustDesk 1.5.5 or older, `exit` can look frozen when RustDesk runs as a service due to an upstream bug ([rustdesk/rustdesk#17870](https://github.com/rustdesk/rustdesk/issues/17870)); rdcli closes the session automatically after an `exit` command and four seconds of peer silence, and `Ctrl+Q` works immediately (`--exit-detect off` disables the fallback). Clear a half-typed command before disconnecting.

## Safety notes

- `--yes` and per-peer `allow_insecure = true` accept unsigned, unencrypted direct connections. They are never deletion/overwrite consent, never apply to `session open`, and policy `allow_insecure` defaults to `false`. Set `allow_insecure` only over a tunnel you trust; see [details](docs/USAGE.md#insecure-direct-connections).
- Allowlist-changing or destroying actions need their own consent: `rm --confirm-delete` or `--force`, `rename --overwrite`, `cp -d up --overwrite`.
- Keep secrets out of argv and shell history: use `--password-stdin`, `--password-file`, `auth set --stdin`, or `RDC_*` environment variables (prefer `RDC_OTP` over `--otp`). `rdcli` never prints passwords, tokens, OTPs, trusted-device token/scope values, or config contents. Trusted-device v2 tokens are stored encrypted with the local machine UUID, so the config is not portable between machines.
- Trusted-device v2 enrollment needs a fresh `--otp`/`RDC_OTP` (plus `--trust-device` on normal commands, or `rdcli auth trust <ref>`) on an authenticated encrypted connection with a verified peer identity; direct-IP and unsecured connections never send trusted-device tokens or support flags, and `--trust-device` is rejected there, on local-only `status`, and on non-dialing commands (including bare help groups, `help`, and `completion`; `--help` itself still prints help and is exempt from this rejection). `rdcli auth trust <ref>` (also `-c/--connect <ref>`) enrolls/re-enrolls explicitly (requires `config_write` policy; rejects redundant `--trust-device`) and uses a default diagnostic login that may briefly activate capture on the peer; `rdcli auth forget <ref>` (also `-c`) clears only the local copy and any stray scope (the peer-side grant remains until revoked or settings change), and `auth logout`/`disconnect` keep trusted-device credentials. `exec` and `tunnel` reuse per-peer stored tokens with fresh per-dial options; `exec --trust-device` enforces config_write before selection/dialing and rejects any selected direct-IP host before workers start, while tunnel mappings re-read current config/tokens on each login, run normal dials in parallel, serialize only explicit `--trust-device` enrollment dials with context-aware waiting, and consume a supplied OTP on the first connection attempt only. A rejected stored token is cleared only by explicit `--trust-device` or `auth forget`; without that explicit opt-in, read-only commands (including `status`, `info`, `doctor`, and `bench`) leave config untouched and hint to re-enroll/forget while OTP fallback still works. All config mutators (trusted-device callbacks, `connect`, `disconnect`, `auth set`/`logout`, `tag add`/`rm`, and `import-gui`) use an in-process serialized re-read/modify/save helper; config `Load` and updates are synchronized by an in-process RWMutex so concurrent reads see a consistent file instead of a changed-while-reading race; there is no cross-process lock, and saves normalize known fields (comments/unknown keys are dropped). Tokens/scope/encrypted blobs are redacted from errors, diagnostics/debug output, and audit records.
- Use `--policy` / `RDC_POLICY` and `--audit-log` / `RDC_AUDIT_LOG` for constrained runs; violations fail before dialing or mutating. See [docs/REMOTE_EXECUTION.md](docs/REMOTE_EXECUTION.md).
- Never retry an operation whose `sh`/`exec` completion is `unknown`; a local timeout or disconnect does not cancel remote work.

## Config

`~/.config/rdcli/config.toml` (override with `$RDC_CONFIG`, mode `0600`):

```toml
server = ""                 # empty = public rustdesk.com servers; or host:port / ws(s):// URL
key = ""                    # self-hosted licence key, or WebSocket server Ed25519 public key
access_token = ""           # login token (see `rdcli auth`)

[peers."1234567890"]
password = "your-password"
name = "home-pc"
# optional, written by `rdcli auth trust`: encrypted with local machine UUID (not portable)
# trusted_device_token = "00..."
# trusted_device_scope = "v2|rs-ny.rustdesk.com:21116|<sha256(peer identity key)>"

[peers."192.0.2.10"]
name = "home-vpn"
allow_insecure = true       # direct-IP peers only; default false

[tags]
"1234567890" = ["windows", "prod"]
```

`rdcli import-gui` populates peers from the desktop app; `rdcli config check` reports path, mode, and owner without printing contents. Full schema, policy/audit fields, and insecure-direct-connection rules: [docs/USAGE.md](docs/USAGE.md).

## Output and exit codes

`--json` emits `version: 1` objects on stdout for most commands (`version --json`, `ls`, `cp`, `status`, `bench`, `info`/`doctor`, `exec`, `sh`, `session`, `job`, `devices`, …). `status` peer objects include `trusted_device_saved`; `auth status` uses schema version 3 with a `trusted_devices` count and no tokens/scopes; `auth trust`/`auth forget --json` emit `{action,peer_id,trusted_device_saved}`. Interactive `sh` and `tunnel --once` are byte streams. Human errors and progress go to stderr.

Exit codes: `0` success, `1` runtime/auth/network/policy error, `2` usage error. Confirmed remote shell exit statuses are returned as-is (including `1` and `2`), so distinguish them with `--json` and the `completion`/`exit_code` fields. Details: [docs/USAGE.md](docs/USAGE.md#json-output).

## Limitations

- No video/audio streaming; screenshot and clipboard are explicit one-off operations, not continuous capture or sync.
- Direct hole punching uses TCP; some peers need a relay. `--relay` forces a relay attempt, not a successful connection. WebSocket rendezvous servers (`ws://`/`wss://`) are direct-only: no relay, no NAT probing, and the target must be reachable at the direct address returned by the server.
- Terminal sessions need advertised terminal support and permission. Persistent attach/detach is not implemented. Windows peers need an interactive Windows PowerShell terminal, not `cmd.exe`.
- Local timeouts and disconnects do not guarantee remote process cancellation. Transfer resume is unavailable.
- Windows clients refuse downloads and `tunnel --once`.
- Listener `tunnel` multiplexing requires RustDesk 1.5.0+ and one fixed `rhost:rport` per `-L` mapping; older peers latch to a legacy raw tunnel per accept, `--once` is always legacy, channels have no TCP half-close, flow-control updates derive their threshold from the effective advertised window (half, bounded by the standard 128 KiB), and client keepalives follow inbound inactivity so one-way uploads stay alive. Mux behavior is mock-tested only (no live peer multiplex run claimed). Trusted-device v2 requires RustDesk 1.5.1+ with permanent-password login, 2FA, and trusted devices enabled; legacy `hwid` enrollment/migration is not implemented.
- The public RustDesk server requires a login token, same as the official client. Not affiliated with RustDesk.

Full list and rationale: [docs/USAGE.md](docs/USAGE.md#limitations) and [ROADMAP.md](ROADMAP.md).

## Verification status

This guide describes **v0.7.0**; see the [changelog](CHANGELOG.md#v070) for trusted-device v2/2FA enrollment, port-forward multiplexing, diagnostics, and their limits. Unreleased WebSocket rendezvous support (`ws://`/`wss://` servers) is documented above and in the [changelog](CHANGELOG.md#unreleased); it is verified with unit, mock, local `wrangler dev`, and deployed Cloudflare Worker tests, including a direct `rdcli` end-to-end connection through the deployed Worker, while the latency comparison shows the Worker is a direct-only backup rather than a latency win over public TCP. `go vet`, the full test suite, and the race suite pass locally on macOS arm64 with Go 1.27.5; GitHub Actions runs the Linux/macOS race suites, Windows CLI/config/entrypoint tests, and six native build/smoke jobs. The v0.6.0 release workflow passed, its assets were verified against `checksums.txt`, and the downloaded macOS arm64 binary reported `rdcli v0.6.0` (see release evidence in [docs/VERIFICATION.md](docs/VERIFICATION.md)). No live-peer interoperability is claimed for v0.7.0's trusted-device or multiplex features: they are verified with protocol-source research and mock/loopback tests only; live results reported by contributors are marked in their pull requests and the changelog.

- [SKILL.md](SKILL.md) — agent playbook: install, safety rules, recipes, output contract, troubleshooting.
- [docs/USAGE.md](docs/USAGE.md) — full command reference, flags, config, JSON schemas, exit codes, limitations, FAQ.
- [docs/REMOTE_EXECUTION.md](docs/REMOTE_EXECUTION.md) — policy, audit, hardened one-shot shells, SSH `ProxyCommand`, staged uploads, fleet execution.
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — verification runbook, evidence levels, and release evidence; [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) records upstream version gates.
- [docs/RELEASING.md](docs/RELEASING.md) — CI gates, artifacts, and publication; [docs/PROTOBUF.md](docs/PROTOBUF.md) — schema provenance.

## Development

```sh
go build ./...
go test ./...
go vet ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributors

<a href="https://github.com/akacdev"><img src="https://github.com/akacdev.png?size=64" width="56" height="56" alt="@akacdev"></a>
<a href="https://github.com/andersonrfsilva"><img src="https://github.com/andersonrfsilva.png?size=64" width="56" height="56" alt="@andersonrfsilva"></a>

[@akacdev](https://github.com/akacdev) · [@andersonrfsilva](https://github.com/andersonrfsilva) — merged pull requests and reported limits are listed in [CONTRIBUTORS.md](CONTRIBUTORS.md).

## License

AGPL-3.0 — this project ports wire-protocol details from the AGPL-licensed [RustDesk](https://github.com/rustdesk/rustdesk) sources.

---

Like it? [Star the repo](https://github.com/4nkitd/rustdesk-cli) and tell me what you'd use it for. Issues, PRs, and wild feature requests are welcome.
