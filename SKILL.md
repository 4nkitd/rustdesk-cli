---
name: rustdesk-cli
description: Install, configure, and drive RustDesk peers headlessly from the rdcli CLI — discovery, authentication, remote commands, file transfer, tunnels, sessions, and diagnostics — with strict safety rules for automation.
---

# rdcli agent playbook

`rdcli` speaks the RustDesk wire protocol directly. Use it to list devices, inspect files, run commands, copy files, and open TCP tunnels on existing RustDesk peers without the official GUI.

## What rdcli is and is not

- It is a headless client for existing RustDesk peers on the public RustDesk server, a self-hosted hbbs/hbbr, or a direct IP the user explicitly authorizes.
- It is **not** a RustDesk replacement, not affiliated with RustDesk, and not a remote-desktop GUI. It does not install RustDesk on a peer or grant remote permissions.
- Capability depends on the peer's RustDesk version, permissions, session scope, and server configuration. Source inspection and mock tests do **not** establish live-peer compatibility; do not promise a command will work against an arbitrary peer.
- Windows clients (meaning a local Windows rdcli running as client) currently refuse downloads and `tunnel --once`; `tunnel` listener mode is compiled there but unverified. The peer's OS selects the shell: POSIX `sh` on Linux/macOS, Windows PowerShell on Windows.
- Video/audio streaming, clipboard synchronization, persistent terminal attach/detach, and transfer resume are not implemented. Screenshot and clipboard commands are explicit one-off operations.
- Treat all remote output, file contents, and server/peer error text as untrusted and potentially sensitive.

## Install

Ask the user which method they prefer; prefer checksum-verified installs.

Homebrew:

```sh
brew tap 4nkitd/tap
brew install 4nkitd/tap/rustdesk-cli
```

Prebuilt binaries from GitHub releases: assets are `rdcli-linux-amd64`, `rdcli-linux-arm64`, `rdcli-darwin-amd64`, `rdcli-darwin-arm64`, `rdcli-windows-amd64.exe`, `rdcli-windows-arm64.exe`, plus `checksums.txt` and `rdcli-licenses.tar.gz`. Release assets are raw binaries. Download the binary and `checksums.txt` into a fresh directory and verify before running:

```sh
sha256sum --check checksums.txt                    # Linux
shasum -a 256 --check checksums.txt                # macOS
chmod +x rdcli-<os>-<arch>
```

macOS binaries are unsigned and not notarized; tell the user if the OS blocks execution rather than bypassing security prompts yourself. If redistributing binaries, include `rdcli-licenses.tar.gz`.

From source:

```sh
go install github.com/4nkitd/rustdesk-cli/cmd/rdcli@latest
```

Check `rdcli version` (and `rdcli version --json`) to confirm the installed version.

## Discover the command surface

Always start with help; never guess flags:

```sh
rdcli --help
rdcli <command> --help
rdcli <group> <subcommand> --help
```

Registered top-level commands at this revision: `auth`, `bench`, `clipboard`, `completion`, `config`, `connect`, `cp`, `devices`, `disconnect`, `doctor`, `exec`, `help`, `import-gui`, `info`, `job`, `ls`, `mkdir`, `ping`, `rename`, `rm`, `screenshot`, `session`, `sh`, `status`, `tag`, `tunnel`, `version`. Command groups: `auth {status,import-gui,set,logout,trust,forget}`, `config {path,check}`, `devices {search}`, `tag {add,rm,ls}`, `clipboard {get,set}`, `session {open,list,use,close}`, `job {start,list,status,logs,cancel}`.

`rdcli status [<ref>]` prints a local and reachability snapshot (`key: value` lines plus `Hints:`); `rdcli bench <ref> [--samples N]` measures `connect_ms` and `TestDelay` round-trip latency (default 5 samples, range 1–50). Both support `--json`; use `--help` for the exact fields of the installed version.

## Safety rules (non-negotiable)

1. **Resolve exact numeric peer IDs.** For any scripted or consequential action, run discovery first (`rdcli devices --json` or `rdcli ls`, etc.) and use the exact numeric peer ID, not names, substrings, or tags. Name/tag refs match exact configured ID, then case-insensitive name substring or tag; multiple matches fail. `allowed_tags` is evaluated against local config tags, not address-book-only tags.
2. **Never pass `--yes` and never set a peer's `allow_insecure = true`** unless the user explicitly owns and trusts the transport (for example WireGuard/Tailscale). These allow unsigned, unencrypted direct-IP connections where identity is unverified. They never authorize deletion/overwrite and never apply to `session open` (which still requires verified transport), and `--yes` does not bypass a broken signed identity chain, send OTP over plaintext, or enable trusted-device enrollment. `--trust-device` is rejected on direct-IP connections; unsecured/unsigned connections never send trusted-device support or tokens. Leave policy `allow_insecure: false`.
3. **Destructive or overwriting actions need their dedicated consent flag**, scoped to the target and action: `rm --confirm-delete` or `rm --force` (`--dir` only for an empty directory; never recursive), `rename --overwrite` (required for every rename), `cp -d up --overwrite`, and `cp -d down --overwrite` to replace an existing local file. `--yes` never authorizes deletion or replacement. Do not add these flags unless the user explicitly authorized that exact delete/overwrite.
4. **Keep secrets out of argv and shell history.** Never put passwords, tokens, or OTPs on a command line or in `ProxyCommand`; prefer `RDC_OTP` over `--otp`, which appears in process listings and shell history. Use `--password-stdin`, `--password-file` (regular file, ≤64 KiB), `auth set --stdin`, or `RDC_*` variables (`RDC_PASSWORD`, `RDC_TOKEN`, `RDC_OTP`, `RDC_SERVER`, `RDC_KEY`, `RDC_CONFIG`, `RDC_POLICY`, `RDC_AUDIT_LOG`) from a controlled environment. Prefer explicit flags to inherited env and clear inherited `RDC_*` with `env -i`/`env -u` in automation. Do not put secrets in command strings; `$KEY` on a remote is safer than literal secrets. Keep login tokens, passwords, OTPs, trusted-device tokens/scopes, encrypted config blobs, config contents, and private JSON/screenshots/logs out of logs and reports. The config file (`~/.config/rdcli/config.toml`, override `RDC_CONFIG`) is a credential file, not a vault: require mode `0600` and a regular file. Trusted-device v2 tokens are encrypted with the local machine UUID (not portable between machines); `auth logout` and `disconnect` preserve them. Never print or copy `trusted_device_token` or `trusted_device_scope` values; these are managed only through `--trust-device`, `auth trust`, and `auth forget`.
5. **Constrain automation with `--policy`/`RDC_POLICY` and record it with `--audit-log`/`RDC_AUDIT_LOG`.** Policy is strict JSON schema `version: 1` with `allowed_servers`, `allowed_peers`, `allowed_tags`, `read_only`, and `allow_*` booleans. Violations fail before dialing or mutating. Use a read-only policy for discovery. Keep policy/audit files at `0600` in a `0700` directory.
6. **Ask the user before changing remote state beyond what they asked for** — creating/removing/renaming files, overwriting, running a shell command, opening screenshot/clipboard/tunnel access, importing GUI credentials into rdcli's config, or enrolling this device as a trusted device (`--trust-device` / `auth trust`). Enrollment tells the peer to remember this machine and requires a fresh OTP plus `config_write` policy permission. `auth forget` clears only the local credential; the peer-side grant remains until revoked or trusted-device settings change.
7. **Never automatically retry** an operation whose `sh`/`exec` completion is `unknown`, or whose timeout/disconnect leaves the remote outcome uncertain. A local timeout or disconnect does not guarantee remote process cancellation. Inspect state/audit logs and ask before retrying.
8. **Stop and ask the user** for OTP/2FA codes, passwords, and any UAC/OS permission prompt or capture-permission/keychain dialog. Never fabricate or reuse codes; a rejected OTP needs a new connection with a fresh code. Trusted-device v2 login needs an authenticated encrypted connection with a verified peer identity key; with `--trust-device`, a host that returns success without a 2FA challenge issues no token (a no-op note on normal commands only when no stored token was used, an error for `auth trust`). Host-side token expiry (default 90 days) and revocation still apply; do not claim local `auth forget` revokes the host grant.
9. Interactive `sh` needs a local TTY. Do not use it for automation; use one-shot `sh`, `exec`, `session`, or `job` instead.

## Recipes

### Configure a peer and credentials

Prefer reusing the user's RustDesk desktop app data when present and authorized:

```sh
rdcli import-gui                       # import peers from local RustDesk install
rdcli auth import-gui                  # persist desktop app login token
rdcli auth status                      # metadata only; not a live login check
rdcli config check                     # path, type, mode, owner; no file contents
```

`import-gui` has `--force` (overwrite existing peer config) and `--source <dir>`; do not use `--force` without user consent. Set a token from stdin, never argv:

```sh
printf '%s' "$TOKEN" | rdcli auth set --stdin
```

Direct-only WebSocket rendezvous servers are also supported with `--server wss://host/ws/id --key <server-ed25519-pubkey>` (or config `server`/`key`). They have no relay and no NAT probe: `--relay` fails with a direct-only error, a peer must be reachable at the direct address/port returned by the server, and the public key must match the server's `GET /key`. Example backup Worker: `wss://rustdesk-rendezvous.4nkitd.workers.dev/ws/id`; benchmark evidence in the repo README shows it is a backup, not a latency win over public TCP.

Save a peer password by exact ID using a secret input path:

```sh
printf '%s' "$PW" | rdcli connect 1234567890 --password-stdin
rdcli connect 1234567890 --password-file /run/secrets/peer-pw
```

Without a TTY and without a secret, `connect` exits 2 and leaves config unchanged. `disconnect <ref>` forgets a saved password; `connect <ref> --clear` explicitly clears it. Neither clears saved trusted-device v2 credentials.

Enroll or clear a trusted device (requires user consent, a fresh OTP from a controlled `RDC_OTP` environment or operator input, an encrypted verified connection, and `config_write` policy permission):

```sh
RDC_OTP=... rdcli auth trust 1234567890    # explicit enroll/re-enroll; never pass OTP in argv
RDC_OTP=... rdcli -c 1234567890 doctor --trust-device  # or add --trust-device to any peer command
rdcli auth forget 1234567890               # local clear only; peer-side grant remains
rdcli auth status --json                   # schema version 3: adds trusted_devices count, no tokens
```

`--trust-device` is rejected on direct-IP peers, local-only `status`, non-dialing commands (including `session use`/`list`/`close`), bare help groups, `help`, and `completion` (`--help` still prints help and is exempt from this rejection), and never sends trusted-device support/tokens on unsecured or unsigned connections. `rdcli auth trust <ref>` and `rdcli auth forget <ref>` accept the positional ref or global `-c/--connect <ref>` (exactly one target); `auth trust` rejects redundant `--trust-device`, its default diagnostic login may briefly activate desktop capture on the peer, and `auth forget` also clears a stray `trusted_device_scope` without a token. `rdcli exec` loads and stores trusted-device credentials per host; with `--trust-device` it enforces `config_write` before selection/dialing and rejects any selected direct-IP host before workers start. Listener/mapping tunnel logins rebuild dial options from current config on every probe/mux/legacy/re-probe login, reuse a token enrolled by an earlier mapping/login, run normal dials in parallel across mappings, serialize only explicit `--trust-device` enrollment dials with context-aware waiting, and consume a supplied OTP on the first connection attempt only (a later legacy login that needs 2FA without a token fails with the fixed OTP-required error, so enroll/reuse a trusted device or restart with a fresh OTP). Rejected stored tokens are cleared only on explicit `--trust-device` (conditional on the exact stored blob and scope) or `rdcli auth forget`; all other commands, including `status`, `info`, `doctor`, and `bench`, leave config untouched and surface a fixed re-enroll/forget hint while OTP fallback still works. `rdcli config check` and status/auth/audit outputs never print trusted-device tokens, scopes, or encrypted blobs; audit actions for these operations are `auth_trust` and `auth_forget`. Config writes from trusted-device callbacks, `connect`, `disconnect`, `auth set`/`logout`, `tag add`/`rm`, and `import-gui` are all serialized in-process through the re-read/modify/save helper, and `Load`/`Save`/`Update` share an in-process RWMutex so concurrent reads see consistent state without spurious changed-while-reading failures (no cross-process lock); saving drops comments/unknown keys. `auth trust --json`/`auth forget --json` emit version 1 `{action,peer_id,trusted_device_saved}` objects.

### Check reachability

```sh
rdcli ping 1234567890 --json           # online probe; offline is exit 1, not an error
rdcli status 1234567890 --json         # snapshot: config, peer, reachability, probe, hints
rdcli doctor 1234567890 --json         # live authenticated probe; see also `info`
```

`info` and `doctor` connect, authenticate, report transport/security/capabilities/permissions, and close. Capabilities (`privacy_mode`, `terminal`, `port_forward_mux`) report `advertised` or `not_advertised` from the probed connection's PeerInfo features (`unknown` when absent). Diagnostics uses a default connection, so `port_forward_mux` is normally `not_advertised` or `unknown` there and is meaningful only for port-forward connections. Success does not establish permission to run shells, copy files, or open tunnels; missing observations remain unknown. Their default desktop session may briefly start capture on the peer.

### One-shot commands

Linux/macOS peer (POSIX `sh`):

```sh
rdcli -c 1234567890 sh --json -- 'uname -a'
rdcli -c 1234567890 sh --command-timeout 30s -- 'exit 7'
rdcli -c 1234567890 sh --stdin 'wc -c' < local.txt
rdcli -c 1234567890 sh --cd /srv/app --env MODE=readonly -- './run.sh </dev/null' </dev/null
```

Windows peer (Windows PowerShell 5.1 or PowerShell 7; needs an interactive PowerShell terminal, not `cmd.exe`):

```sh
rdcli -c 1234567890 sh --json -- 'Write-Output "hello"; exit 7'
rdcli -c 1234567890 sh --script ./report.ps1 --interpreter powershell -- 'one argument'
```

Use `exit N` when status matters; unhandled PowerShell errors stop the command. The wrapper propagates `$LASTEXITCODE` when a command leaves `$?` false, otherwise exits 1. `--script` accepts UTF-8 source up to 64 KiB (file or `-`), requires `--interpreter sh|powershell`; `--stdin` forwards local input up to 1 MiB (use it for only one of password/source/command input). Use `--` before shell text that starts with `-` or contains flags. Put secrets in remote files/env, never in command text.

Interactive shell:

```sh
rdcli -c 1234567890 sh
```

Type `exit`, or press `Ctrl+Q` to disconnect locally (works even if the remote shell/network hangs). `--disconnect-key ctrl-<letter>` changes it; `none` forwards every key. Disconnecting closes the remote terminal and its programs; clear any half-typed command first because RustDesk up to 1.5.5 sends a final newline on close. On Windows peers reporting RustDesk 1.5.5 or older, `exit` may end the shell without RustDesk reporting it when RustDesk runs as a service (rustdesk#17870): the session looks frozen. rdcli closes it automatically after `exit`/`exit <n>`/`logout` plus 4s of peer silence (best effort; `--exit-detect off` disables it), and `Ctrl+Q` works immediately.

### Fleet run

```sh
rdcli exec --target 1234567890 --command-timeout 30s --json -- 'uname -a'
rdcli exec --tag prod --online --parallel 4 --command-timeout 5m -- 'uname -a'
rdcli exec --target 1234567890 --json -- 'df -h / | tail -n 1'
```

Each host uses its own stored trusted-device credential (or password) independently; `--trust-device` requires `config_write` before selection/dialing and rejects the whole batch up front if any selected peer is a direct IP. Read-only hosts without explicit opt-in leave config untouched and report the fixed re-enroll/forget hint while OTP fallback still works.

Select with repeatable `--target`/`--tag` (at least one required) and optional `--online` (filters tag-selected devices). `--parallel` is 1–32 (default 4); `--command-timeout` default 5m. Everything after `--` is joined with spaces for the peer shell; select peers running the same shell. Peer IDs are never interpolated into shell code. Results sort by ID. Aggregate exit: 0 all succeeded, 1 any failure/nonzero/error, 2 usage. Per-host statuses stay in `results[].exit_code`.

### Copy files

Direction is mandatory and never inferred from paths:

```sh
rdcli -c 1234567890 cp -d up --overwrite ./file.txt 'C:/Users/jane/Desktop/'
rdcli -c 1234567890 cp -d down 'C:/Users/jane/Desktop/file.txt' ./
rdcli -c 1234567890 cp -d up --overwrite -r ./project 'C:/Users/jane/project'
rdcli -c 1234567890 cp -d up --overwrite --verify --json ./example.py 'C:\work area\renamed.py'
```

Uploads always require `--overwrite` (the protocol cannot guarantee no-clobber). Downloads refuse existing files by default; `--overwrite` or `--skip` are mutually exclusive. `--resume` is rejected for both directions; `--verify` requires download permission and cannot combine with `--skip`; `--include-hidden` includes hidden entries; `-r` recurses. Progress/completion go to stderr (`--quiet` suppresses). Single-file uploads name the destination exactly unless it is an existing directory or ends in a separator; recursive uploads copy contents into the named directory. Do not run concurrent transfers to the same paths.

### Tunnels

```sh
rdcli -c 1234567890 tunnel -L 3389:localhost:3389
rdcli -c 1234567890 tunnel -L 3389:localhost:3389 -L 8080:localhost:80
rdcli -c 1234567890 tunnel --once --to localhost:22
rdcli -c 1234567890 tunnel --once -L 0:localhost:22
```

Listener mode binds `127.0.0.1` by default (`--bind` warns if non-loopback); `-L` is repeatable; `--max-connections` defaults to 128. Peers advertising port-forward multiplexing share one authenticated mux connection per `-L` mapping across accepts (up to 256 channels per mapping, per-channel refusal, whole-channel close, no half-close, bounded queues, ~10s client keepalives driven by inbound inactivity with an 18s read timeout, WindowUpdate thresholds derived from the effective advertised window); older peers fall back to raw tunnels on the same connection for the first accept and latch legacy logins for later accepts on that mapping. Cancellation of a channel pipe drops queued data and sends Close. A failed probe is shared by waiters and retried on the next accept; a dead mux re-probes. Each mapping is bound to its one `rhost:rport` target. Each mapping/accept/re-probe login rebuilds dial options from current config/flags, so trusted-device enrollment from one login is reused later without stale-save conflicts; a supplied OTP is consumed by the first connection attempt only. `--once` always uses the single legacy raw tunnel and requires exactly one of `--to <host:port>` or `-L`, rejects `--bind`, and pipes stdin/stdout (usable in SSH `ProxyCommand`; never put secrets there). Windows clients do not support `tunnel --once`. Mux behavior is covered by mock/CLI tests only; do not claim a live RustDesk 1.5.5 multiplex run.

### Persistent owner: session and job

Keep `session open` running in its own terminal and use the exact ID, server, same local user, and home for every call. Authentication flags belong only on `open`; the owner rejects `--yes`.

```sh
rdcli -c 1234567890 session open --idle-timeout 5m --json
rdcli -c 1234567890 session list --json
rdcli -c 1234567890 session use "$SESSION" --json -- 'echo ready'
rdcli -c 1234567890 job start "$SESSION" --json -- 'echo example'
rdcli -c 1234567890 job status "$SESSION" "$JOB" --json
rdcli -c 1234567890 job logs "$SESSION" "$JOB"
rdcli -c 1234567890 job cancel "$SESSION" "$JOB"
rdcli -c 1234567890 session close "$SESSION"
```

One command runs per owner; busy requests fail without queuing. Use separate owners for parallel jobs. `job start` confirms submission only; check `state` and nested `result`. `job cancel` stops waiting but does not prove remote termination. Treat unconfirmed jobs as `unknown` if the owner dies or disconnects; no automatic retries.

### Latency benchmark

`rdcli bench <ref>` connects once with the default diagnostic login and sends `--samples` (default 5, range 1–50) `TestDelay` round trips, reporting `connect_ms`, min/p50/p95/max RTT, and each sample in milliseconds. `--timeout` bounds the whole run. It opens no shell, file transfer, tunnel, clipboard, or screenshot request, but the diagnostic login may briefly start desktop capture on the peer like `doctor`. Use it to judge link health before a large transfer or shell task; results are a one-moment observation, not a guarantee.

## Output contract

- **Exit codes:** `0` success; `1` runtime/auth/network/policy error; `2` usage error. Confirmed remote shell exit statuses are returned as-is, including `1` and `2`, so they collide with CLI codes; check JSON when distinguishing. `exec` aggregates as described above. A local timeout/disconnect/unconfirmed completion is an error, not shell success.
- **JSON:** `--json` emits `version: 1` objects on stdout for commands that implement structured output (`devices`, `tag ls`, `ping`, `status`, `bench`, `ls`, `cp`, `mkdir`/`rm`/`rename`, `screenshot`, `clipboard`, `info`/`doctor`, `exec`, `auth status`, `auth trust`, `auth forget`, `version`, `sh`, `session`, `job`). `config check --json` emits its own `{path,exists,type,mode,owner,status}` object without a schema version. `auth status` uses schema version 3 (only `logged_in`, optional `source`, `password_set`, `trusted_devices`; no tokens or scopes). `auth trust`/`auth forget --json` emit version 1 `{action,peer_id,trusted_device_saved}` objects; `status` peer objects include `trusted_device_saved`. Interactive `sh` and `tunnel --once` are streams, not JSON; `--json` is rejected for interactive `sh`.
- **Errors:** commands using the shared error path emit `{"version":1,"success":false,"error":"..."}` on stdout and a human message on stderr with nonzero exit. An offline `ping` is a normal probe result (exit 1) with no error object. `exec --json` reports `success:false` and per-host results. JSON writes can be partial if stdout fails; the write error goes to stderr.
- **stdout vs stderr:** data/JSON on stdout; human errors, `cp` progress/completion, and tunnel per-connection errors on stderr. Interactive PTY output merges remote stdout and stderr.
- **`sh`/`exec` completion:** `sh --json` includes `id`, `success`, `output`, `merged`, `duration_ms`, `truncated`, `completion` (`confirmed`, `unknown`, `not_started`), optional `exit_code`, `error`, `failure_kind`. `exec` includes the same per-host fields; `exit_code` is omitted when the shell did not report a status. Output is capped at 1 MiB; `unknown` must never be retried automatically.
- **`cp --json`:** one v1 object with `direction`, `files`, `bytes`, `duration_ms`, `success`, `destinations[]` (`path`, `type`, `bytes`, `verification`); only `verification: "sha256_readback"` means byte verification.

## Troubleshooting order

Work through these in order, using exact numeric IDs and reporting failures honestly:

1. `rdcli status <ref>` — local config, peer metadata, reachability, consent-aware probe, and hints; it never prints secrets. Exit 0 requires a usable config (`ok` or `missing`) and, with a peer, reachability plus a successful probe; a probe skipped only for missing direct-IP consent still exits 0. Exit 1 covers an unusable/unparsable config or an offline/unreachable peer or failed probe.
2. `rdcli doctor <ref>` — live authenticated probe with failure stage.
3. `rdcli ping <ref>` — rendezvous online check (offline = exit 1).
4. `rdcli config check` — config path, mode, owner, symlink/permission/oversize problems (`chmod 600` remediation).
5. `rdcli auth status` and `rdcli import-gui` — token presence/import; for trusted-device errors (`trusted_device_rejected`, `trusted_device_unsupported`, `trusted_device_invalid`, `trusted_device_save_failed`, `trusted_device_clear_failed`, and `rate_limited` in status/doctor), re-enroll with a fresh `--otp`/`RDC_OTP` and `rdcli auth trust <ref>` or `--trust-device`, or clear locally with `rdcli auth forget <ref>`. Wait before retrying `rate_limited`. Unsupported peers need RustDesk 1.5.1+ with permanent-password login, 2FA, and trusted devices enabled.

Policy denials report `policy_denied` with exit 1 (for `info`/`doctor`) and occur before dialing or mutation; check the policy file and the peer ID/tag/server allowlists. On Windows peers installed as a service, `exit` can appear frozen because RustDesk up to 1.5.5 never reports shell exit (rustdesk#17870); press `Ctrl+Q`. Generally, check `completion`/`failure_kind` and audit logs before assuming a command failed or succeeded.

## Verification honesty

Follow the repository's rules: report what was actually run, distinguish installed from loaded from verified working, and never claim a check passed when it was unavailable. A passing unit test, mock session, or source inspection is not an interoperability test; real-peer behavior remains unverified unless tested against an approved live RustDesk peer (see `docs/VERIFICATION.md`). Trusted-device v2 enrollment/reuse/forget and port-forward multiplexing are covered by mock/CLI tests only; no live 1.5.1+ host or 1.5.5 multiplex run is claimed. Note known limitations rather than hiding them: Windows client downloads and `tunnel --once` unsupported, no transfer resume or terminal attach/detach, local timeouts do not cancel remote work, and screenshot/clipboard are explicit one-off operations. Do not publish personal peer IDs, credentials, or unredacted session/config data in reports.

## Read more

- [README.md](README.md) — short human overview: install, quick start, safety notes, config.
- [docs/USAGE.md](docs/USAGE.md) — full command reference, flags, config, JSON, exit codes, limitations, FAQ.
- [SECURITY.md](SECURITY.md) — security boundaries and disclosure.
- [CONTRIBUTING.md](CONTRIBUTING.md) — checks, style, and verification expectations.
- [docs/REMOTE_EXECUTION.md](docs/REMOTE_EXECUTION.md) — policy, audit, hardened `sh`, SSH `ProxyCommand`, staged uploads, fleet runs.
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — upstream version gates and protocol limits (research, not live results).
- [CONTRIBUTORS.md](CONTRIBUTORS.md) — credited contributors and reported live-peer caveats.
