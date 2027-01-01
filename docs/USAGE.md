# rdcli full usage reference

This is the detailed reference moved out of the main README. For install, quick start, and the short overview see [README.md](../README.md). For agent workflows and safety rules see [SKILL.md](../SKILL.md); for hardened automation see [REMOTE_EXECUTION.md](REMOTE_EXECUTION.md).

## Authentication

The public RustDesk server requires a login token. `rdcli` gets one from:

1. `--token` flag
2. `RDC_TOKEN` env var
3. `access_token` in your `config.toml`
4. **The desktop GUI's stored login** (auto-detected from your RustDesk install)

```sh
rdcli auth status        # show stored token/password/trusted-device presence metadata
rdcli auth import-gui    # persist the desktop app's token into rdcli config
rdcli auth set --stdin   # set a token from stdin (prefer over argv)
rdcli auth logout        # clear the stored token (keeps trusted-device credentials)
rdcli auth trust <ref>   # enroll or re-enroll this device with a fresh OTP (also -c <ref>)
rdcli auth forget <ref>  # clear the local trusted-device credential (also -c <ref>)
```

With a token present, `rdcli` performs the full hbbs `KeyExchange` handshake (signed server key + NaCl box session) and sends the token as `PunchHoleRequest.token` — the same flow as the official client.

Saved peer passwords work too: `rdcli` understands the desktop app's encrypted `00...` password blobs (decrypts them with the machine key like the GUI does) as well as plaintext passwords.

Stored tokens are scoped to the configured rendezvous server; automatic GUI-token fallback applies only to the public server. `auth status` reports stored config/GUI token presence, not a live login check or the effective `--token`/`RDC_TOKEN` override. Its JSON schema is version 3 and contains only `logged_in`, optional `source`, `password_set`, and `trusted_devices` (peer count) metadata, with no tokens, scopes, or session handles. Plain output adds `trusted devices: N peer(s)` when any are saved.

Tokens can be set from stdin without exposing them in argv or shell history:

```sh
printf '%s' "$TOKEN" | rdcli auth set --stdin
```

For peer two-factor authentication, supply `--otp <code>` or `RDC_OTP`. The client sends one 6–8 digit code on the authenticated encrypted connection after a peer challenge. The code is never saved; a rejected code requires a new connection with a fresh code. One OTP attempt is allowed per connection even though some hosts permit more. This is separate from the account login token and also applies to `info`, `doctor`, `status`, and `auth trust`. Prefer `RDC_OTP` from a controlled environment or operator input; `--otp` appears in process listings and shell history.

### Trusted-device v2

RustDesk 1.5.1+ hosts with permanent-password primary authentication, 2FA, and trusted devices enabled can remember a trusted device after a successful TOTP challenge. Add `--trust-device` to a command that supplies a 2FA code (`--otp`/`RDC_OTP`) to request enrollment. The client advertises v2 support only on an authenticated encrypted connection with a verified server-signed peer identity key, sends `Auth2FA.trust_this_device=true` only when the host advertised v2 support, validates the returned 32-byte token, and stores it encrypted in config under `trusted_device_token` with a `trusted_device_scope` bound to the normalized rendezvous server and the verified peer identity key.

```sh
RDC_OTP=012345 rdcli -c home-pc doctor --trust-device   # synthetic example; prefer RDC_OTP over --otp
RDC_OTP=012345 rdcli auth trust home-pc                 # explicit enroll/re-enroll
rdcli auth forget home-pc                               # local clear only
```

- Saved trusted-device tokens are reused automatically on later secured logins to the same scope (same normalized server and peer identity key), skipping 2FA when the host accepts them. Normal reuse does not rotate or replace the token. If the host rejects/revokes a stored token, a command without explicit opt-in never mutates config: it reports a fixed hint to supply a fresh `--otp`/`RDC_OTP` (OTP fallback still works), re-enroll with `--trust-device` or `rdcli auth trust <ref>`, or remove the local copy with `rdcli auth forget <ref>`. Only an explicit `--trust-device` attempt (or `rdcli auth forget`) clears the stale local entry, and that conditional clear only removes the exact rejected credential, never a newer same-scope token. Host-side expiry (default 90 days) and revocation remain enforced by the host.
- `--trust-device` is rejected on direct-IP connections. Unsecured or unsigned connections never send trusted-device support or tokens, even with `--yes`; OTP and trusted-device enrollment still require an authenticated encrypted connection. A mismatched scope omits the stored token while still advertising support when eligible. `--trust-device` is also a usage error on local-only `status`, bare command/help groups (`config`, `help`, `completion`, and the root command), `completion` scripts, and commands that do not authenticate to a peer (including `connect`, `disconnect`, `auth status`/`import-gui`/`logout`/`set`/`forget`, `tag`, `devices`, `ping`, `version`, and non-dialing `session`/`job` client subcommands). `auth trust` also rejects the redundant `--trust-device` flag as a usage error. `--help` still prints help and is exempt from `--trust-device` rejection. `exec` and `tunnel` apply trusted-device options per host/dial: `exec --trust-device` enforces `config_write` before selection/dialing and rejects the batch before dialing if any selected peer is a direct IP, recording the first rejected peer and server in the failure audit event; tunnel mappings rebuild options from current config on every probe/mux/legacy/re-probe login, run normal concurrent mapping/legacy dials in parallel, serialize only explicit `--trust-device` enrollment dials with context-aware waiting so cancellation interrupts waiting, and reuse a token enrolled by one mapping/login later without stale conditional-save conflicts. A tunnel-supplied OTP is consumed by the first connection attempt only; later legacy logins without a reusable token fail with the fixed OTP-required error instead of replaying a spent code.
- A peer that returns a normal password success without a 2FA challenge does not issue a token: `--trust-device` on normal commands prints a no-op note only when no stored token was used (not on token reuse), while `rdcli auth trust <ref>` reports an error. A successful enrollment must return a 32-byte token; missing, malformed, or unsolicited tokens fail the login safely. Requesting enrollment when the save callback is unavailable fails with the fixed save error rather than discarding the issued token.
- `auth trust` requires RustDesk 1.5.1+ with permanent-password primary authentication, 2FA, and trusted devices enabled; a fresh OTP (`--otp`/`RDC_OTP`) and an authenticated encrypted connection with verified peer identity; and `config_write` policy plus target policy before dialing. It does not reuse the stored token, so the host must issue an OTP challenge and a new or replacement token; its default diagnostic login may briefly activate desktop capture on the peer (same as `doctor`/`bench`). `auth trust` and `auth forget` accept either a positional reference or global `-c/--connect <ref>`, require exactly one target, and reject the redundant `--trust-device` flag on `auth trust` as a usage error. `auth forget` requires `config_write` and target policy, is local-only (does not contact the peer or revoke the peer-side grant, which remains until revoked or trusted-device settings change), clears both the encrypted credential and any stray `trusted_device_scope`, and prints a reminder. `auth logout` and `disconnect` do not clear trusted-device credentials. Both `auth trust --json` and `auth forget --json` emit a version 1 object with `action`, `peer_id`, and `trusted_device_saved` (no token, blob, or scope).
- Trusted-device tokens are encrypted at rest with the local machine UUID, so config files are not portable between machines. Invalid or tampered stored tokens are ignored with a note rather than failing config load/login. `rdcli` sends empty `hwid` and does not implement legacy trusted-device enrollment or migration. With explicit `--trust-device` (or `auth trust`), a host that does not support v2 or lacks permanent-password/2FA/trusted-device settings produces a fixed unsupported error before any OTP is sent; without that explicit opt-in, a rejected stored token falls back to OTP or the fixed re-enroll/forget hint. Raw token bytes, lower/upper hex, standard/raw/URL base64 forms, the encrypted config blob, and the trusted-device scope are redacted from peer errors, diagnostics/debug output, and audit records.

## Commands

### `rdcli ls <ref> [remote_path]`

List a remote directory, defaulting to the current directory. Hidden entries are excluded unless `--all` or `-a` is supplied.

```sh
rdcli -c home-pc ls
rdcli -c home-pc ls C:/Users/jane --json
rdcli -c home-pc ls C:/Users/jane --all
```

### `rdcli cp [<ref>] <src> <dst> [-r]`

Copy files with an explicit direction: `-d up` uploads, and `-d down` downloads. Direction is required; paths are not used to guess which side is remote.

```sh
rdcli -c home-pc cp -d up --overwrite ./backup.zip C:/Users/jane/Desktop/
rdcli -c home-pc cp -d down C:/Users/jane/Desktop/backup.zip ./
rdcli -c home-pc cp -d up --overwrite -r ./project C:/Users/jane/project
rdcli -c home-pc cp -d up --overwrite --verify --json ./example.py 'C:\work area\renamed.py'
```

- Downloads refuse existing destination files by default. `--overwrite` permits replacement; `--skip` skips existing files. These flags are mutually exclusive.
- Uploads require `--overwrite`, because the peer protocol cannot guarantee atomic no-clobber or skip.
- **Single-file upload:** an existing directory or a trailing separator takes the source basename. Otherwise the destination is the exact filename, even when new. Add a trailing slash to create a new directory. Recursive uploads copy the source contents into the named directory. Windows peers accept either slash style with a drive root. Use exact case. No scp-style guessing: `C:` is not a peer selector.
- The peer must allow directory listings, including hidden entries. The client checks path components, rejects conflicting types and existing `.download`/`.digest` staging, waits for the job acknowledgement and checks final type, size and staging absence. This is not atomic against other writers. Do not run concurrent transfers to the same paths.
- `--verify` requires download permission. It reads each file back through file transfer and compares SHA-256 against the streamed bytes, including for downloads. No shell is opened. A denied, incomplete or mismatched read fails. `--verify` cannot combine with `--skip`. Failure can leave already published files or peer staging. Inspect them before retrying. A peer could still lie about its contents.
- `--include-hidden` includes hidden files and directories. `-r` enables recursive uploads. For downloads use `-r` or a trailing separator to designate a directory even for a one-entry tree.
- `--resume` is unavailable for both directions and is rejected before dialing. The protocol cannot prove remote-prefix freshness. Checkpoint adoption and persisted transfer recovery are not implemented; retry a fresh transfer.

Fresh downloads create an exclusive `.rdcli-download` staging directory with mode `0700` and a `part.download` file with mode `0600`. The client checks ownership, file type, identity and single-link file status before publication. Pre-existing staging from a stale or concurrent job is never adopted or deleted; legacy `.download` and `.download.rdcli` files are left untouched. An abrupt process kill can leave staging behind. Inspect it manually, confirm no transfer is active, and remove only your abandoned staging before retrying.

Downloads fail closed where ownership checks are unavailable, including Windows clients. These checks do not inspect ACL grants or protect against hostile processes running as the same user or with elevated privileges. Local hashing checks staging integrity; it does not provide a remote checksum guarantee.

Progress and completion go to stderr. `--quiet` suppresses both. `--json` emits one v1 summary with `direction`, `files`, `bytes`, `duration_ms`, `success` and `destinations[]` (`path`, `type`, `bytes`, `verification`). Only `sha256_readback` means byte verification. `type_size`, `listing`, `directory`, `local_staging` and `skipped` do not. Failures use the shared error object and a nonzero exit.

### `rdcli mkdir` / `rdcli rm` / `rdcli rename`

```sh
rdcli -c home-pc mkdir C:/Users/jane/work/logs
rdcli -c home-pc rm C:/Users/jane/work/old.txt --confirm-delete
rdcli -c home-pc rm C:/Users/jane/work/empty --dir --confirm-delete
rdcli -c home-pc rename C:/Users/jane/work/old.txt new.txt --overwrite
```

`mkdir` includes missing parents. `rm` requires `--confirm-delete` or `--force`; `--dir` selects an empty directory, and deletion is never recursive. `--force` still reports remote errors. `rename` accepts a new filename within the same directory and requires `--overwrite` for every rename because the peer can replace an existing destination without a no-clobber handshake. Global `--yes` does not authorize deletion or replacement. These commands report peer operation results and support `--json`.

### `rdcli sh [<ref>] [command]`

Open an interactive PTY without a command. One-shot commands use POSIX `sh` on Linux/macOS peers or PowerShell on Windows peers (Windows PowerShell 5.1 or PowerShell 7, whichever RustDesk starts). All require an authenticated, permitted RustDesk terminal. Use `--` before shell text with flags.

```sh
rdcli -c home-pc sh
rdcli -c linux-box sh "uname -a"
rdcli -c linux-box sh --command-timeout 30s "exit 7"
rdcli -c windows-box sh --json -- 'Write-Output "hello"; exit 7'
rdcli -c windows-box sh --script ./report.ps1 --interpreter powershell -- 'one argument'
printf 'printf "%%s" "$1"\n' | rdcli -c linux-box sh --script - --interpreter sh -- 'two words'
printf 'input\n' | rdcli -c 1234567890 sh --stdin "wc -c"
rdcli -c 1234567890 sh --cd /srv/app --env MODE=readonly --env 'DOT=a b' "./run.sh </dev/null" </dev/null
```

One-shot execution waits for an explicit command-completion marker and returns the remote exit status. Output silence no longer ends a command. `--command-timeout` defaults to 5 minutes after opening the terminal; deprecated `--idle` is ignored. PTY output combines stdout and stderr. Disconnects, terminal errors, and unconfirmed completion return errors.

One-shot hardening flags:

- `--stdin` forwards local standard input to the remote command, bounded at 1 MiB and forwarded as data (base64/heredoc) rather than interpolated shell code. It is valid only for one-shot commands.
- `--cd <dir>` runs the command in that remote directory; a failed `cd` or environment setup returns a remote nonzero status instead of continuing elsewhere.
- `--env KEY=VALUE` is repeatable. Names must be valid POSIX identifiers and values are safely single-quoted; invalid names are rejected.

`--script FILE` or `--script -` accepts up to 64 KiB of UTF-8 source. Choose the matching interpreter explicitly. Remaining arguments are literal single-line arguments, not command text. Use stdin for only one of password, source or command input. Interactive mode rejects one-shot options and `--json`. See [interpreter and cleanup limits](REMOTE_EXECUTION.md#hardened-one-shot-sh).

`sh --json` emits one v1 object with `id`, `success`, `output`, `merged`, `duration_ms`, `truncated`, `completion` (`confirmed`, `unknown`, `not_started`), optional `exit_code`, `error` and `failure_kind`. `exec` adds the same fields to each v1 host result. An unknown completion must not be retried automatically. JSON output and scripts stop at 1 MiB of command output. Treat output as untrusted, potentially sensitive data.

There are no attach/detach flags. Persistent reattachment is blocked because upstream can create or remap a terminal instead of attaching only to the requested old session. See [compatibility notes](COMPATIBILITY.md#terminal-reattachment) and the [secure remote-execution playbook](REMOTE_EXECUTION.md#hardened-one-shot-sh).

**Leaving an interactive session.** Type `exit`, or press `Ctrl+Q` to disconnect from your side. `Ctrl+Q` is handled locally, so it works even if the remote shell or the network does not respond. rdcli asks the peer to close the terminal, restores your terminal and exits 0. All other keys, including `Ctrl+C`, go to the peer.

- `--disconnect-key ctrl-<letter>` picks another key, for example if you need `Ctrl+Q` in a remote editor or to resume output after `Ctrl+S`. `--disconnect-key none` sends every key to the peer. Piped input is never searched for the key.
- Disconnecting closes the remote terminal and the programs in it. Use a remote multiplexer such as tmux to keep them running.
- Clear a half-typed command first, for example with `Ctrl+C`. RustDesk up to 1.5.5 sends a final newline when a terminal closes, which [can run it](https://github.com/rustdesk/rustdesk/pull/17884).
- On Windows peers with RustDesk installed as a service, `exit` ends the shell but RustDesk up to 1.5.5 never reports it ([rustdesk/rustdesk#17870](https://github.com/rustdesk/rustdesk/issues/17870)). The session looks frozen; press `Ctrl+Q`.
- **Exit fallback.** For Windows peers reporting RustDesk 1.5.5 or older, rdcli also watches locally when stdin is a terminal: after an Enter-terminated `exit`, `exit <n>` (including negative values) or `logout` line it waits 4s while the peer stays silent apart from the echo and newline of that command, then closes the terminal like `Ctrl+Q` and exits 0 with a note. A prompt, error, other output, or non-Enter typing before the deadline disarms it; pressing Enter again restarts the wait. Keys encoded by Windows 11 console hosts (win32-input-mode), CSI u and xterm modifyOtherKeys are decoded. It is best effort: a program that reads `exit` as plain input and then stays silent can be closed early, and the platform/version gate does not check whether RustDesk runs as a service. `--exit-detect off` disables it, independently of `--disconnect-key none`; set both for no local interception. Piped stdin never arms it. Fixed RustDesk builds (> 1.5.5) and other platforms rely on the peer's close notice.

### `rdcli exec [flags] -- <command...>`

Fleet one-shot execution across selected peers. As with `sh`, the peer selects POSIX `sh` or PowerShell. Select peers that understand the same command language.

```sh
rdcli exec --target 1234567890 --command-timeout 30s --json -- uname -a
rdcli exec --tag prod --online --parallel 4 --command-timeout 5m -- uname -a
```

Select peers with repeatable `--target <ref>`, repeatable `--tag <tag>`, and the `--online` filter (filters tag-selected devices to online peers; at least one `--target` or `--tag` is required). `--parallel N` defaults to 4 and accepts 1–32. `--command-timeout` defaults to 5 minutes. Use `--` before the remote command. Arguments are joined with spaces. For pipelines, quotes, or redirections, pass one quoted argument so remote quoting survives local parsing. Peer IDs are never interpolated into shell code.

Results are deterministic and sorted by ID. `--json` emits one object:

```json
{"version":1,"success":true,"results":[{"id":"1234567890","success":true,"exit_code":0,"output":"...","duration_ms":412}]}
```

Each result has `id`, `success`, `output`, `duration_ms`, and optional `error`; `exit_code` is present only when the remote shell reported a status (transport/connect/timeout failures omit it). Per-host output is capped at 1 MiB; a host exceeding the cap fails with an output-limit error while other hosts continue. Human mode prints a per-host header and that host's output. Aggregate exit status is 0 when all hosts succeed, 1 if any host fails, returns nonzero, or errors, and 2 for usage errors. Per-host remote exit codes (including 1 or 2) remain in the JSON results. A local timeout or disconnect does not guarantee remote process cancellation, and no hosts are retried automatically. Each host independently loads/decrypts its own stored trusted-device token and builds its own conditional save/clear callbacks, so one host's token does not leak to another; a rejected stored token without explicit `--trust-device` leaves config untouched and reports the fixed re-enroll/forget hint while OTP fallback still works. `--trust-device` requires `config_write` policy before selection or any dial, and if any selected host is a direct IP the whole batch fails before workers start. See the [secure remote-execution playbook](REMOTE_EXECUTION.md#fleet-exec).

### `rdcli session` and `rdcli job`

Keep `session open` running in a separate local terminal. Use the exact ID, server, same local user and home on every call. Authentication flags belong only on `open`. The owner rejects `--yes`. Its private local socket holds no reconnect credentials on disk. It keeps the original connection alive, never attaches to a previous terminal or redials.

```sh
rdcli -c "$ID" session open --idle-timeout 5m --json
# In another terminal, set SESSION from the returned session field.
rdcli -c "$ID" session list --json
rdcli -c "$ID" session use "$SESSION" --json -- 'echo ready'
rdcli -c "$ID" job start "$SESSION" --json -- 'echo example'
rdcli -c "$ID" job list "$SESSION"
rdcli -c "$ID" job status "$SESSION" "$JOB" --json
rdcli -c "$ID" job logs "$SESSION" "$JOB"
rdcli -c "$ID" job cancel "$SESSION" "$JOB"
rdcli -c "$ID" session close "$SESSION"
```

One command runs per owner. Busy requests fail without queuing. Use separate owners for parallel jobs. `use` waits and returns the command status. `job start` confirms submission only. Check `state` and nested `result` for completion. `logs` returns merged output up to 1 MiB. The last 16 jobs stay in memory until idle expiry or close. Cancellation stops waiting and retires the terminal. It does not prove remote termination. If the owner dies or loses the connection, treat any unconfirmed job as unknown. No restoration or automatic retries. See [ownership and audit](REMOTE_EXECUTION.md#live-owners).

### `rdcli screenshot [<ref>] --output <file>`

```sh
rdcli -c home-pc screenshot --display 0 --output ./screen.png
rdcli -c home-pc screenshot --output ./screen.png --overwrite --json
```

Request one PNG screenshot. `--display` is zero-based and defaults to 0. `--output` or `-o` is required; stdout image output and `--output -` are unsupported. The parent directory must exist. Existing output files require `--overwrite`, and non-regular output files are rejected. `--json` returns metadata, not image bytes.

The implementation requires a peer reporting RustDesk 1.4.0 or later, an available display, and working capture permissions. It subscribes to the selected display and validates the returned PNG. This source-level gate is not a claim of live compatibility.

### `rdcli clipboard get` / `rdcli clipboard set`

```sh
rdcli -c home-pc clipboard get --timeout 15s
rdcli -c home-pc clipboard set "explicit text"
printf 'explicit text' | rdcli -c home-pc clipboard set --stdin
```

Text must be UTF-8 and at most 1 MiB. The commands never access the local OS clipboard. `get` waits for one remote text update, not a guaranteed snapshot. An unchanged or empty clipboard can time out; timeout does not mean the clipboard is empty. Reads require remote clipboard and keyboard permission and can be suppressed by one-way policy. Plain output preserves the text without adding a newline; `--json` returns a `text` field.

`set` accepts exactly one text argument or `--stdin`, including empty text. Older peers may ignore empty text. Success means the text was **submitted**, not that the remote clipboard changed. JSON reports `status: "submitted"` and `acknowledged: false`.

Clipboard commands use a default desktop session, which may briefly activate remote video capture before subscriptions are disabled. They do not provide background clipboard synchronization.

### `rdcli status [<ref>]`

```sh
rdcli status
rdcli status home-pc
rdcli -c home-pc status --json
```

Print a read-only health snapshot: CLI version, config path and file state, desktop GUI login token presence, and peer count. With a peer ref it adds the configured name, tags, saved-password presence, saved trusted-device credential presence (`trusted_device_saved`, refreshed to the final config state after probe callbacks), `allow_insecure`, target kind (direct IP or RustDesk ID), reachability, and a probe result. It never prints passwords, tokens, scopes, or file contents. Status modifies no local or remote state unless `--trust-device` is explicitly passed (then `config_write` policy is enforced before dialing and the command may clear a rejected stored credential and enroll a replacement); without it, a rejected stored trusted-device credential is reported and hinted but not cleared from config. Other read-only commands (`info`, `doctor`, `bench`) similarly never clear stored credentials without `--trust-device`.

Reachability uses a TCP connect for direct-IP targets and a rendezvous online query for RustDesk IDs, bounded by `--timeout`. When reachable and allowed by the resolved dial consent, it runs the same probe as `info`/`doctor`. An insecure direct peer without `--yes` or `allow_insecure = true` is reported as `probe: skipped` with a hint instead of failing, and policy denials fail before network access. Plain output is deterministic `key: value` lines followed by a `Hints:` block; `--json` emits one schema-version-1 object where `ok` reflects the health result. Exit 0 means the config is usable (state `ok` or `missing`) and, for a peer, it was reachable and the probe succeeded (a probe skipped only for missing direct-IP consent also exits 0); exit 1 means the config is unreadable, unusable, or fails to parse, or the peer is offline, unreachable, or the probe failed; exit 2 is a usage error. The probe makes no screenshot request, but its default desktop session may briefly activate capture on the peer like `info`/`doctor`. It does not test terminal, file, clipboard, screenshot, or tunnel permissions or modify local or remote state. Reachability, transport, and peer details are point-in-time observations, not guarantees.

### `rdcli info [<ref>]` / `rdcli doctor [<ref>]`

```sh
rdcli -c home-pc info --json
rdcli -c home-pc doctor
```

Run `rdcli status [<ref>]` first for a read-only local and reachability snapshot; `info` and `doctor` are the full live connection probes. Both commands connect to one peer, authenticate, report the connection and peer information, and close the session. They are networked probes, not local-only checks. Output includes transport, security state, advertised capabilities, observed permissions, and failure stage; missing observations remain unknown. Both support `--json` and peer `--otp`/`RDC_OTP`.

Success does not establish permission to transfer files, run terminals, or open tunnels. `--timeout` applies to each connection phase and separately to authentication. The probe makes no screenshot request and retains no screen content, but its default desktop session may briefly activate capture on the peer. Capabilities (`privacy_mode`, `terminal`, and `port_forward_mux`) report `advertised` or `not_advertised` from the probed connection's `PeerInfo` features (`unknown` when `PeerInfo` or features are absent). Diagnostics uses a default connection, so `port_forward_mux` is normally `not_advertised` or `unknown` on a diagnostic probe and is meaningful only for port-forward connections. An empty `Misc.CloseReason` is treated as a peer close (fast `peer_closed` failure).

Diagnostics expose a fixed failure code and message. Relevant codes include `otp_required`, `otp_failed`, `otp_rejected`, `policy_denied`, `debug_enabled`, trusted-device `trusted_device_unsupported`, `trusted_device_rejected`, `trusted_device_invalid`, `trusted_device_save_failed`, `trusted_device_clear_failed`, and `rate_limited` for host throttling. `status --json` reports the same code as `probe_error_code` and adds re-enroll/forget, OTP, or wait hints; read-only probes do not clear stored credentials without explicit `--trust-device`.

### `rdcli bench <ref> [--samples N]`

```sh
rdcli -c home-pc bench
rdcli -c home-pc bench --samples 10
rdcli -c home-pc bench --samples 5 --json
```

Measure one connection and round-trip latency to a peer. `bench` connects once with the default diagnostic login, records `connect_ms` for dialing, the secure handshake, and login, then sends `--samples` (default 5, range 1–50) `TestDelay` keepalive round trips and waits for each echo. `--timeout` bounds the whole benchmark, including every sample. It is read-only apart from those `TestDelay` keepalives and the default diagnostic login, which may briefly start desktop capture on the peer like `doctor`; it opens no shell, terminal, file transfer, tunnel, clipboard, or screenshot request. Results are observations of one moment, not guarantees about peer or link health.

Plain output is deterministic `key: value` lines:

```text
version: 1
id: 1234567890
transport: direct
secured: true
connect_ms: 42.1
samples: 5
rtt_min_ms: 12.4
rtt_p50_ms: 13.0
rtt_p95_ms: 18.7
rtt_max_ms: 18.7
rtt_samples_ms: 12.4, 13.0, 12.8, 13.2, 18.7
```

`transport` is `direct` or `relay` as observed while dialing. Latencies are milliseconds rounded to one decimal place; percentiles use nearest-rank order statistics. `--json` emits one v1 object with fields `version`, `id`, `transport`, `secured`, `connect_ms`, `samples`, `rtt_min_ms`, `rtt_p50_ms`, `rtt_p95_ms`, `rtt_max_ms`, and `rtt_samples_ms`. Failures use the shared structured error object and exit 1; invalid `--samples` is a usage error (exit 2). Insecure direct connections still require `--yes`, per-peer `allow_insecure`, and policy permission.

### `rdcli tunnel <ref> -L <lport>:<rhost>:<rport> [--once]`

TCP port forwarding through one peer. Listener mode can bind multiple forwards; `--once` becomes a single stdin/stdout byte pipe suitable for `ssh -o ProxyCommand`.

```sh
rdcli -c home-pc tunnel -L 3389:localhost:3389      # RDP through the peer
rdcli -c home-pc tunnel -L 3389:localhost:3389 -L 8080:localhost:80
rdcli -c home-pc tunnel --once --to localhost:22    # single stream, pipes stdin/stdout
rdcli -c home-pc tunnel --once -L 0:localhost:22    # equivalent legacy form
ssh -o ProxyCommand="rdcli -c home-pc tunnel --once --to localhost:22" host
```

`-L` is repeatable in listener mode and duplicate local bind addresses are rejected. `--bind <ip>` overrides the default loopback bind `127.0.0.1`; a non-loopback bind prints a warning because it exposes forwarded services to other hosts. `--max-connections` defaults to 128 and closes excess local connections; an accept error on any listener stops the listener set. `--once` requires exactly one of `--to <host:port>` or `-L`, rejects `--bind`, and pipes stdin/stdout. Per-connection tunnel errors are logged to stderr.

Listener mode probes multiplex support on the first local connection to each `-L` mapping (an authenticated login asking for multiplexed forwarding). Peers that advertise port-forward multiplexing share one authenticated connection per mapping across local accepts, with per-channel flow control and up to 256 concurrently open channels per mapping; the 257th channel is refused while the mapping stays usable. Each mapping has one fixed target (`rhost:rport`); connections are never shared across mappings with different targets. Older peers that do not advertise multiplexing are kept on a raw tunnel per local accept after the initial probe raw-connects the target on the same connection, and the mapping latches legacy mode for its remaining lifetime: later accepts use legacy logins without asking for multiplexing. `--once` always uses the single legacy raw tunnel (no multiplex probe). A failed probe is logged and retried on the next local accept; local accepts already waiting on that probe receive the same failure instead of each retrying. If a mux connection dies, the next accept probes again. Refusals such as tunnel permission denial or an unreachable target are reported for that channel without falling back to legacy mode. Closing either side closes the whole channel (no TCP half-close); a peer Close drains frames already accepted before local EOF. Context cancellation remains observed until both pipe goroutines finish even after a peer Close retaining data, closes the local stream promptly to abort blocked local I/O, discards queued frames, and sends Close when the peer has not already closed; write-loop cancellation is synchronized with frame dequeue/write so no Data/Open frame is sent after cancellation (a single Close notification may still be sent). Refusals, window violations, and tunnel failures discard queued frames. Closing a local connection after raw legacy fallback ends that legacy tunnel. Every mapping/accept/re-probe login rebuilds dial options from current config/flags: normal mapping and legacy dials run concurrently, while explicit `--trust-device` enrollment dials serialize with context-aware waiting; a token enrolled by one mapping/login is reused by later dials without stale conditional-save conflicts, and explicit `--trust-device` semantics stay per dial. A supplied OTP is consumed after the first connection attempt only (never replayed across legacy accepts or re-probes); if a later connection needs 2FA and no reusable token exists it fails with the fixed `peer 2FA required` error, so enroll a trusted device or restart with a fresh OTP. `rdcli` echoes peer `TestDelay` keepalives and sends a client-originated `TestDelay` after about 10 seconds without inbound traffic (continuous outbound data does not suppress keepalives); any inbound frame renews the 18-second read deadline, so a dead or non-responsive peer ends the tunnel with a timeout. Inbound window updates use a threshold derived from the effective advertised receive window (half the window, at least 64 bytes, at most the standard 128 KiB) so smaller peer windows replenish credit before exhaustion. Multiplex queues are bounded: 128 ordered data/open/close frames, 256 control frames (window updates and keepalives), and at most 16 queued `TestDelay` echoes of up to 512 bytes each; oversized or excess echoes are dropped without stalling reads. Verification uses synthetic mock peers only: unit mux tests use preinstalled-key encrypted `SecureConn` framing, CLI listener tests use plaintext direct-IP loopback mocks, and integration tunnel tests use generated-key encrypted mock rendezvous/relay sessions. No live peer multiplex run is claimed.

### `rdcli devices` / `rdcli tag`

Address book and local tags.

```sh
rdcli devices                     # table: ID NAME TAGS ONLINE PLATFORM LAST_SEEN
rdcli devices --online --tag prod
rdcli devices search home --json
rdcli tag add 1234567890 prod
rdcli tag rm 1234567890 prod
rdcli tag ls
```

### `rdcli connect` / `rdcli disconnect`

Save/forget peer passwords in config (supports id, name, or tag refs).

```sh
rdcli connect home-pc -p "your-password"
printf '%s' "$PW" | rdcli connect home-pc --password-stdin
rdcli connect home-pc --password-file /run/secrets/peer-pw
rdcli connect 1234567890          # uses RDC_PASSWORD without prompting
rdcli connect home-pc --clear     # explicitly forget a saved password
rdcli disconnect home-pc
```

In a terminal, `connect` prompts for a hidden password when no secret is supplied. Without a TTY and without a secret, it exits 2 and leaves the config unchanged. `--password`, `--password-stdin`, and `--password-file` are mutually exclusive; password files must be regular files no larger than 64 KiB, and one trailing newline is removed from stdin/file input. An explicit empty `--password ""` disables `RDC_PASSWORD` and saved-password fallback for that invocation.

### `rdcli config path` / `rdcli config check`

```sh
rdcli config path
rdcli config check
rdcli config check --json
```

Report the effective config path and file type/mode/owner without printing file contents. `config check` reports missing files and permission, symlink, non-regular, or oversize problems. `config.Load` refuses symlinks, non-regular files, files over 1 MiB, and (on Unix) any group/other permission bits with a `chmod 600` remediation; existing configs must be private (0600).

### `rdcli ping <ref>`

Online check via the rendezvous server (exit 0 = online, 1 = offline).

## WebSocket rendezvous servers

`--server`, `RDC_SERVER`, and config `server` accept `ws://` or `wss://` URLs, in addition to `host:port`. `http://`/`https://` are mapped to `ws://`/`wss://`; a URL without a path defaults to `/ws/id`. `rdcli` requires TLS certificate verification for `wss://`, rejects credentials in the URL, and treats each binary WebSocket message as a raw serialized `RendezvousMessage` protobuf (matching RustDesk/hbbs `ws/id` framing). This is intended for direct-only rendezvous servers such as [4nkitd/rustdesk-rendezvous-cf](https://github.com/4nkitd/rustdesk-rendezvous-cf):

```sh
SERVER="wss://rustdesk-rendezvous.4nkitd.workers.dev/ws/id"
KEY="CuZ8ZQjB71VzBNDafztPQoyVdFDTHBazVFaa64hxPdM="
rdcli ping 1234567890 --server "$SERVER" --key "$KEY"
```

or config:

```toml
server = "wss://rustdesk-rendezvous.4nkitd.workers.dev/ws/id"
key = "CuZ8ZQjB71VzBNDafztPQoyVdFDTHBazVFaa64hxPdM="
```

Behavior and limits:

- `--key`/`RDC_KEY`/config `key` is the rendezvous server's base64 Ed25519 public key; the server signs the peer's identity and `rdcli` verifies it before the encrypted peer handshake. Plain `host:port` servers keep their existing licence-key behavior.
- `--relay` and automatic relay fallback are not available: `RequestRelay` receives a direct-only refusal and `rdcli` returns the direct-only error instead of silently dialing the relay port.
- No UDP online probe or NAT-type probe is attempted; `TestNATType` reports `UNKNOWN_NAT`. `Ping`/online queries and `PunchHoleRequest`/online responses use the WebSocket connection; `rdcli` then connects directly to the returned target address on TCP. A target must be reachable there (port-forward, LAN, or a registration `?addr=ip[:port]` such as Tailscale).
- The TLS transport protects WebSocket rendezvous traffic; unlike TCP hbbs rendezvous, no separate SecureConn/TCP negotiation is performed. Peer login and data stay encrypted by the RustDesk SecureConn handshake.
- Trusted-device scope, token/key config scoping, and policy `allowed_servers` normalize WS URLs (lowercase scheme/host, default `/ws/id`), so `--server wss://Host` matches config `server = "wss://host/ws/id"`.
- The Cloudflare Worker returns the registered target's observed IP and `DIRECT_PORT` (default 21118) or its explicit `?addr=` override; it does not resolve hostnames, perform NAT hole punching, or relay. See the Worker README for security notes (anyone knowing an ID can query an online peer's address unless `LICENCE_KEY` is configured).
- Latency benchmark (2027-01-02, macOS arm64, India network, Cloudflare colo `SIN`, public `rs-ny` in New York, 20 samples): Worker WSS was within roughly 3-12% of public `rs-ny` WSS (online RTT 164.4 ms vs 152.0 ms; cold online query 701.5 ms vs 626.2 ms) and ~1.5-1.7x slower cold than public TCP (`rs-ny:21116`, 318.7 ms) due to the TLS+WebSocket handshake per operation. Treat the Worker as a direct-only backup/private rendezvous, not a latency win.

## Common flags

| Flag | Env | Description |
|---|---|---|
| `-c, --connect <ref>` | | Machine ref: id, name, or tag |
| `--version` | | Print CLI version (root flag) |
| `--password <pw>` | `RDC_PASSWORD` | Peer password; an explicit empty `--password ""` suppresses env/config fallback |
| `--password-stdin` | | Read peer password from stdin (one trailing newline removed) |
| `--password-file <path>` | | Read peer password from a regular file (one trailing newline removed) |
| `--otp <code>` | `RDC_OTP` | Peer 2FA code; never saved |
| `--trust-device` | | Explicitly opt in to enrollment or clearing/re-enrolling a rejected stored credential during a 2FA challenge (requires an encrypted, verified connection; rejected on direct IP, local-only `status`, bare help groups/`help`/`completion`, redundant on `auth trust`, and unsupported by non-dialing commands; requires `config_write` policy). Other commands never mutate trusted-device config. |
| `--token <tok>` | `RDC_TOKEN` | Login token (falls back to config / GUI) |
| `--server <host:port\|url>` | `RDC_SERVER` | Rendezvous server: `host:port` or `ws://`/`wss://` URL (default: rs-ny.rustdesk.com:21116) |
| `--key <key>` | `RDC_KEY` | Licence key for self-hosted servers, or Ed25519 public key for a WebSocket rendezvous server |
| `--relay` | | Force relay, skip hole punching |
| `--yes` | | Allow unsigned, unencrypted connections on a trusted network; not deletion/overwrite consent. For one direct-IP peer, see [`allow_insecure`](#insecure-direct-connections) |
| `--json` | | JSON output for commands that implement it; see below |
| `--policy <path>` | `RDC_POLICY` | Strict JSON policy (schema v1); violations fail before dialing or mutation |
| `--audit-log <path>` | `RDC_AUDIT_LOG` | Append JSONL audit log (new files 0600; refuses symlinks, non-regular, or group/other-accessible files) |
| `--timeout <duration>` | | Connect timeout (default 10s). Downloads also abort after this long without peer data, but never sooner than 60s, the longest the RustDesk client waits |

## Policy and audit

Global flags constrain and record commands:

| Flag | Env | Description |
|---|---|---|
| `--policy <path>` | `RDC_POLICY` | Strict JSON policy, schema version 1 |
| `--audit-log <path>` | `RDC_AUDIT_LOG` | Append JSONL audit records |

A policy is strict JSON with `version: 1`, `allowed_servers`, `allowed_peers`, `allowed_tags`, `read_only`, and `allow_*` booleans: `allow_exec`, `allow_tunnel`, `allow_copy`, `allow_file_mutation`, `allow_screenshot`, `allow_clipboard_get`, `allow_clipboard_set`, `allow_config_write`, and `allow_insecure`. `allow_insecure` defaults to `false`; all other `allow_*` flags default to `true`. Allowlist arrays, when present, must be non-empty. `read_only` denies `exec`, `tunnel`, `copy`, file mutation, `clipboard_set`, and config writes (including `auth trust`, `auth forget`, `auth set`/`logout`, `connect`, `disconnect`, `tag` writes, and `import-gui`); read commands (`ls`, `ping`, `status`, `bench`, `info`/`doctor`, `devices`, `tag ls`, `auth status`) remain allowed subject to server/peer policy and are audited. `status --trust-device` requires `config_write` because it may clear or enroll a credential.

`allowed_servers` restricts the rendezvous server and, when `api_server`/`api_username`/`api_password` are configured, the API server host:port (include its explicit default port such as `:443` or `:80` when a server allowlist is active). `allowed_tags` evaluates local config tags; `exec --tag` selects devices from the local/address-book source, so a tag present only in the address book does not satisfy `allowed_tags` unless the peer is in `allowed_peers` or locally tagged. `import-gui` preflights every imported/migrated ID against the original config and rejects the whole import before mutation if policy would be violated. Policy violations fail before dialing or mutating anything; `info`/`doctor` policy denials report code `policy_denied` with exit 1.

Audit logs append JSONL records shaped `{"version":1,"time":"...","action":"...","outcome":"..."}` with optional `peer_id`, `server`, `exit_code`, `error`, and `duration_ms`. Action commands write a `started` record before dialing/mutating and a completion record (`success`, `failure`, or `denied`) afterward; `auth trust` and `auth forget` use audit actions `auth_trust` and `auth_forget`. An invalid/unwritable audit path aborts before the action. New logs are created with mode `0600`; existing logs must also be private (group/other bits are rejected with a `chmod 600` remediation), and symlinks or non-regular files are refused. Records omit secrets (including short, escaped, file/stdin, and GUI-fallback values, trusted-device token forms, encrypted config blobs, and scopes) while sanitizing control characters. See the [secure remote-execution playbook](REMOTE_EXECUTION.md#policy-and-audit) for schemas, examples, and SSH, staging, and fleet procedures.

## JSON output

Commands with structured output (`devices`, `devices search`, `tag ls`, `ping`, `status`, `bench`, `ls`, `cp`, `mkdir`/`rm`/`rename`, `screenshot`, `clipboard`, `info`/`doctor`, `exec`, `auth status`, `auth trust`, `auth forget`, `version`, `config check`) emit JSON on stdout with `--json`. `version --json` includes schema version, CLI version, Go version, OS, and architecture. `auth status` uses schema version 3 with credential-presence metadata only (`logged_in`, optional `source`, `password_set`, `trusted_devices`; no tokens). `status` peer objects include `trusted_device_saved` as a boolean presence flag refreshed after probe callbacks. `auth trust`/`auth forget --json` emit a version 1 object with `action`, `peer_id`, and `trusted_device_saved`; neither includes tokens, encrypted blobs, or scopes. Commands that route failures through the shared error path emit `{"version":1,"success":false,"error":"..."}` on stdout as well as the human message on stderr and a nonzero exit; command-specific failure schemas retain their operation/success/error fields. An offline `ping` is a normal probe result (exit 1) with no error object. `exec --json` emits its results object with `success:false` and aggregate exit 1 when any host fails. If writing JSON itself fails, output can be partial and the write error is reported on stderr.

One-shot `sh`, `session` and `job` also support `--json`. Interactive `sh` and `tunnel --once` are streams. `cp` progress and completion go to stderr.

Example `devices --json` output:

```json
{"version":1,"devices":[{"id":"1234567890","name":"home-pc","tags":["windows"],"online":true,"platform":"Windows","last_seen":"","source":"local"}]}
```

Example `ls --json` output:

```json
{"version":1,"path":"C:/Users/jane","entries":[{"name":"Desktop","type":"dir","size":0,"modified_time":1755317100,"is_hidden":false}]}
```

## Config

`~/.config/rdcli/config.toml` (override with `$RDC_CONFIG`):

```toml
server = ""               # empty = public rustdesk.com servers; host:port or ws(s):// URL
key = ""                  # self-hosted licence key, or WebSocket server Ed25519 public key
access_token = ""         # public-server login token (see `rdcli auth`)

api_server = ""           # self-hosted Pro API base URL (address book)
api_username = ""
api_password = ""

[peers."1234567890"]
password = "00AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
name = "home-pc"
# optional, set by authenticated trusted-device v2 enrollment
# trusted_device_token = "00..."          # secretbox-encrypted 32-byte token (machine UUID key)
# trusted_device_scope = "v2|<normalized server>|<sha256(peer identity key)>"

[peers."192.0.2.10"]
password = "your-password"
name = "home-vpn"
allow_insecure = true     # optional, default false; direct-IP peers only

[tags]
"1234567890" = ["windows", "prod"]
```

`rdcli import-gui` populates peers from your desktop app automatically. A peer's name is the alias set in the app, or `username-hostname` without one. The config file is written with `0600` permissions. On load, rdcli requires a regular file at the config path (symlinks are rejected), caps it at 1 MiB, and on Unix rejects group/other permission bits with a `chmod 600` remediation; use `rdcli config check` to inspect it. Trusted-device token/scope keys are omitted when empty. All in-process config writers — trusted-device callbacks, `connect`, `disconnect`, `auth set`/`logout`, `tag add`/`rm`, and `import-gui` — use the same re-read/modify/save helper serialized by an in-process mutex, so concurrent writers in one process do not clobber newly enrolled credentials. `config.Load` and `Save`/`Update` share an in-process RWMutex so concurrent readers see consistent files without spurious changed-while-reading failures; there is no cross-process lock, so concurrent rdcli processes can lose updates. `import-gui` preserves a migrated encoded peer's `trusted_device_token`/`trusted_device_scope` when the decoded entry lacks them, without overwriting a newer decoded credential. Saving replaces the file atomically with mode `0600` but rewrites the normalized known fields, dropping comments and unknown keys. Trusted-device tokens are encrypted with the local machine UUID, so copying the config does not carry a usable trusted-device credential to another machine.

### Insecure direct connections

A direct-IP connection skips the rendezvous server, so RustDesk neither encrypts it nor proves the peer's identity. rdcli refuses one unless you pass `--yes` or set `allow_insecure = true` for that peer.

- The setting applies to that exact configured ID, however you select it: by ID, name or tag. `192.0.2.10` does not cover `192.0.2.10:21118` or any other peer.
- It is ignored for RustDesk IDs. Those connections still require a verified identity or an explicit `--yes`.
- It is not deletion or overwrite consent. A policy without `"allow_insecure": true` still denies the connection, and `session open` still requires verified transport.
- **You are responsible for the transport.** Set it only where something else encrypts and authenticates the path, such as a WireGuard or Tailscale tunnel. rdcli does not check this, and it still warns on every connection. Without such a tunnel, anyone on the path can read and alter the session, pose as the peer and use your login to open their own session.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Runtime / auth / network error |
| 2 | Usage error |

Confirmed remote shell exit statuses are returned as-is, including 1 or 2. A shell's nonzero exit can therefore overlap the CLI error codes above. `exec` aggregates to 0 (all hosts succeeded), 1 (any failure, nonzero exit, or error), or 2 (usage); inspect `results[].exit_code` for per-host status. Transport failure or unconfirmed command completion is an error, not successful shell completion. A local timeout or disconnect does not guarantee remote process cancellation.

## Limitations

- Full video/audio streaming remains deferred. Screenshot capture and explicit text clipboard commands do not provide continuous screen sharing or clipboard synchronization.
- Direct hole punching uses TCP. Some peers need relay fallback, which depends on relay availability, authentication, and network access. `--relay` forces a relay attempt, not a successful connection. WebSocket rendezvous servers (`ws://`/`wss://`) are direct-only: no relay, no NAT probing, and targets must be reachable at the direct address returned by the server.
- Terminal sessions require advertised terminal support and permission. No persistent attach/detach is implemented. Windows peers need an interactive PowerShell terminal, not `cmd.exe`.
- Local timeouts and disconnects do not guarantee remote process cancellation. `exec` and `sh --command-timeout` bound waiting for completion, not remote execution. See the [secure remote-execution playbook](REMOTE_EXECUTION.md).
- Windows client downloads and `tunnel --once` remain unsupported.
- **Public server needs a login token** — same as the official client since RustDesk enabled mandatory login.
- Trusted-device v2 support requires a RustDesk 1.5.1+ host with permanent-password login, 2FA, and trusted devices enabled. Direct-IP tokens are intentionally rejected by rdcli even though newer upstream clients allow a cleartext direct-IP exception. Legacy `hwid` enrollment/migration is not implemented. Local `auth forget` does not revoke the host-side grant, and tokens encrypted with the machine UUID are not portable across machines. Enrollment and mux behavior are covered by mock/CLI tests only; no live peer run is claimed.
- Listener `tunnel` multiplexing requires RustDesk 1.5.0+ and one fixed `rhost:rport` target per `-L` mapping. Older peers latch a legacy raw tunnel per accept on that mapping, `--once` is always legacy, channels have no TCP half-close, and multiplex behavior is mock-tested only (no live peer multiplex run claimed).
- **Not affiliated with RustDesk.** An independent, clean-room-ish port of the wire protocol (see License).

## FAQ

**Is this an official RustDesk tool?**
No. It's an independent CLI that interoperates with the RustDesk ecosystem (public servers, self-hosted hbbs/hbbr, and the official desktop client).

**Is rdcli the "Go Client" botnet?**
No. That's a separate ~2M-IP credential attack reported in [rustdesk/rustdesk#14167](https://github.com/rustdesk/rustdesk/discussions/14167). rdcli is fully auditable AGPL-3.0 source, connects only to IDs/names/tags you explicitly pass, and has no scanning or brute-force functionality. Contributions and security reviews are welcome so the code stays trustworthy.

**Can I use it with my self-hosted RustDesk server?**
Yes — pass `--server <host:port>` and `--key <licence-key>`, or set them in config. Self-hosted Pro address books work via `api_server`/`api_username`/`api_password`.

**Do I need the RustDesk GUI installed?**
No. The GUI is optional — `import-gui` is a convenience to reuse an existing login and saved passwords. Everything works standalone with `--token`/`RDC_TOKEN`.

**Is it safe to store passwords in config?**
The config file is written with `0600` permissions, and rdcli refuses to load a config with group/other access or a symlink; run `rdcli config check` to inspect mode/owner without printing contents. Passwords supplied to `connect` are stored as plaintext; imported GUI credentials may be encrypted `00...` blobs that rdcli decrypts for authentication. Treat the config as a credential file, not an encrypted password vault.

**Why AGPL-3.0?**
The wire protocol details were ported from the AGPL-licensed RustDesk sources, so rdcli is AGPL-3.0 too. That's the correct and honest license for this project.

## Protocol notes

- **Framing**: variable-length little-endian header of 1–4 bytes; bottom 2 bits encode header length minus one, and the remaining bits encode payload length.
- **Crypto**: NaCl `box` for key exchange, `secretbox` for streams with sequential nonces; Ed25519 server-signed identity blobs (signature-first layout, like sodiumoxide `sign::sign`).
- **Rendezvous**: `PunchHoleRequest` over TCP (framed, token-authenticated via hbbs `KeyExchange`) or over WebSocket (`ws://`/`wss://`, binary `RendezvousMessage` per WS message, TLS-protected, direct-only without relay or NAT probing). Direct connections and relay fallback depend on server and network conditions.
- **Login**: password hashed `sha256(sha256(pw+salt)+challenge)`; supports the GUI's encrypted `00`-prefixed password blobs.
