# Changelog

## Unreleased

### Authentication

- Trusted-device v2 + 2FA enrollment (RustDesk 1.5.1+ hosts with permanent-password primary auth, 2FA, and trusted devices enabled): `--trust-device` requests enrollment during a 2FA challenge, `rdcli auth trust <ref>` enrolls/re-enrolls explicitly using a normal authenticated login (works even with `RDC_DEBUG=1` without weakening diagnostics' debug guard) and reports a fixed error if a host returns no credential, `rdcli auth forget <ref>` clears only the local credential, and saved tokens are reused automatically on secured connections to the same normalized server + verified peer identity key. `auth trust`/`auth forget` have prerequisite/local-only Long help, audit actions `auth_trust`/`auth_forget`, and version 1 `--json` results. Tokens are stored encrypted in `[peers."<id>"]` as `trusted_device_token` and `trusted_device_scope` (mode `0600` preserved; updates use an in-process serialized re-read/modify/save helper only; there is no cross-process lock, and saves drop comments/unknown keys). A rejected stored token is cleared only on explicit `--trust-device` or `auth forget`; other commands, including read-only `status`, `info`, `doctor`, and `bench` without explicit `--trust-device`, never mutate config and report a fixed re-enroll/forget hint, while OTP fallback still works. Conditional clear matches the exact rejected ciphertext blob and scope, preserving a newer same-scope token. Clear failures use distinct fixed `trusted_device_clear_failed` text rather than the save error. `auth status` is schema version 3 with a `trusted_devices` count and no token/scope values; `status` reports `trusted_device_saved` refreshed after probe callbacks (including failed clears) with trusted-device hints. Diagnostics map direct/unsupported trusted-device errors to specific `trusted_device_*` codes and host rate limits to fixed `rate_limited` messages. Trusted-device error messages are fixed safe text, known host errors are mapped, and tokens/token forms (raw, lower/upper hex, standard/raw-standard/URL/raw-URL base64), the encrypted config blob, and the trusted-device scope are redacted from peer errors, diagnostics/debug output, and audit records. `--trust-device` is a usage error on local-only `status` and non-dialing commands (including `session use`/`list`/`close`); peer `status --trust-device` is allowed and requires `config_write`. Limits: covered by protocol-source research and mock-peer tests only (no live peer run); encryption at rest uses the local machine UUID so config is not portable; no legacy `hwid` enrollment/migration; local `auth forget` does not revoke the host-side grant; host expiry/revocation remains authoritative; one OTP attempt per connection; `--trust-device` is intentionally rejected on direct-IP/unsecured connections and unsecured/unsigned connections never advertise or send trusted-device data.

### Tunnels

- Listener-mode `rdcli tunnel -L ...` now negotiates RustDesk port-forward multiplexing (`PortForward{multiplex:true}` + `PeerInfo.features.port_forward_mux`) and shares one authenticated connection per `-L` mapping across local accepts, with per-channel window flow control, refusal reporting per channel, and up to 256 concurrent channels per mapping (the 257th open is refused while the mapping stays usable). Peers without the feature keep working through the same raw connection for the first accept, then latch legacy logins on later accepts for that mapping; a failed probe is shared by concurrent waiters without latching, a probe refusal is reported without legacy fallback, and a dead mux re-probes on the next accept. `--once` remains legacy. Closing either side closes the whole channel (no TCP half-close); peer Close drains already-accepted frames before local EOF, partial reads release each frame's window charge once, and clean peer Close returns an error from blocked `Write` while leaving `Pipe` clean. The mux echoes peer keepalives and sends client-originated `TestDelay` keepalives after ~10s idle within an 18s read timeout, with bounded control/echo queues and a 512-byte echo cap. A mapping targets only its configured `rhost:rport`. Verified with synthetic mock peers and CLI/integration tests only (unit mux fixtures use preinstalled-key encrypted `SecureConn` framing; CLI listener tests use plaintext direct-IP loopback mocks; integration tunnel tests use generated-key encrypted mock rendezvous/relay sessions); no live RustDesk 1.5.5 peer multiplex run is claimed, and multiplexing across different targets is not supported by design.

### Shell

- Interactive `sh` to Windows peers reporting RustDesk 1.5.5 or older falls back to a local close when the peer never reports the shell exit (`exit`/`exit <n>`/`logout` followed by 4s of peer silence, apart from that command's echo and newline). This works around rustdesk/rustdesk#17870, fixed upstream after 1.5.5 in rustdesk/rustdesk#17884. Prompts, other output, or non-Enter typing disarm it; Enter restarts the wait; win32-input-mode, CSI u and modifyOtherKeys input are decoded. `--exit-detect off` disables it, independently of `--disconnect-key none`; piped stdin and fixed peers never arm it. Covered by unit tests; not yet run against a live Windows service peer. `Ctrl+Q` remains the immediate manual disconnect.

## v0.6.0

### Diagnostics and agents

- `rdcli status [<ref>]` prints a read-only snapshot: CLI version, config path and file state, desktop GUI login token presence, peer count, and for one peer its name, saved-password presence, `allow_insecure`, tags, target kind, reachability, and consent-aware probe. Plain output is deterministic `key: value` lines ending in `Hints:`; `--json` is schema version 1. Exit 0 requires a usable config (`ok` or `missing`) and, with a peer, reachability plus a successful probe (a probe skipped only for missing direct-IP consent also exits 0); exit 1 covers an unreadable, too-open, symlinked, oversized or unparsable config, or an offline/unreachable peer, or a failed probe. It never prints passwords, tokens, or file contents and changes no local or remote state; the probe's default session may briefly activate capture on the peer like `info`/`doctor`.
- `rdcli bench <ref> [--samples N]` measures one connection: `connect_ms` through login, then `TestDelay` round trips (default 5, range 1–50) reported as min/p50/p95/max and per-sample milliseconds. `--timeout` bounds the whole run. It opens no shell, file transfer, tunnel, clipboard, or screenshot request; the default diagnostic login may briefly activate capture on the peer like `doctor`.
- Added [SKILL.md](SKILL.md), an agent playbook covering install, discovery, safety rules, recipes, output contract, and troubleshooting, linked from the README.

### Windows

- `import-gui` finds `%APPDATA%\RustDesk\config\peers`, decrypts saved passwords with the machine GUID from the registry, reads pre-1.4.7 password blobs, names peers after their RustDesk alias, and finds `RustDesk_local.toml` in the config directory. Login tokens and old password formats were checked against synthetic fixtures; live Windows import and login were reported by the contributor. (#2, [#3](https://github.com/4nkitd/rustdesk-cli/pull/3) — @akacdev)
- One-shot `sh` and `exec` complete on live Windows peers: the PowerShell runner waits for a boot marker before sending, and ConPTY cursor moves count as line breaks. Lost-input ordering has a unit test only; Windows 10 and service installs remain unverified. ([#9](https://github.com/4nkitd/rustdesk-cli/pull/9) — @andersonrfsilva)

### Shell

- Interactive `sh` handles `Ctrl+Q` locally to close the terminal and exit 0, configurable with `--disconnect-key ctrl-<letter>|none`. Also forwards `Ctrl+Z` as a keystroke on Windows consoles instead of treating it as end of input. (#5, [#6](https://github.com/4nkitd/rustdesk-cli/pull/6) — @akacdev)
- RustDesk's `exit` freeze on Windows service peers (#4) is an upstream bug (rustdesk/rustdesk#17870); `Ctrl+Q` is a local way out and the README documents it.

### Connections and transfers

- `[peers."<ip>"]` accepts `allow_insecure = true` for direct-IP peers, replacing `--yes` per peer. Ignored for RustDesk IDs, still gated by policy `allow_insecure`, and not deletion or overwrite consent. (#7, [#8](https://github.com/4nkitd/rustdesk-cli/pull/8) — @akacdev)
- File-transfer downloads send a `TestDelay` keepalive after 10 seconds of client silence, below the peer's 30-second limit. Silence while blocked in a single receive is not covered. ([#10](https://github.com/4nkitd/rustdesk-cli/pull/10) — @andersonrfsilva)

### Contributors

- Added [CONTRIBUTORS.md](CONTRIBUTORS.md) crediting @akacdev and @andersonrfsilva.

### Verification limits

`status` and `bench` are covered by mock-peer tests, CLI exit-contract tests, and the race suite; no live-peer run is claimed for them. The merged Windows, shell, `allow_insecure`, and download-keepalive fixes carry the verification limits recorded against each entry above and in the pull requests, which include contributor-reported live results that the maintainer did not reproduce. Test runs in this repository use synthetic encrypted peers on loopback. See [docs/VERIFICATION.md](docs/VERIFICATION.md).

## v0.5.0

### Copy destinations and integrity

- A single-file upload now treats a new destination without a trailing separator as the exact filename. For a new directory, append `/`. Existing directories take the source basename. Recursive uploads copy contents into the named directory. `--overwrite` remains required.
- Uploads require directory listings. A peer acknowledgement alone is insufficient: rdcli checks final type, size and absence of `.download` and `.digest` staging. It refuses conflicting entries rather than deleting them. `cp --json` adds `destinations` with paths, types, sizes and verification outcomes.
- `cp --verify` compares SHA-256 with a fresh remote read for each file. This requires download permission and extra bandwidth. A failure may leave already published files. No shell or automatic retry is involved. Concurrent remote changes cannot be excluded atomically.

### Terminals and automation

- One-shot `sh` and fleet `exec` select Windows PowerShell for Windows peers and POSIX sh for Linux/macOS. Explicit completion, not silence or a prompt, determines status. `sh --json` and additive fleet v1 fields distinguish confirmed remote exits from unknown outcomes and report bounded, merged output.
- `sh --script FILE` or `--script -` with `--interpreter sh|powershell` accepts UTF-8 scripts up to 64 KiB and literal arguments. Windows PowerShell enforces host policy on a temporary `.ps1`. Abrupt disconnection can interrupt cleanup.
- `session open` holds one authenticated terminal in a local foreground process. `list`, `use` and `close` never reconnect. `job start/list/status/logs/cancel` track work in that owner. One active command per owner, 16 retained jobs, 1 MiB of merged output per job. Cancellation retires the connection and cannot prove the remote process stopped.

### Verification limits

Tests use synthetic encrypted peers and local interpreters, including native Windows PowerShell in Windows CI. No official RustDesk or live ConPTY interoperability is claimed. Windows clients still refuse local downloads and `tunnel --once`. Sessions require private local socket support. Resume, persistent terminal reattachment and job recovery remain unavailable. See the [usage guide](https://github.com/4nkitd/rustdesk-cli/blob/v0.5.0/README.md) before upgrading.

## v0.4.0

Adds the fleet execution, hardened one-shot shell, policy, and audit surface documented in [docs/REMOTE_EXECUTION.md](docs/REMOTE_EXECUTION.md). Local `go vet` and the race suite pass on macOS arm64 with Go 1.27.5; CI runs Linux/macOS race suites, Windows CLI/config/entrypoint tests, and native builds/smoke tests for all six artifacts. No live-peer interoperability is claimed.

### Added

- `rdcli exec [flags] -- <command...>` for fleet one-shot execution: repeatable `--target <ref>` and `--tag <tag>`, `--online`, `--parallel N` (default 4, range 1–32), and `--command-timeout` (default 5m). Command args are joined with spaces and run by the peer's POSIX shell on Linux/macOS peers; peer IDs are never interpolated into shell code. Results are deterministic and sorted by ID, per-host output is capped at 1 MiB, and `--json` emits `{version:1,success,results:[{id,success,exit_code?,output,error?,duration_ms}]}` (`exit_code` omitted for transport/connect/non-remote failures). Aggregate exits are 0 (all succeeded), 1 (any failure/nonzero/error), or 2 (usage).
- Hardened one-shot `sh` flags: `--stdin` (bounded 1 MiB; data forwarded via multiline base64/heredoc so no large shell argument or overlong PTY line is used), `--cd <dir>`, and repeatable `--env KEY=VALUE` (POSIX identifier validation, safely single-quoted and scoped to the remote command so wrapper variables cannot be overwritten). Failed `cd`/environment setup returns remote nonzero status. Interactive mode rejects these flags; Windows one-shot remains rejected; stdin is one-shot only.
- Global `--policy <path>` / `RDC_POLICY` strict JSON policy schema version 1 with `allowed_servers`, `allowed_peers`, `allowed_tags`, `read_only`, and `allow_*` gates (`allow_exec`, `allow_tunnel`, `allow_copy`, `allow_file_mutation`, `allow_screenshot`, `allow_clipboard_get`, `allow_clipboard_set`, `allow_config_write`, `allow_insecure`). `allow_insecure` defaults false; other `allow_*` gates default true. `read_only` denies exec, tunnel, copy, file mutation, clipboard set, and config writes.
- Global `--audit-log <path>` / `RDC_AUDIT_LOG` JSONL audit records with `version:1`, `time`, `action`, `outcome`, and optional `peer_id`, `server`, `exit_code`, `error`, and `duration_ms`.

### Security

- Policy violations fail before any dial or remote mutation; `allow_insecure` defaults false. `import-gui` preflights every imported/migrated ID against the original config before mutation; discovery paths check API-server policy and filter denied peers before probes; `info`/`doctor` report policy denials as `policy_denied` (exit 1). Policy is cached per command to avoid mid-run version drift.
- Audit logs write a `started` record before dial/mutation and a completion record afterward (per-host promptly in `exec`); invalid/unwritable/too-open/symlink audit paths abort before the action. New logs use mode `0600` append, refuse symlinks/non-regular files or group/other bits, and redact short, escaped, password-file/stdin, and GUI-fallback secrets with control-character sanitization. Read commands are audited too.
- `exec` never interpolates peer IDs into shell code and bounds each host's buffered output at 1 MiB; `sh --env` applies assignments only to the remote command (wrapping variables cannot be overwritten), and `sh --stdin` uses a bounded multiline heredoc transport to avoid argument/PTY line limits.
- Remote-execution playbook documents exact numeric IDs, dedicated SSH `ProxyCommand` configs and known_hosts, protected files, clearing inherited `RDC_*` variables, no `--yes`, no `StrictHostKeyChecking=no`, private job staging, hash verification, and no automatic retries on uncertain outcomes.

### Testing

- Added coverage for `exec` selection/sorting/parallel bounds/JSON schema and aggregate exits, ID non-interpolation, bounded output and prompt per-host audit records, `sh` stdin full-limit local-shell round-trip/env-hijack resistance/env validation/cd failures/interactive rejection, policy denials before dial/mutation (including import-gui and discovery paths), policy caching, diagnostics `policy_denied`, and audit log mode/fail-closed preflight/symlink/redaction/coverage behavior.
- Playbook examples were checked statically (including the `jq` validation filter); no live-peer interoperability was tested.

### Docs

- Added [docs/REMOTE_EXECUTION.md](docs/REMOTE_EXECUTION.md) with the secure playbook for SSH `ProxyCommand`, staged uploads, validated fleet execution, policy/audit examples, and OTP/secret guidance.
- Updated README with `exec`, hardened `sh` options, policy/audit common flags and JSON behavior, updated one-shot stdin/Windows limitations, and explicit source-research vs live-test boundaries.

## v0.3.0

Local `go vet` and the race-enabled test suite pass on macOS arm64 with Go 1.27.5, and the tree cross-compiles for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64, windows/arm64 and freebsd/amd64. Release CI builds and smoke-tests native Windows binaries and runs the CLI/config/entrypoint tests under Windows; Windows download ownership checks remain fail-closed and one-shot `sh`/`tunnel --once` remain unsupported. No live-peer interoperability is claimed for these changes.

### Added

- Release matrix now publishes `rdcli-windows-amd64.exe` (windows-2025) and `rdcli-windows-arm64.exe` (windows-11-arm) alongside Linux and macOS amd64/arm64 binaries. Windows jobs run `go vet ./...`, CLI/config/entrypoint tests, and native version/help smoke checks; downloads remain fail-closed there and one-shot `sh`/`tunnel --once` remain unsupported.
- `rdcli config path` and `rdcli config check` report the effective config path and file type/mode/owner without printing contents; `--json` is supported.
- Secret input without argv: `--password-stdin` and `--password-file` for peer commands, `rdcli auth set --stdin` for tokens, and an explicit `connect --clear` to forget a saved password. `connect` prompts with hidden input on a TTY when no secret is supplied; non-TTY without a secret exits 2 and leaves config unchanged.
- Root `--version` and `version --json` (schema version, CLI version, Go version, OS, architecture).
- `cp --json` summary on stdout and `cp --quiet`; `cp` progress updates are suppressed when stderr is not a terminal and throttled to at most 10 per second on terminals.
- Shared structured error JSON on stdout for `--json` failures in `cp`, `devices`, `devices search`, `ping` probe errors, `screenshot`, and `clipboard`, alongside the existing stderr message and exit code. Offline `ping` remains a normal probe result with exit 1.
- Tunnel flags: `--to <host:port>` for `--once`, repeatable `-L` in listener mode, `--bind <ip>` (default `127.0.0.1`), and `--max-connections` (default 128, excess connections closed and logged). Non-loopback binds print an exposure warning.
- `DialOpts.Context` propagation through hbb connection setup/sessions, `QueryOnline` overall timeout, and `signalContext` for `sh`, `tunnel`, and `cp`.

### Changed

- Config loading is fail-closed on Unix: a symlink, non-regular file, or any group/other permission bit on the existing config now exits with a `chmod 600` remediation instead of silently reading it. Existing configs with permissive modes must be tightened (`chmod 600`); `Save` still writes atomic `0600` files. `config_hardening_test.go` covers the rejection.
- `cp` no longer prints its spinner/progress to non-TTY stderr. `--quiet` suppresses both progress and the final `copied in` line; normal completion still prints on TTYs.
- An explicitly empty `--password ""` now suppresses `RDC_PASSWORD` and saved-password fallback for that invocation; `--password`, `--password-stdin`, and `--password-file` are mutually exclusive and whitespace-only secrets are usage errors.
- Adaptive upload compression probes a block and backs off with exponential skip intervals instead of disabling compression permanently after one incompressible block.

### Fixed

- `sh`, `tunnel`, and `cp` now derive a signal-aware context (`SIGINT`/`SIGTERM`), so terminal, listener, active tunnel, and transfer cancellation paths run and clean up active sessions/staging. Other commands keep the process default so an uninterruptible command is not left running after Ctrl-C.
- A tag entry whose peer ID contained `=` made the whole config unreadable. The parser split each `"id" = [...]` line at its first `=`, which can sit inside the quoted ID, so `Load` failed with `expected array` and every command that reads the config exited 1 until the file was edited by hand. The quoted key is now skipped before looking for `=`. The round-trip property test now uses every test value as a peer ID and a tag ID as well; six values containing `=` failed before this change.
- `import-gui` stored RustDesk's encoded peer file name as the peer ID. RustDesk saves a peer whose ID contains `<>:/\|?*`, such as `192.168.1.5:21118`, as `base64_` plus the padded base64 of the ID and decodes it when listing peers (`PeerConfig::path` and `PeerConfig::peers` in hbb_common). rdcli kept `base64_MTkyLjE2OC4xLjU6MjExMTg=` as the ID, which could not connect anywhere and, through the parser bug above, broke the config on the next load. The name is now decoded as strictly as the libsodium call RustDesk uses, so a non-canonical spelling cannot alias a real peer. A name that does not decode, does not decode to UTF-8, or decodes to an ID without one of those characters is skipped: RustDesk reads such an ID from `<id>.toml` and never from that file, so `base64_MTIz.toml` can no longer override peer `123`. An entry an older build stored under the encoded name is moved onto the decoded ID with its tags, filling in a name or password the decoded entry lacks, instead of leaving two peers that make every matching name and tag ambiguous. Before: `import-gui` exited 0, then `tag ls` and `connect` exited 1 with a parse error. After: `connect linux` resolves to `192.168.1.5:21118`.
- Listing commands exited 0 when their output could not be written. `devices`, `devices search`, `tag ls` and `ping`, with or without `--json`, and the `ls` table discarded the write error, so `rdcli devices --json > devices.json && use devices.json` continued with an empty file on a full disk. Reproduced against the previous build with stdout on Linux `/dev/full` (ENOSPC) and on a read-only descriptor (EBADF): old exit 0, new exit 1 with the write error on stderr. Normal output is byte-identical. A closed stdout (`>&-`) is not a failure case: the Go runtime reopens it on `/dev/null`. One-line confirmations such as `tag add`'s still ignore write errors because the change has already been made. `info` and `doctor` text reports follow the same rule as their `--json` form, and every such write error names its command, including `ls --json`. When the probe or the target lookup also failed, that failure still comes first with its exit status, followed by the lost report: `resolve: could not resolve one peer target; info report not written: write /dev/stdout: bad file descriptor` now exits 2, as it does with a working stdout, where it used to exit 1 with only the write error. `tag ls` for all IDs writes nothing when no tags exist, so a broken stdout no longer fails it; `tag ls <id>` still prints one line, empty when that ID has no tags.
- The desktop-app token reader matched `[options]` keys by prefix, so any key beginning with `access_token` was read as the token. A neighbour such as `access_token_expiry` placed above the real key answered first, and one with no real key present still made `auth status` report "logged in (gui)". The value is sent as the address-book bearer token. The key now has to match exactly. I have not confirmed that current RustDesk builds write such a neighbour key; the defect is in the matching rule, reproduced against hand-written files in `internal/config/gui_token_test.go`.
- `devices --tag` was the only tag matcher that compared case-sensitively, so a device tagged `Prod` was hidden from `rdcli devices --tag prod` while `rdcli ping prod`, `rdcli -c prod ...` and `rdcli devices search prod` all acted on it. README documents refs as matching a "case-insensitive name substring or tag" and `ResolveRef` folds case, so the filter contradicted both the documented contract and every operational command; a user could act on a machine the listing could not find. `--tag` still matches a whole tag rather than a substring.
- Every malformed machine reference exited 1, which README reserves for runtime, auth and network failure. An empty or whitespace-only reference, an ambiguous one, one matching an empty configured ID, and an unknown one are all permanent argument errors a retry can never clear, so a script backing off on 1 would retry forever. `ResolveRef` now returns a usage error and the CLI exits 2, matching the `tunnel` correction. This covers `ls`, `cp`, `sh`, `ping`, `info`, `doctor`, `mkdir`, `rm`, `rename`, `screenshot`, `clipboard`, `tunnel`, `tag` and `-c/--connect`.
- `tag add <id> ""` reported success and stored an empty tag. `ResolveRef` rejects an empty or whitespace-only reference before it reaches tag matching, so such a tag can never select a machine; it only appeared as a stray entry in `tag ls` and `devices`. Empty and whitespace-only tags, and tags containing control characters, are now rejected on add. Removal stays unvalidated so an entry an older build or a hand-edited config already stored remains removable.
- Bound the download receive loop. `Login` clears the connection deadline on success, and the loop never set one again, so a peer that completed login and then stopped sending left `cp --direction down` blocked forever with no output and no exit. The keepalive reply in the loop was also an unbounded write, so a peer that stopped reading stalled the client the same way. The loop now arms an idle window before every receive, renewed by every peer message, and the keepalive reply uses the bounded transfer write. The window is `--timeout` but never less than 60s. RustDesk's own client checks for 30s of silence on a timer that also fires every 30s (`SEC30` in `src/client/io_loop.rs`), so it gives up after 30 to 60s, and a Linux or macOS peer sends nothing while it lists a recursive download; with 60s, rdcli finishes every transfer the official client can. Reproduced as two hangs against fixture peers in `internal/hbb/transfer_idle_test.go`.
- Stop corrupting stored tags. `[tags]` arrays were truncated at the first `#` and split on every `,`, both of which the writer emits unescaped inside quoted values, so `prod#eu` reloaded as `"prod` and `team:a,b` became two tags. Because each save rewrote the parsed values, the damage persisted on disk. Arrays are now scanned quote-aware and malformed arrays are rejected instead of salvaged. Reproduced against the v0.2.0 binary.
- `RemoveTag` compacted over the stored backing array, rewriting any slice a caller had already received from `TagsFor`. Tag mutations now allocate, and `TagsFor` hands out copies. An existing-but-empty entry, which a hand-written `"id" = []` produces, is now removable instead of listing forever as a nameless device.
- `progressSpinner` was not total over its input domain: a percentage at or below -5 reached `strings.Repeat` with a negative count and panicked. No transfer caller is known to produce one, so this is a latent defect rather than an observed crash. The bar is now clamped, and `cp` clamps once before printing so the bar and the percentage always agree.
- `tunnel -L` reported the requested local port rather than the bound address. With the documented `-L 0:...` form the kernel assigns an ephemeral port, so the banner said `127.0.0.1:0` and left no way to find the listener. An empty remote host in `-L` is now rejected before dialing instead of being passed to the peer.
- `tunnel` was the only command that exited 1 for bad arguments. A missing `-L` exited 2 but every malformed `-L` spec, and an unexpected positional alongside `-c`, exited 1, which README reserves for runtime, auth and network failure. A script retrying on 1 would keep retrying a permanently malformed invocation. All of them now exit 2.
- `import-gui` truncated peer metadata at the first `#` before checking for quotes, so a hostname such as `web#1` was imported as the literal `"web` and used as both the display name and a tag.
- `tag rm` reported "removed" whether or not anything was removed. Removal compares exactly while lookups fold case, so after `tag add <id> Prod`, `tag rm <id> PROD` claimed success and left `Prod` in place. It now says when no such tag was set, naming the stored spelling on a case mismatch. Exit status and what is stored are unchanged.
- `auth set ""` printed "token saved" and stored nothing, after which `auth status` reported "logged in (gui)" from the desktop-app fallback. Empty and whitespace-only tokens are rejected.
- Tables measured column widths in bytes, so a non-ASCII name or tag shifted every column to its right. Widths are now counted in runes, rows end at their last non-empty cell, so no line carries trailing spaces even when its last columns are empty, and rows longer than the header no longer panic with an index out of range. Double-width runes such as CJK remain under-counted.

### Security

- Updated `github.com/klauspost/compress` from v1.19.2 to v1.20.2 for GO-2026-6865, a panic on two-block frames reachable through the Zstandard paths used for compressed transfers, terminal output and clipboard text.
- API URL validation now requires HTTPS except for loopback HTTP, rejects userinfo/query/fragment/malformed URLs before credentials are sent, and refuses all redirects so a 307/308 or same-host redirect cannot replay API passwords or bearer tokens to another origin or downgrade to HTTP. Covered by `devices_url_test.go`.
- `RDC_DEBUG` no longer emits raw peer/relay refusal text or other untrusted text that could contain credentials; debug paths route through the existing redaction/sanitization and have canary tests.
- Large-frame reads no longer allocate based on a sparse declared header: growth consumes available buffer capacity before expanding and is capped at the validated frame length (tested with a sparse 64 MiB declaration and one-byte reads).
- `QueryOnline` now always creates a cancellable context (including zero timeout), so losing UDP/TCP probes are closed instead of leaking goroutines/sockets when one path succeeds.
- Config `Load` now refuses symlinks, non-regular files, files over 1 MiB, and Unix group/other permission bits with remediation; API URL validation rejects plain HTTP to non-loopback hosts.
- Pinned CI and release builds to Go 1.27.5 for the standard-library advisories reported by `govulncheck` (GO-2026-7052, GO-2026-7051, GO-2026-7049, GO-2026-7038 and GO-2026-6859, fixed in Go 1.27.4 and 1.27.5). `go.mod` keeps its Go 1.25.6 language minimum; the release toolchain is selected by the workflows as before.
- The terminal session bypassed `PeerText`, unlike the screenshot, clipboard, diagnostics and transfer sessions. A peer's open-refusal message, terminal error, close reason and reported version reached stderr raw from `sh`. A hostile or compromised peer could send OSC/CSI sequences that retitle or clear the operator's terminal, and an echoed password was printed verbatim. All six sites now go through `PeerText`, which strips control characters and redacts submitted credentials. They join the secret-boundary suite in `internal/hbb/terminal_boundary_test.go`.
- Rendezvous and relay refusal text (`PunchHoleResponse.other_failure`, `RelayResponse.refuse_reason`) was also returned raw. These replies arrive before any peer authenticates, and without a login token the rendezvous stream is plaintext TCP, so anyone on the network path could choose the text. They are now sanitised the same way, with the token and key redacted. Covered against a real TCP listener in `internal/hbb/rendezvous_boundary_test.go`.
- Remote text also reached the terminal raw outside error messages. The `ls` table printed peer file names unchanged, `devices` and `tag ls` printed address-book names, tags and platforms from the API server unchanged, and the relay address from the rendezvous reply was repeated verbatim in dial errors. Table cells and tag listings now show each control character as U+FFFD (�) before columns are measured, so names that differ only in them, such as `ab` and `a<TAB>b`, still print differently, and a relay address containing control characters is rejected before dialling. `--json` output already escaped these and still carries the exact values. A remote reason made only of control characters now reads "remote gave no printable reason" instead of printing a blank line. Bidirectional-override characters such as U+202E still pass through: they can reorder how text looks, but cannot run terminal commands.
- `machineUUID` invoked `ioreg` through `PATH` on every platform. Its output is used directly as the secretbox key that decrypts GUI-stored peer passwords, so any writable `PATH` entry could choose that key. The helper is now `/usr/sbin/ioreg` by absolute path and runs only on darwin. Windows behaviour is unchanged: no identifier was available before and none is now.
- On linux the machine identifier is read from `/var/lib/dbus/machine-id` first and `/etc/machine-id` second, matching the `machine_uid` crate RustDesk reaches through `get_uuid()`. The two files diverge on cloned VMs and in containers, where the previous order derived a key that could not decrypt GUI-stored passwords.
- Bound address-book and login response bodies at 8 MiB. Both used `io.ReadAll`, so the 30s client timeout was the only limit on what a hostile or compromised API server could stream into memory. The HTTP status is now checked before the body is read, so a large error response still reports its status.
- Bound the online-status frame decoder. `queryOnlineTCP`, reached by `devices` and `ping`, used the package-level `DecodeFrame`, whose shared codec had no payload limit and whose two-value signature discards the decode error. A rendezvous server could declare a frame approaching the 1 GiB wire maximum and the client would keep buffering until the deadline. The shared codec now carries the 64 MiB cap and the caller handles the error.
- `decodeFrame` returns a three-index slice, so a decoded frame's capacity stops at its own bytes rather than extending into the buffer that later reads append to.

### Performance

- `devices` and `ping` now race the legacy UDP online probe against the current TCP `port-1` probe instead of waiting out up to two 700 ms UDP attempts before trying TCP. `TestCheckOnlineDoesNotWaitForSilentUDP` covers a UDP listener that consumes requests silently and asserts TCP fallback completes under one second.
- 64 KiB transport benchmarks: `BenchmarkReadMessage64K` on darwin/arm64 went from 17.00 reads/op, 303113 B/op, 5 allocs/op to 2.00 reads/op, 143360 B/op, 3 allocs/op (~636 MB/s vs ~570); `BenchmarkWrite64K` halved allocations/bytes (1 alloc/op, 73728 B/op, ~660 MB/s) via header+payload writes. The 200-byte `BenchmarkReadMessage` remains 0 allocs/op at 204 B/op (~49 ns/op).
- Adaptive upload compression reuses zstd buffers, probes incompressible data, and backs off with exponential skip intervals (re-probing later blocks so binary headers do not disable compression for compressible payloads). Message budget maps are allocated lazily. Upload digest/finalize reads retain the existing per-phase timeout behavior; download idle floor remains 60s.
- Reuse the per-connection socket read buffer. `readFrame` runs once per protocol message and allocated a fresh 4 KiB buffer each call. `BenchmarkReadMessage` on darwin/arm64 with 200-byte messages: 339.2 ns/op, 4330 B/op, 1 alloc/op before; 29.3 ns/op, 234 B/op, 0 allocs/op after.

### Testing

- Added Wave 1 coverage: context cancellation through rendezvous/NAT/relay/login and connection I/O, NAT probe overlap, overall online timeout, debug redaction canaries, config hardening (symlink/non-regular/modes/size), secret input and config commands, JSON error/silent exits, tunnel flag/multi-listener/connection-cap behavior, 64 KiB transport benchmarks, adaptive compression round-trips, API URL/redirect rejection, sparse-frame allocation bounds, and zero-timeout online probe cleanup. `TestReadMessageDoesNotAllocatePerMessage` uses `testing.AllocsPerRun` instead of running the benchmark inside the test, removing ~19s from the race suite.
- Added a save/load round-trip property test over every config field, covering quotes, backslashes, `#`, `,`, `]`, `=`, tabs, newlines, carriage returns, NUL, escape sequences, non-ASCII text and random runes. Every valid UTF-8 value round-trips exactly. Invalid UTF-8 is skipped as the recorded known limit below.
- The `cmd/rdcli` exit-contract suite could not run under `go test -cover`. The helper re-executes the instrumented test binary, which wrote "GOCOVERDIR not set" onto the stderr those tests assert on; every subtest failed, on v0.2.0 as well. The helper now gets a scratch coverage directory.
- Added fuzz targets for the three decoders that see unauthenticated bytes: `decodePeerMessage`, `decodeRendezvousMessage` and the frame codec. Run locally without failures: 4.4M, 2.7M and 1.5M executions respectively.
- Added a property test for `EncodeAddr`/`DecodeAddr` covering every byte and port boundary plus 50k random addresses, and two fuzz targets over the same code (2.6M and 2.4M executions). `DecodeAddr` parses `PunchHoleResponse.socket_addr` straight off the wire.
- Pinned `humanSize` across the full `uint64` range; entry sizes come from the peer's listing and the function indexes a unit string with a loop counter.
- `machineUUID` is now reachable through a seam that takes the OS name and its two readers, so the platform gating and the linux file order are tested rather than assumed.

### Known limits

- `quote` rewrites values through `WriteRune`, so a peer password or tag containing invalid UTF-8 is replaced with `U+FFFD` on save. Values are round-tripped verbatim only for valid UTF-8.

## v0.2.0

The combined local race-test suite and vet pass on macOS arm64 with Go 1.27.0, including encrypted CLI subprocess tests. Publication requires the separate GitHub test and native-build gates on Go 1.27.3. The approved live peer was offline, so no real-peer compatibility is claimed.

### Security

- Reject invalid server-signed and peer-signed identities, including with `--yes`. Unsigned plaintext connections require explicit `--yes`; a broken signed identity chain cannot downgrade.
- Confine downloads to their destination and reject unsafe remote names and symlink paths. Fresh downloads use exclusive `.rdcli-download` staging with directory mode `0700` and file mode `0600`, checking ownership, type, identity and single-link file status before publication. Pre-existing staging is never adopted or deleted, and legacy partials/checkpoints remain untouched.
- Reject ambiguous machine names/tags instead of selecting a peer or password arbitrarily.
- Scope stored login-token fallback to the configured rendezvous server, with GUI-token fallback only for the public server.
- Change `auth status --json` to schema version 2 with credential-presence metadata only: `logged_in`, optional `source`, and `password_set`. It does not emit credentials or session handles, verify a live login, or report effective flag/environment overrides.

### Added

- `screenshot --display <index> --output <file>` saves a validated PNG. Display defaults to zero; output is required and cannot be stdout. Existing regular files require `--overwrite`. JSON contains image metadata. The implementation checks peer version 1.4.0 or later and reported display availability.
- `clipboard get` waits for one text update with `--timeout`; it is not a reliable current-clipboard snapshot. `clipboard set` accepts one text argument or `--stdin`. Text is UTF-8, limited to 1 MiB, and never comes from the local OS clipboard. Writes report submission, with `acknowledged: false`, because the protocol has no application acknowledgement. Empty-text clearing is not portable across peers.
- `info` and `doctor` probe one live connection, authenticate, and report transport, security, peer metadata, advertised capabilities, observed permissions, and failure stage. Both support JSON and peer OTP authentication. Unknown observations remain unknown; successful probes do not establish file, terminal, or tunnel permission.
- `mkdir` creates remote directories including missing parents. `rm` requires `--confirm-delete` or `--force`; `--dir` selects an empty directory and deletion is never recursive. `rename` requires `--overwrite` and a new filename in the same directory because the peer cannot guarantee atomic no-clobber. Global `--yes` is not mutation consent.
- `ls --all` includes hidden entries; default listings exclude them.
- Peer `--otp` / `RDC_OTP` supplies one 6–8 digit code after a 2FA challenge on an authenticated encrypted connection. Codes are not saved or automatically retried, and trusted-device enrollment is not implemented.

### Changed

- `cp` requires `--direction up|down` or `-d up|down`. Uploads require `--overwrite`. Downloads refuse existing files by default, with mutually exclusive `--overwrite` and `--skip` policies. `--include-hidden` includes hidden entries.
- Reject `--resume` for both directions before dialing, with a second rejection in the download implementation. Remote-prefix freshness cannot be verified. Checkpoint adoption has been removed; retries require fresh transfers.
- One-shot `sh` uses explicit command-completion markers and returns the remote exit status instead of treating output silence as completion. It requires a POSIX shell on Linux/macOS; Windows one-shot execution is rejected. `--command-timeout` defaults to 5 minutes after terminal opening. Deprecated `--idle` is ignored.
- Terminal disconnects, decompression errors, timeouts, and unconfirmed command completion propagate as errors. PTY output combines stdout and stderr.
- Migrate the module and imports to `github.com/4nkitd/rustdesk-cli`, regenerate protobuf Go files, and anchor binary ignore rules so CLI source is not ignored. An isolated staged-source build and startup check pass; public tagged installation is a separate post-publication check.

### Limits and deferred work

- Clipboard and diagnostic commands use default desktop sessions that may briefly activate remote video capture. Diagnostics make no screenshot request and retain no screen content.
- Clipboard reads can time out without an update; writes are submitted, not acknowledged. These commands do not provide background synchronization.
- Transfer resume and persisted recovery are unavailable. An abrupt process kill can leave `.rdcli-download` staging that requires manual inspection and removal after confirming no transfer is active.
- Downloads fail closed on platforms/filesystems without supported ownership checks, including Windows clients. ACL grants are not inspected; hostile same-user or privileged processes are outside this protection. Local staging hashes do not provide a remote checksum guarantee.
- No terminal attach/detach flags ship. Upstream can create or remap a terminal for a stale identity, so safe attach-only semantics remain blocked. See [ROADMAP.md](ROADMAP.md).
- Full video/audio streaming remains deferred. Relay connectivity is not guaranteed.

### Distribution and documentation

- The public Homebrew formula `4nkitd/tap/rustdesk-cli` now installs v0.2.0 with bundled license notices. The macOS arm64 upgrade, formula test, installed version/help and checksum checks passed after publication.
- Release targets remain Linux and macOS on amd64 and arm64. Windows is not a release target.
- Document JSON per command. Shell and tunnel output remain streams; `cp` emits progress/completion on stderr rather than a JSON result. Diagnostics and file operations can emit structured failure results on stdout.
- Add links to [upstream compatibility research](docs/COMPATIBILITY.md), the [verification runbook](docs/VERIFICATION.md), [release procedure](docs/RELEASING.md), and [protobuf maintenance](docs/PROTOBUF.md). These documents distinguish source research, local checks, and live interoperability evidence.

See [verification evidence](docs/VERIFICATION.md) and the GitHub Actions run attached to the tag for release-gate results.
