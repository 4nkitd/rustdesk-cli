# Release verification checklist

This runbook separates source inspection, local tests, release artifacts and real-peer evidence. Record results against the exact release commit and binary. Recheck the inventory below when code changes.

An approved live connection attempt reached rendezvous, where the server reported the target offline/nonexistent. No peer operations ran. Real-peer feature verification remains `BLOCKED`; the private target identifier is deliberately omitted.

## WebSocket rendezvous verification, 2027-01-02 (unreleased)

- `PASS`: `go test ./internal/hbb -run 'TestWS|TestConnectViaWebSocket|TestQueryOnlineViaWebSocket|TestWebSocket' -count=1` and the full `go test ./internal/hbb -count=1` suite; unit/mock tests cover WebSocket framing, masking, fragmentation, control frames, handshake rejection, size limits, normalization, online states, direct-only relay refusal, and trusted-device/config/policy scope normalization.
- `PASS`: local `wrangler dev` (Worker repo tests: 13 Node unit tests + `scripts/smoke.mjs`) and deployed Cloudflare Worker `wss://rustdesk-rendezvous.4nkitd.workers.dev` (`/healthz`, `/key`, live smoke).
- `PASS`: `RDC_TEST_WS_SERVER=wss://rustdesk-rendezvous.4nkitd.workers.dev/ws/id RDC_TEST_WS_KEY=CuZ8ZQjB71VzBNDafztPQoyVdFDTHBazVFaa64hxPdM= go test ./internal/hbb -run TestConnectViaDeployedWebSocketRendezvous -v` — registers a local mock target through the deployed Worker, punches over WSS, verifies the Worker-signed peer identity, and completes a direct encrypted login/echo. Also passed against local `wrangler dev`.
- `PASS`: no-`?addr` default direct-address path on the deployed Worker returned the observed client IP with `DIRECT_PORT=21118`.
- `EVIDENCE`: opt-in benchmark `TestRendezvousLatencyComparison` (20 samples, 2027-01-02, macOS arm64, India network, Cloudflare colo `SIN`) compared Worker WSS vs public `rs-ny.rustdesk.com` WSS/TCP; raw timings in the Worker repo `benchmarks/rdcli-bench-sin-2027-01-02.txt`. Result: Worker was within ~3-8% of public WSS, ~1.5-1.7x slower on cold wall than public TCP, and is not a latency win; full direct Connect via Worker to a local mock peer measured 626.2 ms median vs 1.1 ms local TCP mock baseline.
- `BLOCKED`/`LIMIT`: no live stock RustDesk peer over WebSocket was tested; the Worker is direct-only (no relay) and stock RustDesk WebSocket clients force relay. Single-vantage benchmark; no multi-region claim.

## Local integration evidence, 2026-10-20

- `PASS`: `go test -race ./... -count=1 -timeout=120s` and `go vet ./...`, using Go 1.27.0 on macOS arm64 after the final file-operation fixes.
- `PASS`: formatting and staged/unstaged `git diff --check`.
- `PASS`: isolated staged-source build with `CGO_ENABLED=0`, then `version` and `--help` in an empty environment and temporary home. This does not replace final committed-source verification.
- `PASS`: a clean export of indexed tree `50b27c3110055752df583b6839fec25b842a2dab` passed the complete race suite, vet, isolated `go install`, version and help. Subsequent changes before commit update documentation only.
- `PASS`: encrypted CLI subprocess cases for diagnostics, synthetic screenshots, POSIX command exit status, multi-block uploads, missing acknowledgements and download hashes. These use mock peers, not an official RustDesk process.
- GitHub and published-asset/source-install checks were pending in this pre-publication record; their completed results follow below.
- `BLOCKED`: real-peer interoperability. No screen or clipboard access was authorized or attempted.

## Published v0.2.0 evidence, 2026-10-20

Release commit: `6d9fc5893cd92d9f2c0f3a93fef63d6df60438b1`.

- `PASS`: a clean detached clone of that commit passed the complete race suite, vet, isolated install, version and help checks. The checkout remained clean.
- `PASS`: [main CI](https://github.com/4nkitd/rustdesk-cli/actions/runs/39410948827) and [tagged release workflow](https://github.com/4nkitd/rustdesk-cli/actions/runs/39411386101), using Go 1.27.3. Tests ran on Linux amd64 and macOS arm64. Native build/version/help jobs passed on Linux and macOS, both amd64 and arm64.
- `PASS`: all five files in the published checksum manifest verified after download. The sixth asset is the manifest itself. The license archive contains the project license, notices and nine dependency/runtime license files.
- `PASS`: downloaded Mac ARM64 binary version/help in an empty environment with a temporary home. Build metadata reports Go 1.27.3, the exact release commit and `vcs.modified=false`. The installed user CLI was not replaced.
- `PASS`: public `go install github.com/4nkitd/rustdesk-cli/cmd/rdcli@v0.2.0` and `@latest`, each with an isolated output directory, followed by version/help checks on macOS arm64.
- `PASS`: Homebrew tap commit `cbbbb94` updates all four asset URLs/checksums and installs bundled license notices. The authorized local macOS arm64 upgrade from 0.1.0 to 0.2.0, `brew test`, installed version/help and SHA-256 checks passed. `/opt/homebrew/bin/rdcli` resolves to the 0.2.0 keg; the older keg was retained. Homebrew installation on other platforms remains unverified.
- `BLOCKED`: official-peer interoperability, because the approved peer was offline. No screenshot or clipboard access occurred. Windows remains unverified.

Published SHA-256 values:

```text
d6aba92ac00c1902d540298c9bfd62d62b0b998baf0cb9d80701bb5f0f2ee328  rdcli-darwin-amd64
26667b5a97d04e2a75826f89e31933f9eda1fcdebd0486add84dcb32277975d6  rdcli-darwin-arm64
bb7378807a7dc120ce62ddc8c6363c7f99acf16d98f4b721e3c2d9f1180e66eb  rdcli-linux-amd64
4549eb26eec98895a140763a8222b7ee2dd6f26af6e68ac5f84f6eef2f221878  rdcli-linux-arm64
7cb037d8beb486a10591be6424f0e373b5ee3ea087461cf9aec296c5c4716878  rdcli-licenses.tar.gz
```

## Published v0.4.0 evidence, 2026-12-21

Release tag: `v0.4.0` on commit `ffc005f8d68e95475925d889434ff74208b5c519`.

- `PASS`: [main CI](https://github.com/4nkitd/rustdesk-cli/actions/runs/50846027666) and [tagged release workflow](https://github.com/4nkitd/rustdesk-cli/actions/runs/50846362963), using Go 1.27.5. Linux amd64 and macOS arm64 ran the full race suite, vet, build and smoke test; Windows amd64 (`windows-2025`) and Windows arm64 (`windows-11-arm`) ran `go vet`, CLI/config/entrypoint package tests, and native version/help smoke tests.
- `PASS`: native build/smoke jobs produced all six binaries and the license bundle; publication verified all seven files and created `checksums.txt`.
- `PASS`: downloaded all eight release assets, verified every SHA-256 entry, and ran the downloaded macOS arm64 binary: `rdcli v0.4.0`, `rdcli --version` → `rdcli v0.4.0`, and `version --json` reported `go1.27.5`, darwin/arm64.
- `PASS`: build metadata for downloaded Linux/macOS/Windows binaries reports module `github.com/4nkitd/rustdesk-cli` at `v0.4.0`, Go 1.27.5, and `klauspost/compress v1.20.2`. Both Windows assets are PE32+ console executables for x86-64 and AArch64.
- `PASS`: the license archive contains the project license, notices, and nine dependency/runtime license files.
- `NOT RUN`: full hbb/download tests on Windows; downloads intentionally fail closed where ownership checks are unavailable, so Windows CI scopes package tests to CLI/config/entrypoint.
- `BLOCKED`: official-peer interoperability; the approved live peer was offline, so no remote command, file, screenshot, clipboard, or tunnel operation ran.

Published SHA-256 values:

```text
913022c0b7a757f0835bf8d910c631086920d2d60504d0ab7b91ab59e115ccf7  rdcli-darwin-amd64
9e1a471729e979d23d7cf89b22dbdaa7295986192a23fc8ffb3304b79def7383  rdcli-darwin-arm64
f593346590eb472abbce8493772e3afb30bfdca483105197f705ac5cbfc1524f  rdcli-linux-amd64
d61a18345a0a3c06c55b4dbdd02ba5b9983353c9a33b47cd38976121ee040fa0  rdcli-linux-arm64
2c40878272a209afc56c6ba7bde3557dae8dcdb46cad74dfdf2faea6558cf786  rdcli-windows-amd64.exe
8878297c696de7ed02e4d8028de7ab1698d9c5df9d9c17f868af42d4ac2c3ad1  rdcli-windows-arm64.exe
8580d53a4c552b463ad3111ea24819cd9d3a0ca1534a7b2be6dacd0cb96de3db  rdcli-licenses.tar.gz
```

## Published v0.3.0 evidence, 2026-12-21

Release tag: `v0.3.0` on commit `81e5dcacd8816a7dbdfb14c11daf1032d0be5a63`.

- `PASS`: [main CI](https://github.com/4nkitd/rustdesk-cli/actions/runs/50817639063) and [tagged release workflow](https://github.com/4nkitd/rustdesk-cli/actions/runs/50818845684), using Go 1.27.5. Linux amd64 and macOS arm64 ran the full race suite, vet, build and smoke test; Windows amd64 (`windows-2025`) and Windows arm64 (`windows-11-arm`) ran `go vet`, CLI/config/entrypoint package tests, and native version/help smoke tests.
- `PASS`: native build/smoke jobs produced all six binaries and the license bundle; publication verified all seven files and created `checksums.txt`.
- `PASS`: downloaded all eight release assets, verified every SHA-256 entry, and ran the downloaded macOS arm64 binary: `rdcli v0.3.0`, `rdcli --version` → `rdcli v0.3.0`, and `version --json` reported `go1.27.5`, darwin/arm64.
- `PASS`: build metadata for downloaded Linux/macOS/Windows binaries reports module `github.com/4nkitd/rustdesk-cli` at `v0.3.0`, Go 1.27.5, and includes the `klauspost/compress v1.20.2` dependency. Both Windows assets are PE32+ console executables for x86-64 and AArch64.
- `PASS`: the license archive contains the project license, notices, and nine dependency/runtime license files.
- `NOT RUN`: full hbb/download tests on Windows; downloads intentionally fail closed where ownership checks are unavailable, so Windows CI scopes package tests to CLI/config/entrypoint.
- `BLOCKED`: official-peer interoperability; the approved live peer was offline, so no remote command, file, screenshot, clipboard, or tunnel operation ran.

Published SHA-256 values:

```text
07ac8906033439ebe1aea793a0293ed6fa5907e4f034e49af7c4a98d9e408cb4  rdcli-darwin-amd64
5eaa4b73b3aef895a8dc32442b60d0713aab84641394da670da3afa837e02aaa  rdcli-darwin-arm64
4094c42108bd6caf50a5201a7d822392875ce1d80efcba05b6c778c0dcacf19f  rdcli-linux-amd64
356be607f4ca9c627f8563f5b0f5795c848920174156fe72a7cc4d091f97e43f  rdcli-linux-arm64
4fc7ca906d5c77e3e3666fc840fa90c41cd6750c76e348eb9c75fb5fd50f5a41  rdcli-windows-amd64.exe
c5b7d3b29a454af2c6f9ae1cb1a85ef25725880a7dc5087d49371c642460cee8  rdcli-windows-arm64.exe
f63665b0f1d7fbb03e8759aabbfd550d12d8af597138a132ad68941e65e12074  rdcli-licenses.tar.gz
```

Use `PASS`, `FAIL`, `BLOCKED`, `NOT RUN`, or `NOT APPLICABLE`, with evidence and a reason. A missing feature is not a passing test. Features scheduled in [ROADMAP.md](../ROADMAP.md) become release gates when that release advertises them.

## Approval and test boundaries

- [ ] Before any live check, obtain explicit approval naming the exact target, rendezvous/relay endpoints, allowed operations, paths, time window, and cleanup. Approval for file listing does not authorize a shell, screen capture, clipboard access, or a tunnel.
- [ ] Resolve an approved target to one exact peer ID. Do not select a group/tag that could match multiple peers. Do not reuse targets from personal history, configuration, or memory.
- [ ] Get separate approval for screenshot display selection, clipboard reads and writes, terminal persistence, interruption tests, and any permission changes. Use a dedicated test account/session with synthetic content.
- [ ] Have the operator supply any required authentication through the agreed private channel. Keep passwords, tokens, TOTP seeds/codes, trusted-device identifiers, and real config contents out of commands in reports, shell traces, fixtures, and this document. Do not import a personal GUI profile.
- [ ] Treat even `ping`, online status, address-book queries, and diagnostics that contact a server as live checks. A help/version command is local; an installed binary is not permission to connect.
- [ ] Do malformed-message, spoofed-identity, packet-corruption, and resource-limit tests against controlled local fixtures. Do not inject attacks into a shared service or repeatedly submit bad credentials to a live peer.
- [ ] Stop on an unexpected target, path, prompt, authentication source, or sensitive output. Record a blocker rather than broadening approval.

Approval record, stored privately with the run:

| Field | Value to record |
|---|---|
| Run ID and operator | Unique run ID, date/time, operator |
| Approval | Approver, approval reference, start/end time |
| Target | Exact approved peer, test owner, server and relay endpoints |
| Operations | Exact commands/actions, reads, writes, allowed interruption method |
| Scope | Remote fixture root, local fixture root, display, clipboard direction, terminal/session IDs |
| Authentication | Approved source description only; no secret values |
| Cleanup | Owned processes/files/session IDs; who restores test state |

## Evidence levels and existing fixtures

Keep these levels separate in release notes. Passing one does not imply passing another.

| Level | Existing evidence source | What it can establish |
|---|---|---|
| Source and help inspection | `internal/cli/commands.go`, command constructors, implementation files | Registered commands, intended behavior and declared limits; not runtime success |
| Unit and local filesystem | `internal/hbb/*_test.go`, `internal/config/*_test.go`, `internal/cli/*_test.go` | Specific assertions about framing, crypto, paths, config, parsing and command structure |
| Standalone plaintext mocks | `cmd/mockrv/main.go`, `cmd/mockapi/main.go` | CLI integration for online bitsets and address-book HTTP behavior only |
| Encrypted mock protocol | `internal/hbb/conn_test.go`, `file_test.go`, `download_resume_test.go`, `screenshot_protocol_test.go`, `auth2fa_relay_test.go`, `trusted_device_test.go`, `tunnel_mux_test.go`, `internal/cli/sh_pipeline_test.go`, `internal/integration/tunnel_test.go` | Scripted peer messages; some fixtures perform generated-key handshakes, others preinstall symmetric keys on `net.Pipe` or loopback listeners. Neither uses an official RustDesk process. |
| Installed binary, local | Exact executable path, checksum, `version`, `--help` | Artifact identity, startup and exposed commands on that OS/architecture |
| Real-peer E2E | Approved official RustDesk peer and approved infrastructure | Observed interoperability for the recorded versions, permissions and transport |

### Fixture inventory and limits

- `cmd/mockrv/main.go` binds `127.0.0.1:22116`. It returns an `OnlineResponse` bitset with synthetic IDs `1` and `9` online. It does not implement hbbs key exchange, punch, relay, peer login, or file/terminal sessions. It logs the supplied peer list.
- `cmd/mockapi/main.go` binds `127.0.0.1:18080`. It serves `/api/login` and `/api/ab` GET/PUT with in-memory synthetic records. It does not validate credentials or bearer tokens, implement TLS, or reproduce a production Pro API. PUT changes only its in-memory list and logs that list.
- `conn_test.go` provides an encrypted mock peer and rendezvous helper. `TestConnectAndLogin` includes raw tunnel echo. `secure_test.go` also contains plaintext/raw cases; do not label the entire suite encrypted.
- `file_test.go` uses generated Ed25519 identities, encrypted session setup, and scripted file handlers. Its mock checks that a login request exists, not a real peer's authorization policy. `TestFileSendRestartsUnverifiedUploadPrefix` checks that an unverified upload prefix is not reused. `transfer_policy_test.go` adds upload acknowledgements, multiple files, changed-source rejection, hidden files and symlinks.
- `download_test.go` covers path validation, symlink confinement, preservation of unowned partials, duplicate/reserved names, malformed responses, job-level completion, and the empty entry name used for a single file. `TestReceiveUpstreamJobDone` is still a mock, despite its name.
- `download_resume_test.go` contains encrypted fresh-download policy fixtures and local checks for exclusive staging, ownership, permissions, hard links, forged legacy checkpoint preservation and staging tampering. `TestDownloadResumeAlwaysRejected` checks rejection regardless of advertised resume capability. The filename does not imply resume or checkpoint-reconnect support.
- `terminal_test.go` remains an encrypted echo fixture. Its read-after-close branch has no failing assertion, and its peer does not validate resize dimensions. New `terminal_completion_test.go` checks advertised feature gating, terminal IDs, exit codes, disconnect/error handling, deadlines and bounded decoding. These are scripted terminal messages, not an official shell.
- `internal/cli/sh_completion_test.go` checks marker parsing across chunk boundaries, statuses, output failures, disconnects and deadlines. `TestShCommandScriptActualShell` executes a local POSIX shell wrapper when run. `sh_pipeline_test.go` uses encrypted generated-key mock sessions for delayed output after stdin EOF, peer error, nonzero exit and cancellation. Local shell and mock results remain separate from real-peer E2E.
- `TestConnectViaRelay` in `relay_test.go` pairs two mock streams by UUID and completes encrypted peer login. It does not transfer a file or run a terminal through a real hbbr. The fixture delays the peer handshake, so it does not establish correctness for coalesced relay/handshake frames.
- `identity_test.go` rejects bad server signatures/IDs and missing/bad peer identities even with `Yes`. `config_storage_test.go` covers private writes, symlinks, and preservation on save failure.
- `transport_hardening_test.go` and `network_regression_test.go` cover concurrent writes, short writes, frame limits, coalesced raw-transition bytes, rendezvous framing, deadlines, socket behavior and tunnel completion. They supplement the limited relay fixture rather than proving real hbbr behavior.
- `screenshot_protocol_test.go` uses encrypted pipes with preinstalled keys for login options, display activation, request correlation, PNG bounds, denial and deadlines. `internal/cli/screenshot_command_test.go` covers mock command output and no-clobber publication. Neither captures a real screen.
- `clipboard_protocol_test.go` uses plaintext framed pipes for subscription, permissions, payload bounds, timeouts and unconfirmed submission. `clipboard_auth_test.go` adds encrypted OTP login. `internal/cli/clipboard_cmd_test.go` covers explicit input/output and bounds; no test result implies an actual OS clipboard was accessed.
- `auth2fa_test.go` and `auth2fa_relay_test.go` cover encrypted OTP continuation, failure/deadline limits and relay fallback. Diagnostics has both plaintext and pre-keyed encrypted cases in `internal/hbb/diagnostics_test.go`, including OTP and redaction. Read each fixture's setup before labeling it encrypted.
- `trusted_device_test.go` and `trusted_device_extra_test.go` in `internal/hbb` use pre-keyed `net.Pipe` `SecureConn` fixtures plus explicit unsecured/direct negative cases for token crypto, scope binding, enrollment/reuse/rejection, unsupported/rate-limit mapping and redaction. `internal/cli/trusted_device_test.go`, `trusted_device_extra_test.go`, `exec_trusted_device_test.go`, and `tunnel_trusted_device_test.go` use generated Ed25519 rendezvous/peer loopback fixtures for `auth trust`/`auth forget` (including `-c`, redundant flag, stray scope), status hints/read-only behavior, policy/config_write, audit redaction, no-dial rejection, per-host exec tokens/enrollment, and tunnel token reuse/enrollment/OTP consumption; `internal/cli/config_writer_concurrency_test.go` checks concurrent config mutators preserve a trusted-device update; `internal/cli/exec_trusted_device_test.go` covers parallel trusted-device enrollment across hosts and records the first direct-IP rejection peer/server in audit; `internal/cli/import_base64_test.go` covers preserving trusted-device credentials during encoded-peer migration; `internal/cli/tunnel_trusted_device_test.go` covers parallel normal mapping dials beside a stalled probe and context-cancellable enrollment waiting; `internal/config/concurrency_test.go` checks concurrent Load/Update on different peers/tokens without spurious failures or lost updates; `internal/integration/trusted_test.go` covers subprocess issuance and stored-token reuse; `internal/config/trusted_device*_test.go` cover encrypted config storage/update. These are mock-peer tests only, with no live 1.5.1+ host run.
- `internal/hbb/tunnel_mux_test.go`, `tunnel_mux_extra_test.go`, and `tunnel_mux_robustness_test.go` use preinstalled-key encrypted `SecureConn` framing for window/credit accounting, small advertised windows, channel frames, inbound-only keepalives, read timeout, PipeContext cancellation (Close plus queued-frame drop, cancellation after peer Close with a stalled local writer, and synchronized no-Data/Open-write-after-cancel with a single Close notification excepted), refusal and teardown. `internal/cli/tunnel_mux_test.go`, `tunnel_mux_extra_test.go`, and `tunnel_trusted_device_test.go` use plaintext direct-IP loopback mock peers (`--yes` / direct fake peer) and generated-key trusted-device fixtures for listener shared connections, 256-channel cap, refusal/retry, legacy latch, trusted-device token reuse/enrollment across mappings/re-probes, OTP consumption and shutdown. `internal/integration/tunnel_test.go` and `internal/integration/trusted_test.go` spawn the built CLI against generated-key encrypted mock rendezvous/relay fixtures for mux, same-connection legacy fallback, trusted-device enrollment issuance and stored-token reuse. No live RustDesk 1.5.5 multiplex run is claimed.
- `file_ops_test.go` and `file_ops_adversarial_test.go` in `internal/hbb` cover encrypted mutation/listing responses, matching IDs, denial, dangerous paths and bounded waits. CLI file-operation and transfer-policy tests cover explicit consent and rejection before dialing.
- `internal/cli/command_contract_test.go` defines isolated-profile registration/help/flag checks for all seven added commands. Target-resolution, authentication-status and token-scope tests cover ambiguity and disclosure boundaries. Their presence is not a final-suite result.
- `internal/cli/status_test.go` covers the local snapshot, config states, offline/online peers through mock rendezvous and direct listeners, consent-skipped probes, policy denials, hints and redaction; `internal/cli/bench_test.go` and `internal/hbb/bench_test.go` cover the authenticated connection benchmark, TestDelay RTT sampling, stalls, sample bounds and redaction against mock peers. `cmd/rdcli/exit_contract_test.go` adds real-subprocess exit-code cases for `status` (0, 1, 2) and `bench` (0, 1, 2). None of these contact an official RustDesk peer; they do not establish live interoperability.
- No checked-in real-peer E2E runner was found in this inventory. Local `rdcli`, `mockrv`, and `dist/` artifacts are not evidence that the current source or release binary passed anything.

## Upstream references and compatibility matrix

Source inspection used RustDesk commit [`53996e3c404ea5083df0775057e4149e49102084`](https://github.com/rustdesk/rustdesk/tree/53996e3c404ea5083df0775057e4149e49102084) and rustdesk-server commit [`873230e35a8805de7fd057e7eb763c46f7a174ef`](https://github.com/rustdesk/rustdesk-server/tree/873230e35a8805de7fd057e7eb763c46f7a174ef). These are reference snapshots, not tested release versions. For current RustDesk 1.5.5 / master source-verified gates (trusted-device v2, port-forward mux, KX v1, OSLogin, and hidden/`skip_unreadable` transfer behavior), see [COMPATIBILITY.md](COMPATIBILITY.md); this earlier table records the original snapshot.

| Reference at the pinned RustDesk commit | Implication for verification |
|---|---|
| [`libs/base/protos/message.proto`](https://github.com/rustdesk/rustdesk/blob/53996e3c404ea5083df0775057e4149e49102084/libs/base/protos/message.proto) | Screenshot request/response correlation uses `sid`; clipboard has compressed content and format; terminal close has `exit_code`; terminal open response has service/session persistence fields. Generated Go message types alone do not establish CLI support. |
| [`src/common.rs`](https://github.com/rustdesk/rustdesk/blob/53996e3c404ea5083df0775057e4149e49102084/src/common.rs) | Upstream numeric gates are screenshot >= `1.4.0` and file-transfer resume >= `1.4.2`. rdcli rejects resume regardless of peer version; the upstream gate does not establish client support. |
| [`src/server/connection.rs`](https://github.com/rustdesk/rustdesk/blob/53996e3c404ea5083df0775057e4149e49102084/src/server/connection.rs) | Login may remain pending for 2FA; clipboard handling checks authorized remote-session scope and permissions; screenshot requests use the display and `sid`. File/terminal login is not general screen/clipboard authorization. |
| [`src/server/terminal_service.rs`](https://github.com/rustdesk/rustdesk/blob/53996e3c404ea5083df0775057e4149e49102084/src/server/terminal_service.rs) | Reattachment can replay bounded output and remap surviving terminal IDs. Closing a terminal and detaching from it are different operations. |
| [`src/client/io_loop.rs`](https://github.com/rustdesk/rustdesk/blob/53996e3c404ea5083df0775057e4149e49102084/src/client/io_loop.rs) | Resume tracks job state and peer-version support; screenshot responses and clipboard updates have separate handling. |
| [`src/relay_server.rs`](https://github.com/rustdesk/rustdesk-server/blob/873230e35a8805de7fd057e7eb763c46f7a174ef/src/relay_server.rs) | `make_pair_` checks a configured relay key, matches UUIDs, then switches paired TCP streams to raw forwarding. |

### Current implementation and help contract

`internal/cli/commands.go` registers all seven additions: `screenshot`, `clipboard`, `info`, `doctor`, `mkdir`, `rm`, and `rename`, alongside the existing commands.

| Command or feature | Source/help contract to verify |
|---|---|
| `sh [command]` | POSIX sh and Windows PowerShell use explicit completion and status. `--command-timeout` defaults to five minutes after opening the terminal. `--idle` is ignored. |
| `cp` | Explicit `--direction up` or `--direction down` is required. Download defaults to no-clobber, with `--overwrite` or `--skip` as alternatives. Upload requires `--overwrite`; atomic remote no-clobber/skip is not promised. `--resume` is rejected for both directions before dialing; `--include-hidden` controls hidden entries. |
| Downloads and resume rejection | The download implementation also rejects resume unconditionally. Fresh transfers create exclusive `.rdcli-download/part.download` staging, with directory mode `0700`, file mode `0600`, and ownership, type, identity and single-link file checks. No checkpoint adoption or persisted recovery. Pre-existing staging is never adopted or deleted; legacy partials/checkpoints are untouched. Local hashing provides no remote checksum guarantee. |
| `screenshot` | RustDesk >= `1.4.0`, `--output <file>` required, PNG file only, zero-based `--display`, default no-clobber and explicit `--overwrite`. `--json` emits metadata, not image bytes. |
| `clipboard get/set` | Explicit UTF-8 text only, at most 1 MiB, no local OS clipboard access. `get` waits for an update and may time out on unchanged/empty content. `set` takes one text argument or `--stdin`; success means submitted, not acknowledged/applied. |
| `info` / `doctor` | Both make a live authenticated probe of one peer. Permissions are observed announcements, with missing values unknown. A default desktop session may briefly start peer capture, although diagnostics requests no screenshot and retains no screen content. |
| `mkdir`, `rm`, `rename`, `ls` | `mkdir` includes missing parents. `rm` requires `--confirm-delete` or `--force`; `--dir` selects an empty directory and there is no recursive delete. Same-directory `rename` always requires `--overwrite`. `--yes` does not authorize mutations. `ls -a` includes hidden entries. |
| Peer OTP | Shared `--otp` / `RDC_OTP` handling reaches ordinary file/terminal/tunnel login and the default-session screenshot, clipboard and diagnostics paths. A supplied 6-8 ASCII-digit code is sent once only after a challenge on an authenticated encrypted connection. Missing input fails without prompting. Trusted-device v2 enrollment/replacement is persisted only with explicit `--trust-device`/`auth trust` on an authenticated encrypted connection with verified peer identity; a rejected stored token is conditionally cleared only by explicit `--trust-device` (matching the rejected blob and scope) or `auth forget`. `exec` uses per-host stored tokens/callbacks and rejects direct-IP selections with `--trust-device` before dialing; tunnel listener/mapping dials rebuild options from current config so enrollments are reused by later mappings/re-probes, and consume a supplied OTP on the first connection attempt only. Other commands, including `status`, `info`, `doctor`, and `bench`, leave config untouched and report a fixed re-enroll/forget hint (OTP fallback still works). Mock-peer tests only, no live peer run yet. |
| Trusted-device commands | `auth trust <ref>` (or `-c/--connect <ref>`, exactly one target) requires a fresh OTP (`--otp`/`RDC_OTP`), an authenticated encrypted connection with verified peer identity, a RustDesk 1.5.1+ host with permanent-password/2FA/trusted-device settings, and `config_write` plus target policy before dialing; it never reuses the stored token, rejects redundant `--trust-device`, errors if the host issues no credential, and its default diagnostic login may briefly activate desktop capture on the peer. `auth forget <ref>` (or `-c`) requires `config_write`/target policy, is local-only, clears a stray `trusted_device_scope`, and prints that the peer-side grant remains. `--trust-device` is rejected on direct-IP connections, local-only `status`, bare help groups/`help`/`completion`, and non-dialing commands (`--help` still prints help and is exempt), and unsecured/unsigned connections never send support flags or tokens. All config mutators use the in-process serialized re-read/modify/save helper, and config Load/Save/Update share an in-process RWMutex so concurrent reads see consistent state (no cross-process lock); parallel exec enrollment and concurrent Load/Update tests cover this. `auth status` is schema version 3 with `trusted_devices` count; `status` reports `trusted_device_saved`; audit actions are `auth_trust`/`auth_forget`; tokens/scopes/blobs are redacted. Mock/CLI tests only, no live host run yet. |
| Tunnel multiplexing | Listener `tunnel -L` probes `PortForward.multiplex` on the first accept per mapping; peers advertising `PeerInfo.features.port_forward_mux` share one authenticated connection across accepts with per-channel flow control, 256-channel cap and per-channel refusal, bounded queues, ~10s client keepalives under an 18s read timeout, and no TCP half-close. Each mapping binds one `rhost:rport` target. Older peers get same-connection raw fallback for the first accept, latch legacy logins thereafter, share failed-probe outcomes and retry on the next accept, and re-probe after a dead mux. `--once` remains legacy. Per-dial options rebuild from current config so enrolled trusted-device tokens are reused across mappings/re-probes without stale-save conflicts; normal mapping/legacy dials run in parallel while explicit `--trust-device` enrollment dials serialize with context-aware waiting, and a supplied OTP is consumed by the first connection attempt only. Client keepalives follow inbound inactivity (one-way outbound traffic still sends TestDelay), WindowUpdate thresholds derive from the effective advertised window (half, clamped), PipeContext cancellation stays observed until both pipes finish (including after peer Close retains data and a local writer stalls), closes the local stream promptly, drops queued data, sends Close unless the peer already closed, and synchronizes write-loop cancellation so no Data/Open frame is sent after cancel (a single Close notification may still be sent). Diagnostics report `port_forward_mux` from probed PeerInfo (`not_advertised`/`unknown` on default probes) and treat an empty `Misc.CloseReason` as peer close. Mock/CLI/integration tests only; no live 1.5.5 multiplex run claimed. |
| Terminal attachment | Not implemented or advertised. Upstream may create/remap a missing service or terminal instead of failing an attach-only request. Safe attach-only semantics remain blocked. |

The module is now `github.com/4nkitd/rustdesk-cli`. `go.mod` declares Go `1.25.6`; the inspected CI/release workflows select Go `1.27.5`. Record the actual build toolchain. Version injection uses `-X github.com/4nkitd/rustdesk-cli/internal/cli.version=<version>`, not the old `rdcli/internal/cli.version` path. Source registration and help declarations do not prove an older installed binary contains these changes.

Fill one matrix row per scenario and transport. Use the candidate's help output for command syntax.

| Field | Required detail |
|---|---|
| Candidate | Commit/tag, dirty-tree status, build Go version, artifact SHA-256, full executable path |
| Client | OS/version, architecture, filesystem/case sensitivity, shell, TTY/non-TTY |
| Peer | Official RustDesk version/build, OS/version/architecture, service/user mode, advertised features |
| Server | hbbs/hbbr versions, public/self-hosted, pinned public-key fingerprint, API version if used |
| Route | Requested mode and observed direct/relay route, approved endpoints, local/LAN/NAT topology |
| Authorization | Password/2FA mode, permissions, terminal user scope, trusted/recent-session state without identifiers |
| Feature | Scenario ID, fixture sizes/hashes, display backend/scale if relevant, expected support |
| Outcome | Expected/actual result, stdout/stderr evidence, exit code, elapsed time, cleanup result |

Cover each advertised client artifact on its native OS/architecture. Windows jobs run CLI/config/entrypoint tests with selected encrypted automation and upload fixtures. Downloads fail closed on Windows clients. Verify the peer OS separately. Include peers below/at the screenshot `1.4.0` and terminal `1.4.1` boundaries plus the current official release. Check resume rejection locally. `internal/hbb/terminal.go` requires the advertised terminal feature; a version string alone is insufficient.

## Temporary setup and local checks

- [ ] Create a unique owner-only temporary root and a manifest of every fixture, output and process. Use `umask 077` on POSIX and an owner-only ACL on Windows. Never use a personal home/Desktop or an existing remote project as a fixture root.
- [ ] Isolate `RDC_CONFIG` and the platform home/profile directories. An empty config alone does not disable GUI token fallback for the matching public-server scope. Use a disposable profile with no RustDesk GUI data, clear inherited `RDC_*` variables including OTP/debug settings, explicitly select loopback mock endpoints, and pass `--token=` to disable token fallback where no synthetic token is needed. Verify server-scoped token selection with fixtures.
- [ ] Prepare empty, small UTF-8, spaces/Unicode-name, nested, hidden, compressible and incompressible multi-block files. Record sizes and SHA-256 hashes before transfers. Add a bounded larger file only for interruption tests. Keep all content synthetic.
- [ ] Put sentinel files outside each download root but inside the disposable test area. Hash them before/after confinement tests. Use fixture symlinks only within this area.
- [ ] Reserve fixed mock ports before starting standalone helpers. On a collision, stop this run or change the fixture under a separate change; never kill an unknown listener. Track only processes started for this run.
- [ ] Run the source checks in an isolated build/test environment and save their exit codes. These are commands to run, not results:

```sh
go test -race ./... -count=1 -timeout=120s
go vet ./...
go build -trimpath -o "$FIXTURE_ROOT/bin/rdcli" ./cmd/rdcli
```

- [ ] Build and run standalone `cmd/mockrv` and `cmd/mockapi` from the candidate source if exercising their CLI paths. Use only synthetic IDs and data. Assert online bit ordering, sorted/filterable devices, API response handling, and clean JSON separately. They must never become the default for a later live run.
- [ ] Record `command -v rdcli`, the resolved installed path, its hash, `rdcli version`, and `rdcli --help`. Check the candidate by its full path as well, including help for all seven additions, transfer policies, OTP and shell timeout. Use an isolated environment without reading the user's config. Do not replace an installed binary to perform this comparison. A matching version string without a matching artifact hash is insufficient.
- [ ] Test documented usage errors and JSON-producing commands using fixtures. Assert status 2 for usage errors, status 1 for runtime/auth/network errors, and status 0 only for confirmed success, except where a released command explicitly documents another mapping. Capture stdout and stderr separately. Never require all commands to emit JSON merely because the root accepts `--json`.

## Security and relay

- [ ] S1: With generated keys, accept a valid identity chain; reject invalid server key/signature, wrong server-signed peer ID, absent peer `SignedId`, invalid peer signature, and wrong peer ID. Repeat rejection with `--yes`; it must not override a broken authenticated chain.
- [ ] S2: Reject corrupted/truncated encrypted frames and invalid framing without success, panic or unbounded allocation. Test arbitrary frame splits and coalesced frames. Use bounded fixture payloads and a deadline.
- [ ] S3: Direct-IP/insecure fallback requires the documented explicit opt-in. A normal authenticated connection must not silently downgrade. Exercise plaintext fallback only on a local mock and record that it is not encrypted interoperability evidence.
- [ ] S4: Verify config creation/replacement permissions, symlink refusal, atomic failure preservation, and secret redaction with synthetic values. Check help/errors/debug logs and process arguments for accidental disclosure. Test GUI import using generated GUI-like files only.
- [ ] S5: In the approved lab, a permission-denied operation returns a clear error and nonzero status without performing the operation. Authenticate only within the agreed attempt budget. Use mocks for broad wrong-password and 2FA-negative cases.
- [ ] R1: Run the same small transfer over normal routing and `--relay`. Confirm the actual route through approved endpoint/session evidence, rather than assuming the flag or a successful login proves relay use. Compare byte hashes.
- [ ] R2: Force relay on an approved hbbr with its expected key. Test missing/wrong key and unmatched UUID locally. Failure must be bounded and distinguish rendezvous failure, relay pairing failure, and peer authentication failure.
- [ ] R3: Interrupt only the test connection or its dedicated proxy. Confirm cancellation/timeout, partial-file handling, and reconnection behavior. Do not disable a shared network interface or restart the peer/server.
- [ ] R4: If tunnel support is in scope, use an approved loopback-only echo service on the test peer and an unused local port. Verify exact bytes, EOF and cleanup for normal and `--once` modes. Do not tunnel to an unrelated service.
- [ ] R5: If multiplex support is in scope, verify on an approved peer running RustDesk 1.5.0+ that listener accepts share one authenticated mapping connection, channel refusal stays per channel, the 256-channel cap holds, keepalive/timeout behavior matches, and closing either side closes the whole channel without half-close. Against an older peer, verify the first accept falls back to a raw tunnel on the same connection and later accepts use legacy logins; verify `--once` stays legacy. Do not claim a live 1.5.5 multiplex run without this evidence.

## Upload, download and resume rejection

`cp` requires explicit `-d up` or `-d down`; there is no direction inference in the command path. Verify omitted/invalid direction fails before connection. Upload additionally requires `--overwrite`, even for a fresh destination, because the protocol cannot guarantee atomic remote no-clobber. These templates require approval for their exact paths and overwrite scope:

```sh
"$CANDIDATE" --server "$APPROVED_SERVER" -c "$APPROVED_PEER" cp -d up --overwrite "$LOCAL_FIXTURE" "$REMOTE_FIXTURE_ROOT/"
"$CANDIDATE" --server "$APPROVED_SERVER" -c "$APPROVED_PEER" cp -d down "$REMOTE_FIXTURE_FILE" "$LOCAL_DOWNLOAD_ROOT"
```

- [ ] F1: Upload each fixture, list only its approved remote directory, download to a fresh local directory, and compare names, lengths and SHA-256 hashes. Verify remote hashes independently if approved shell access is available. Record timestamp precision rather than assuming identical filesystem semantics.
- [ ] F2: Repeat `cp -r` trees, zero-byte files, trailing separators, single-file renaming, spaces/Unicode and empty directories. Compare default hidden filtering against `cp --include-hidden` and `ls -a`. Record unsupported cases. Do not claim preservation of links, ownership, ACLs or permissions unless explicitly tested and promised.
- [ ] F3: Downloads must preserve an existing destination by default, skip it with `--skip`, and replace only an approved fixture with `--overwrite`. Test identical and different bytes, and concurrent destination creation before publication. Reject `--skip --overwrite`, upload without `--overwrite`, upload `--skip`, and `--resume` in either direction before dialing. Preserve sentinels on refused operations; do not advertise upload no-clobber/skip.
- [ ] F4: Reject traversal, absolute/drive/UNC paths, duplicate/case-colliding names, reserved partial names, symlink escapes, wrong file/job numbers, oversized blocks and premature completion in mocks. No out-of-root writes and no incomplete final file may appear.
- [ ] F5: Verify compressed and uncompressed blocks, file-level and job-level completion, peer cancellation/error, local write failure, and abrupt EOF. Use a bounded disposable filesystem for disk-full tests. Progress belongs on stderr and must not report successful completion after failure.
- [ ] F6: Interrupt bounded upload/download fixtures, then retry fresh transfers without `--resume`. Upload must restart rather than trust an unverified remote prefix. Verify exclusive `.rdcli-download` staging, directory mode `0700`, regular-file mode `0600`, current-user ownership and a single file link. Normal cleanup must remove only the current job's staging. Stale/concurrent staging must cause refusal without adoption or deletion; legacy `.download` and `.download.rdcli` files must remain untouched. Verify final hashes and byte counts independently.
- [ ] F7: Verify CLI resume rejection before dialing in both directions and download-layer rejection regardless of peer capability. There is no checkpoint adoption, saved whole-job manifest or automatic recovery. In an isolated abrupt-kill fixture, verify leftover staging blocks a new transfer. Inspect it manually, establish ownership and confirm no transfer is active before removing only the abandoned fixture staging and retrying from zero. For a directory rerun, test the selected existing-file policy for already completed entries.
- [ ] F8: Test ownership/type/link-count checks, unsafe directory permissions, staging replacement and local data tampering in fixtures. Verify fail-closed behavior where ownership checks are unavailable, including Windows clients. ACL grants are not inspected; hostile same-user or privileged processes are outside this protection. Use stable sources and independent end-to-end hashes: local staging integrity does not establish a remote checksum or detect every remote source change.
- [ ] F9: With separate mutation approval, create a disposable nested directory with `mkdir`, rename a fixture within that directory using `rename --overwrite`, then remove only fixture files with `rm --confirm-delete` and empty directories with `rm --dir --confirm-delete`. Verify missing consent, `--yes` alone, recursive delete, invalid new names, unmatched response IDs and unsupported rename peers fail without mutation. Do not use these tests on pre-existing user files.

## Terminal completion, exit and reattachment

Use a disposable terminal and only bounded commands. Record the peer shell and its quoting/exit semantics. Do not run installation scripts or modify shell startup files.

- [ ] T1: Open an interactive terminal, print a synthetic marker, resize, and close it. Verify delivered dimensions, Unicode output, EOF/Ctrl-D, cancellation, and restoration of local terminal settings after both success and failure.
- [ ] T2: On Linux/macOS, a POSIX one-shot command prints a marker, waits beyond the former idle interval, then prints a final marker. Confirm the internal completion marker, not silence, determines completion. Also test silent delays, no-output commands, shell quoting and `exec`. Verify `--command-timeout`, rejection of nonpositive timeouts and the ignored/deprecated `--idle` behavior. Keep an external bounded deadline for the run.
- [ ] T3: Execute success and nonzero POSIX and Windows PowerShell commands such as `exit 7`. Assert local status, merged output and JSON. A disconnect, terminal error or timeout must not become status 0. Test native interpreter semantics separately from the real RustDesk ConPTY path.
- [ ] T3a: With explicit session approval, measure cold and reused calls against one peer. Verify jobs never redial, busy refusal, close, expiry, lost completion, audit events and stale handle refusal. Check script argument quoting, cleanup and policy refusal with a synthetic source.
- [ ] T4: Test chunked/compressed output, prompt/command echo, marker-like user output, stdout/stderr behavior through a PTY, and a final output frame arriving next to `TerminalClosed`. Document whether a PTY merges stdout/stderr; do not promise separation without evidence.
- [ ] T5: Current-release check: help must not advertise attach/detach, persistence or saved terminal sessions. Mark live reattachment `BLOCKED`, not passed or implemented. Do not emulate attachment by opening terminal ID zero again.
- [ ] T6: Deferred attach-only gate: before any future release advertises attachment, prove stale/unknown service or terminal identity fails without creating or remapping a shell. Then test approved same-session/process continuity, bounded replay, multiple terminal IDs, cross-peer denial and resize after replay. These scenarios remain deferred, not current E2E instructions.
- [ ] T7: Close only the current run's terminal and verify its bounded task exits. Check pipeline stdin EOF still allows delayed output to drain, plus cancellation and nonzero terminal close. There is no current CLI persistent-session state to clean up. Do not terminate another user's terminal or restart the remote service.

## Screenshots

`screenshot --output <file> [--display <index>]` is registered. Screen access always needs its own approval, even if a remote-session login already succeeded.

- [ ] P1: Have the test owner display a synthetic chart with a run marker on the approved display. Request one screenshot. Decode the saved image independently; verify dimensions, format and marker instead of accepting any nonempty response.
- [ ] P2: Correlate response `sid` with the request. Test stale/wrong IDs, empty/corrupt data, peer error, permission denial, unsupported peer and timeout using mocks. Failure must not leave a file presented as a successful screenshot.
- [ ] P3: Test approved display selection, multiple monitors, scale/rotation and locked/headless/capture-permission states only where the release claims support. Never enable capture permission or unlock a session implicitly.
- [ ] P4: Reject absent output, `--output -`, negative display indices, symlink/directory output and existing files without `--overwrite`. Check private temporary-file handling, PNG limits and JSON metadata. The implementation temporarily subscribes to the selected display; verify the connection closes after the result and capture does not persist. No input events or clipboard subscription should occur. Retain only approved synthetic evidence, then remove image files.

## Explicit text clipboard

- [ ] C1: Use a dedicated desktop session whose clipboard the owner has populated with a synthetic marker. Approve remote read and remote write separately. A test on a personal clipboard requires separate permission to read, replace and restore its content; prefer the dedicated session.
- [ ] C2: Use `clipboard get` for one text update into stdout or JSON without changing the local OS clipboard. The peer may publish changes only; unchanged/empty content can time out. Use `clipboard set` with explicit text or `--stdin`, and verify success reports `submitted` with `acknowledged: false` in JSON. Confirm actual application separately through approved owner observation, never infer it from exit 0.
- [ ] C3: Check empty text, Unicode, newlines, UTF-8 validation and the 1 MiB bound for compressed/uncompressed content. Older peers may ignore empty writes; record the result. Reject simultaneous text argument and `--stdin`. Test unsupported formats and decompression failure in mocks. Do not enable file/image clipboard transfers as part of a text test.
- [ ] C4: Denied permission, unsupported session scope and timeout fail clearly. `get` needs clipboard and keyboard permissions for the peer's broadcast; `set` must not require keyboard permission. Verify default-session login starts with clipboard disabled, display capture is unsubscribed, and only explicit `get` enables receiving clipboard updates. A diagnostic command must not synchronize clipboard content. Text belongs only in the explicit get result, never debug logs or unrelated JSON metadata.
- [ ] C5: Stop subscriptions and restore/clear only the test session's clipboard as agreed. If its content changed independently during the test, ask the owner before replacing it.

## Peer 2FA

- [ ] A1: Distinguish server/API login from peer 2FA. The approved test peer should already be configured for 2FA. Do not enroll, disable, or reset a personal account for verification.
- [ ] A2: In encrypted fixtures, send `2FA Required` after password login. Exercise file, terminal, tunnel, screenshot, clipboard and both diagnostic command paths. A supplied `--otp`/`RDC_OTP` value is used only after challenge; missing input fails clearly without an interactive prompt. No operation runs before authorization, and sending the code alone must not count as login success.
- [ ] A3: Cover missing, malformed, wrong, expired and replayed codes, repeated challenges, cancellation, connection loss and timeout in mocks. Verify 6-8 ASCII-digit validation, at most one submission per connection, no resubmission on repeated challenge, and rejection of plaintext OTP even with `--yes`. A failed attempt requires an explicit fresh invocation; no automatic retry and no implicit trust enrollment (enrollment requires explicit `--trust-device`/`auth trust`).
- [ ] A4: With separate approval, complete one real valid challenge using operator-supplied `RDC_OTP` in an isolated process environment with tracing disabled. The supported `--otp` flag would expose its value in argv, so use only synthetic values there during fixture tests. Record success/failure and timing only; do not retain codes/seeds in logs, history, config, diagnostic bundles or evidence.
- [ ] A5: Use a fresh isolated client identity to avoid mistaking a trusted device or recent session for a tested challenge. Do not persist trusted-device state without explicit approval. Remove only test-created state during cleanup.
- [ ] A6: With separate approval, verify on a controlled RustDesk 1.5.1+ host that explicit `--trust-device`/`auth trust` enrolls only after a fresh OTP, later secure logins to the same server/identity scope reuse it without rotating, `auth forget` clears only the local copy (peer grant remains), and read-only `status`/`info`/`doctor`/`bench` without `--trust-device` never mutate config and report the fixed re-enroll/forget hint when a token is rejected. Confirm direct-IP/unsecured connections send no trusted-device fields. Keep tokens, scopes, blobs and forms out of evidence; existing evidence is mock only.

## Diagnostics and release decision

- [ ] D1: Verify `info` and `doctor` help describes a live authenticated probe and requires one approved target. Approval must cover the default desktop session's possible brief capture startup. Neither command requests a screenshot, retains screen content, reads clipboard content or mutates remote files. Keep local help/version inspection separate from these networked diagnostics.
- [ ] D2: On fixtures, verify distinct failures for configuration, DNS/connect, rendezvous authentication, identity verification, relay pairing, peer password/2FA, permission, unsupported feature, timeout and remote disconnect. Report the failing stage without secret values or payload dumps.
- [ ] D3: Verify human output and advertised JSON schemas separately. Validate version fields, exit codes, stderr separation and redaction using synthetic canary secrets. Preserve `unknown` versus `false` permission/security observations. Capabilities are peer advertisements, and successful probing does not establish terminal/tunnel/file permission. Match route/encryption fields to connection observations, not requested flags alone.
- [ ] D4: Review diagnostic bundles before sharing. Exclude credentials, personal peer IDs, filesystem listings outside fixtures, screenshot/clipboard content and persistent-session identifiers. Record evidence paths and hashes, not secret-bearing output inline.
- [ ] G1: Attach source-check results, encrypted-mock results, artifact checks and real-peer rows separately. Mark omitted live checks `NOT RUN` or `BLOCKED`, with their approval/fixture gap. Do not describe an unexecuted checklist as verification.
- [ ] G2: Block claims for a feature whose required scenario fails or lacks real-peer evidence. A security-fix release can explicitly defer future features without calling their cases passed. Record known limitations and the compatibility matrix in release notes.
- [ ] G3: Have the release owner reconcile the final commit, reviewed changes, CI artifact hashes and installed-binary evidence. A build/cross-compile proves compilation, not native runtime behavior.

## Cleanup and remaining fixture gaps

- [ ] Stop only recorded mock/proxy/echo processes and test terminals. Verify their listeners and sessions ended. Never use broad process-name kills.
- [ ] Inspect the local and remote fixture manifests. Confirm each cleanup path is the exact nonempty run root, is not a symlink, and contains the run's ownership marker. Refuse home, filesystem root, shared directories and paths outside the manifest. Remove only run-owned content; do not issue blind recursive deletes.
- [ ] Check sentinels and any pre-existing disposable destination copies. After an abrupt kill, inspect abandoned `.rdcli-download` staging and confirm no transfer is active before manually removing only the run-owned staging. Preserve pre-existing staging and legacy partial/checkpoint files. Remove only manifest-owned test state. Restore only explicitly approved test settings, with the owner's help if the state has changed.
- [ ] Keep redacted text evidence for the agreed retention period. Remove screenshot/clipboard payloads and authentication material from temporary storage. Record cleanup failures for the owner rather than broadening access.

Remaining evidence and fixture gaps before broad E2E claims:

1. Local combined-suite, vet, final code reviews, committed-checkout rerun, native CI build/smoke and published checksums pass for v0.2.0 as recorded above. Repeat these gates for subsequent code changes.
2. Existing command-contract, screenshot command, pipeline, completion and policy tests are more than structure-only tests. Full subprocess checks of the exact release artifact, isolated authentication environment, OS exit status and stdout/stderr still need release evidence.
3. Encrypted relay/OTP fixtures and framing regression tests exist. Real hbbs/hbbr routing, sustained file/terminal traffic and relay failure behavior still need approved E2E evidence; do not equate scripted route state with an observed real route.
4. Fresh-download policy, exclusive-staging, ownership, tampering and unconditional resume-rejection fixtures exist. Fresh-process artifact checks, abrupt-kill cleanup and native filesystem behavior still need evidence. Resume and persisted recovery are unavailable; legacy checkpoints are not adopted. Ownership checks fail closed on unsupported clients, including Windows. ACL grants and hostile same-user/privileged processes are outside the checked boundary, and local staging hashes provide no remote checksum guarantee.
5. Local shell-wrapper, parser and encrypted pipeline tests exist. Real-peer POSIX completion, output drain, exact exit status, interactive resize and terminal cleanup remain unverified here. Persistent reattachment is blocked on attach-only semantics, not merely a missing test.
6. Screenshot, clipboard, OTP, file-operation and diagnostic fixtures now exist. They use a mix of plaintext, pre-keyed encrypted and generated-key sessions. Record the specific test and transport setup with results; none establishes actual screen/clipboard behavior or official-peer permission handling.
7. The approved live attempt stopped at an offline/nonexistent rendezvous response. No feature operation ran. A reachable approved test peer is still needed for the compatibility matrix; retain that blocker without publishing its personal identifier.
8. Trusted-device v2 and port-forward multiplexing have mock/CLI coverage only. No approved live RustDesk 1.5.1+ trusted-device host or 1.5.0+/1.5.5 multiplex peer has been exercised; do not report those as live-verified.
