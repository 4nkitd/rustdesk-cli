# Changelog

## Unreleased

Local `go vet` and the race-enabled test suite pass on macOS arm64 with Go 1.27.3, and the tree cross-compiles for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64. No live-peer interoperability is claimed for these changes.

### Fixed

- A tag entry whose peer ID contained `=` made the whole config unreadable. The parser split each `"id" = [...]` line at its first `=`, which can sit inside the quoted ID, so `Load` failed with `expected array` and every command that reads the config exited 1 until the file was edited by hand. The quoted key is now skipped before looking for `=`. The round-trip property test now uses every test value as a peer ID and a tag ID as well; six values containing `=` failed before this change.
- `import-gui` stored RustDesk's encoded peer file name as the peer ID. RustDesk saves a peer whose ID contains `<>:/\|?*`, such as `192.168.1.5:21118`, as `base64_` plus the padded base64 of the ID and decodes it when listing peers (`PeerConfig::path` and `PeerConfig::peers` in hbb_common). rdcli kept `base64_MTkyLjE2OC4xLjU6MjExMTg=` as the ID, which could not connect anywhere and, through the parser bug above, broke the config on the next load. The name is now decoded as strictly as the libsodium call RustDesk uses, so a non-canonical spelling cannot alias a real peer; a name that does not decode, or does not decode to UTF-8, is skipped. An entry an older build stored under the encoded name is moved onto the decoded ID with its tags, instead of leaving two peers that make every matching name and tag ambiguous. Before: `import-gui` exited 0, then `tag ls` and `connect` exited 1 with a parse error. After: `connect linux` resolves to `192.168.1.5:21118`.
- Listing commands exited 0 when their output could not be written. `devices`, `devices search`, `tag ls` and `ping`, with or without `--json`, and the `ls` table discarded the write error, so `rdcli devices --json > devices.json && use devices.json` continued with an empty file on a full disk. Reproduced against the previous build with stdout on Linux `/dev/full` (ENOSPC) and on a read-only descriptor (EBADF): old exit 0, new exit 1 with the write error on stderr. Normal output is byte-identical. A closed stdout (`>&-`) is not a failure case: the Go runtime reopens it on `/dev/null`. One-line confirmations such as `tag add`'s still ignore write errors because the change has already been made.
- The desktop-app token reader matched `[options]` keys by prefix, so any key beginning with `access_token` was read as the token. A neighbour such as `access_token_expiry` placed above the real key answered first, and one with no real key present still made `auth status` report "logged in (gui)". The value is sent as the address-book bearer token. The key now has to match exactly. I have not confirmed that current RustDesk builds write such a neighbour key; the defect is in the matching rule, reproduced against hand-written files in `internal/config/gui_token_test.go`.
- `devices --tag` was the only tag matcher that compared case-sensitively, so a device tagged `Prod` was hidden from `rdcli devices --tag prod` while `rdcli ping prod`, `rdcli -c prod ...` and `rdcli devices search prod` all acted on it. README documents refs as matching a "case-insensitive name substring or tag" and `ResolveRef` folds case, so the filter contradicted both the documented contract and every operational command; a user could act on a machine the listing could not find. `--tag` still matches a whole tag rather than a substring.
- Every malformed machine reference exited 1, which README reserves for runtime, auth and network failure. An empty or whitespace-only reference, an ambiguous one, one matching an empty configured ID, and an unknown one are all permanent argument errors a retry can never clear, so a script backing off on 1 would retry forever. `ResolveRef` now returns a usage error and the CLI exits 2, matching the `tunnel` correction. This covers `ls`, `cp`, `sh`, `ping`, `info`, `doctor`, `mkdir`, `rm`, `rename`, `screenshot`, `clipboard`, `tunnel`, `tag` and `-c/--connect`.
- `tag add <id> ""` reported success and stored an empty tag. `ResolveRef` rejects an empty or whitespace-only reference before it reaches tag matching, so such a tag can never select a machine; it only appeared as a stray entry in `tag ls` and `devices`. Empty and whitespace-only tags are now rejected on add. Removal stays unvalidated so an entry an older build or a hand-edited config already stored remains removable.
- Bound the download and recursive-listing receive loops. `Login` clears the connection deadline on success, and neither loop set one again, so a peer that completed login and then stopped sending left `cp --direction down` and `ReadAllFilesList` blocked forever with no output and no exit. The keepalive reply in the download loop was also an unbounded write, so a peer that stopped reading stalled the client the same way. Both loops now arm an idle window before every receive, renewed by every peer message, and the keepalive reply uses the bounded transfer write. The window is `--timeout` but never less than 30s, which is what RustDesk's own client allows a silent peer (`SEC30` in `src/client/io_loop.rs`); a Linux or macOS peer sends nothing while it lists a recursive download, so a shorter window would abort transfers the official client completes. Reproduced as three hangs against fixture peers in `internal/hbb/transfer_idle_test.go`.
- Stop corrupting stored tags. `[tags]` arrays were truncated at the first `#` and split on every `,`, both of which the writer emits unescaped inside quoted values, so `prod#eu` reloaded as `"prod` and `team:a,b` became two tags. Because each save rewrote the parsed values, the damage persisted on disk. Arrays are now scanned quote-aware and malformed arrays are rejected instead of salvaged. Reproduced against the v0.2.0 binary.
- `RemoveTag` compacted over the stored backing array, rewriting any slice a caller had already received from `TagsFor`. Tag mutations now allocate, and `TagsFor` hands out copies. An existing-but-empty entry, which a hand-written `"id" = []` produces, is now removable instead of listing forever as a nameless device.
- `progressSpinner` was not total over its input domain: a percentage at or below -5 reached `strings.Repeat` with a negative count and panicked. No transfer caller is known to produce one, so this is a latent defect rather than an observed crash. The bar is now clamped, and `cp` clamps once before printing so the bar and the percentage always agree.
- `tunnel -L` reported the requested local port rather than the bound address. With the documented `-L 0:...` form the kernel assigns an ephemeral port, so the banner said `127.0.0.1:0` and left no way to find the listener. An empty remote host in `-L` is now rejected before dialing instead of being passed to the peer.
- `tunnel` was the only command that exited 1 for bad arguments. A missing `-L` exited 2 but every malformed `-L` spec, and an unexpected positional alongside `-c`, exited 1, which README reserves for runtime, auth and network failure. A script retrying on 1 would keep retrying a permanently malformed invocation. All of them now exit 2.
- `import-gui` truncated peer metadata at the first `#` before checking for quotes, so a hostname such as `web#1` was imported as the literal `"web` and used as both the display name and a tag.
- `auth set ""` printed "token saved" and stored nothing, after which `auth status` reported "logged in (gui)" from the desktop-app fallback. Empty and whitespace-only tokens are rejected.
- Tables measured column widths in bytes, so a non-ASCII name or tag shifted every column to its right. Widths are now counted in runes, the last cell of each row is no longer padded, and rows longer than the header no longer panic with an index out of range. Double-width runes such as CJK remain under-counted.

### Security

- The terminal session bypassed `PeerText`, unlike the screenshot, clipboard, diagnostics and transfer sessions. A peer's open-refusal message, terminal error, close reason and reported version reached stderr raw from `sh`. A hostile or compromised peer could send OSC/CSI sequences that retitle or clear the operator's terminal, and an echoed password was printed verbatim. All six sites now go through `PeerText`, which strips control characters and redacts submitted credentials. They join the secret-boundary suite in `internal/hbb/terminal_boundary_test.go`.
- Rendezvous and relay refusal text (`PunchHoleResponse.other_failure`, `RelayResponse.refuse_reason`) was also returned raw. These replies arrive before any peer authenticates, and without a login token the rendezvous stream is plaintext TCP, so anyone on the network path could choose the text. They are now sanitised the same way, with the token and key redacted. Covered against a real TCP listener in `internal/hbb/rendezvous_boundary_test.go`.
- Remote text also reached the terminal raw outside error messages. The `ls` table printed peer file names unchanged, `devices` and `tag ls` printed address-book names, tags and platforms from the API server unchanged, and the relay address from the rendezvous reply was repeated verbatim in dial errors. Table cells and tag listings now have control characters stripped before columns are measured, and a relay address containing control characters is rejected before dialling. `--json` output already escaped these and still carries the exact values. A remote reason made only of control characters now reads "remote gave no printable reason" instead of printing a blank line. Bidirectional-override characters such as U+202E still pass through: they can reorder how text looks, but cannot run terminal commands.
- `machineUUID` invoked `ioreg` through `PATH` on every platform. Its output is used directly as the secretbox key that decrypts GUI-stored peer passwords, so any writable `PATH` entry could choose that key. The helper is now `/usr/sbin/ioreg` by absolute path and runs only on darwin. Windows behaviour is unchanged: no identifier was available before and none is now.
- On linux the machine identifier is read from `/var/lib/dbus/machine-id` first and `/etc/machine-id` second, matching the `machine_uid` crate RustDesk reaches through `get_uuid()`. The two files diverge on cloned VMs and in containers, where the previous order derived a key that could not decrypt GUI-stored passwords.
- Bound address-book and login response bodies at 8 MiB. Both used `io.ReadAll`, so the 30s client timeout was the only limit on what a hostile or compromised API server could stream into memory. The HTTP status is now checked before the body is read, so a large error response still reports its status.
- Bound the online-status frame decoder. `queryOnlineTCP`, reached by `devices` and `ping`, used the package-level `DecodeFrame`, whose shared codec had no payload limit and whose two-value signature discards the decode error. A rendezvous server could declare a frame approaching the 1 GiB wire maximum and the client would keep buffering until the deadline. The shared codec now carries the 64 MiB cap and the caller handles the error.
- `decodeFrame` returns a three-index slice, so a decoded frame's capacity stops at its own bytes rather than extending into the buffer that later reads append to.

### Performance

- Reuse the per-connection socket read buffer. `readFrame` runs once per protocol message and allocated a fresh 4 KiB buffer each call. `BenchmarkReadMessage` on darwin/arm64 with 200-byte messages: 339.2 ns/op, 4330 B/op, 1 alloc/op before; 29.3 ns/op, 234 B/op, 0 allocs/op after.

### Testing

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
