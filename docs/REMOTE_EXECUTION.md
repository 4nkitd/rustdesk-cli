# Secure remote-execution playbook

Operational guide for running commands and files on RustDesk peers with `rdcli`. It covers exact-peer selection, policy and audit, hardened one-shot `sh`, SSH through `tunnel --once`, staged uploads, and fleet execution.

## Scope and evidence boundaries

- **Evidence.** This guide covers the current documented CLI interfaces, including the Unreleased trusted-device v2 and port-forward multiplexing additions. Neither protocol fixtures nor interpreter tests establish live RustDesk compatibility. See [verification](VERIFICATION.md).
- **Trust model.** `rdcli` is a client, not a sandbox. `allow_exec` means the authenticated peer account may run commands. Policy limits what this CLI may request; it does not restrict what an allowed remote command can do.
- **Platform limits.** The peer OS selects the shell. Windows clients cannot use `tunnel --once` or downloads. `--resume` is unavailable because the protocol cannot prove remote-prefix freshness.

## Credentials, files, and environment

Use a dedicated OS account and dedicated `HOME` for automation, separate from personal desktop/GUI profiles. Restrict the home/config directory to `0700` and files to `0600`.

- Config `~/.config/rdcli/config.toml` is loaded only as a regular file owned with no group/other bits (Unix; `chmod 600`). Symlinks, non-regular files, and permissive modes are refused. Treat it as a credential file, not an encrypted vault. Trusted-device v2 tokens inside it (`trusted_device_token`/`trusted_device_scope`) are encrypted with the local machine UUID (not portable) and can skip 2FA when accepted by the matching host and verified peer identity; local `auth forget` clears only the local copy. All config writers (trusted-device callbacks, `connect`, `disconnect`, `auth set`/`logout`, `tag add`/`rm`, and `import-gui`) use the same re-read/modify/save helper, and `config.Load`/`Save`/`Update` share an in-process RWMutex so concurrent reads see consistent state (no cross-process lock); saving drops comments/unknown keys.
- **Trusted-device enrollment is explicit and needs approval.** `--trust-device` or `auth trust` requests enrollment/re-enrollment during a 2FA challenge on an authenticated encrypted connection with a verified peer identity; direct-IP and unsecured connections are rejected and never send support flags/tokens. Both require policy `config_write` (plus target policy), and `auth forget` likewise requires `config_write` and target policy while only clearing local state. Read-only commands (`status`, `info`, `doctor`, `bench`) without explicit `--trust-device` never mutate config and report a fixed re-enroll/forget hint. Tokens, their hex/base64 forms, encrypted blobs, and scopes are redacted from errors, diagnostics/debug output, and audit records.
- Policy and audit files: keep policy at `0600` in a `0700` directory. New audit logs are created `0600`; existing logs must also be private (group/other permission bits are refused with a `chmod 600` remediation), and symlinks/non-regular paths are refused. Use dedicated paths such as `/var/lib/rdcli-deploy/policy.json` and `/var/lib/rdcli-deploy/audit.jsonl`.
- SSH keys, `known_hosts`, and job directories: `0600`/`0700`, owned by the deploy account; never shared or world-writable.
- Clear inherited `RDC_*` variables (`RDC_PASSWORD`, `RDC_TOKEN`, `RDC_OTP`, `RDC_SERVER`, `RDC_KEY`, `RDC_CONFIG`, `RDC_POLICY`, `RDC_AUDIT_LOG`) before running automation, or start from a clean environment:

```sh
env -u RDC_PASSWORD -u RDC_TOKEN -u RDC_OTP -u RDC_SERVER -u RDC_KEY \
    -u RDC_CONFIG -u RDC_POLICY -u RDC_AUDIT_LOG \
    /usr/local/bin/rdcli --policy /var/lib/rdcli-deploy/policy.json \
      --audit-log /var/lib/rdcli-deploy/audit.jsonl --help
```

Or use `env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin ...` and pass explicit flags. Prefer explicit `--policy`/`--audit-log` over relying on inherited environment.

- **No secrets in argv or `ProxyCommand`.** Arguments can appear in process listings, shell history, and traces. Use protected config, `--password-file`, `connect --password-stdin`, `auth set --stdin`, or a controlled environment variable for one invocation. Do not combine `--password-stdin` with `sh --stdin`; both consume local standard input.
- **OTP is per connection.** `--otp`/`RDC_OTP` sends one 6–8 digit code after a 2FA challenge on that encrypted connection; it is never saved. One OTP attempt is allowed per connection, and a rejected code requires a new connection with a fresh code. For fleet runs, each peer connection can require its own valid code; if codes differ per peer, run per-peer workers instead of one fleet invocation. In listener `tunnel` mode, one supplied OTP is consumed by the first connection attempt and never replayed across legacy accepts or mux re-probes; later connections need a reusable trusted-device token or a fresh tunnel invocation. A previously enrolled trusted-device v2 token stored in the config for the matching server and verified peer identity can bypass the 2FA challenge when the host accepts it; tokens are encrypted at rest with the local machine UUID and are not portable across machines. Mapping/accept logins rebuild dial options from current config so an enrolled token is reused later; `exec` loads each host's own token/callbacks, rejects direct-IP selections with `--trust-device` before dialing, and enforces `config_write` before selection/dialing. Normal token reuse never rotates the token, and a rejected stored token is cleared only by explicit `--trust-device` or `auth forget`; read-only commands leave config untouched while OTP fallback still works. Prefer `RDC_OTP` from a protected environment or operator input rather than `--otp` (visible in argv).
- **Do not use `--yes` or a peer's `allow_insecure` in automation.** Each explicitly allows an unsigned, unencrypted connection on a trusted network; neither is deletion/overwrite consent or can bypass a broken signed identity chain or send OTP over plaintext. Policy `allow_insecure` defaults to `false`; leave it false.
- **Exact IDs.** Resolve names/tags to one exact numeric ID before acting; ambiguous matches fail rather than choosing arbitrarily. Security-sensitive scripts should use exact numeric IDs directly, not names or substrings.

## Timeouts, exit codes, and retries

| Control | Meaning |
|---|---|
| `--timeout <duration>` | Per-connection timeout (default 10s). Downloads also abort after this long without peer data, never sooner than 60s. |
| `sh --command-timeout` / `exec --command-timeout` | Wait bound for one-shot command completion after opening the terminal (default 5m). |
| Local `timeout` wrapper | Bounds the local CLI process (GNU coreutils; on macOS use `gtimeout` if installed). It does not guarantee remote process termination. |
| SSH `ConnectTimeout` / `ServerAlive*` | Bound SSH connection establishment and dead-peer detection, separately from `rdcli` flags. |

- `rdcli` exit codes: `0` success, `1` runtime/auth/network/policy failure, `2` usage error. Confirmed remote `sh` exit statuses are returned as-is, including `1` and `2`, so shell exits collide with CLI codes. `exec` aggregates to `0` (all hosts succeeded), `1` (any failure/nonzero/error), or `2` (usage); per-host status is in `results[].exit_code` under `--json`.
- A local timeout or disconnect (including SSH disconnect or `SIGINT`/`SIGTERM`) stops waiting; it does not provide remote cancellation. Design remote commands to be idempotent and avoid ambiguous mutations.
- Do not automatically retry uncertain outcomes (timeout, transport error, disconnect after submission). Check remote state, logs, and audit records first. `--resume` is rejected; start fresh transfers.

## Policy and audit

Global flags: `--policy <path>` / `RDC_POLICY` and `--audit-log <path>` / `RDC_AUDIT_LOG`. Both are available to commands as inherited root flags.

### Policy

Policy is strict JSON, schema version `1`. Unknown fields or wrong types are rejected. Fields:

- `allowed_servers`, `allowed_peers`, `allowed_tags`: allowlists constraining the rendezvous server/configured API server host:port (API default ports 443/80 must be listed explicitly), exact peer IDs, and local config tags. For tag selection, note that `exec --tag` reads address-book/local tags while policy `allowed_tags` checks local config tags; use `allowed_peers` or local tags when that matters.
- `read_only`: denies `exec`, `tunnel`, `copy`/`cp`, file mutation, `clipboard_set`, and config writes (including `auth trust`, `auth forget`, `auth set`/`logout`, `connect`, `disconnect`, `tag` writes, and `import-gui`). Read commands (`ls`, `ping`, `status`, `bench`, `info`/`doctor`, `devices`, `tag ls`, `auth status`) remain allowed subject to server/peer policy and are audited. `status --trust-device` requires `config_write` because it may clear or enroll a credential.
- `allow_exec`, `allow_tunnel`, `allow_copy`, `allow_file_mutation`, `allow_screenshot`, `allow_clipboard_get`, `allow_clipboard_set`, `allow_config_write`, `allow_insecure`: booleans. `allow_insecure` covers both `--yes` and a peer's `allow_insecure` config setting, and defaults to `false`; all other `allow_*` gates default to `true`.
- Allowlist arrays, when present, must be non-empty and contain no blank or control-character entries. Omit the server list to skip server filtering, or omit both peer/tag lists to skip peer filtering.

Violations fail before dialing or mutating anything. `import-gui` preflights all imported/migrated IDs against the original config before mutating; discovery paths check the API server policy and filter denied peers before network probes; `devices` omits disallowed peers. `info`/`doctor` report policy denials as `policy_denied` with exit 1.

Deploy policy example (`/var/lib/rdcli-deploy/policy.json`, mode `0600`):

```json
{
  "version": 1,
  "allowed_servers": ["rs-ny.rustdesk.com:21116"],
  "allowed_peers": ["1234567890"],
  "read_only": false,
  "allow_exec": true,
  "allow_tunnel": false,
  "allow_copy": true,
  "allow_file_mutation": true,
  "allow_screenshot": false,
  "allow_clipboard_get": false,
  "allow_clipboard_set": false,
  "allow_config_write": false,
  "allow_insecure": false
}
```

Replace the server and lists with your actual server and exact peer IDs/tags. For a tag-based allowlist, add `"allowed_tags": ["prod"]` (and keep it non-empty). For SSH access, use a separate policy with `allow_tunnel: true` and `allow_exec`/`allow_copy`/`allow_file_mutation` as needed. For a read-only policy set `"read_only": true` and adjust the allow gates as required.

### Audit

Audit appends one JSON object per line (`JSONL`). Fields: required `version: 1`, `time`, `action`, `outcome`; optional `peer_id`, `server`, `exit_code`, `error`, `duration_ms`. Action commands write a `started` record before any dial/mutation, then a completion record (`success`, `failure`, or `denied`) afterward; `auth trust` and `auth forget` use actions `auth_trust` and `auth_forget`. `exec` records a selection-phase `started` record before API/rendezvous discovery, per-host `started` records before launching workers, and each host's completion immediately when it finishes. Discovery failures write a failure/denied record. A missing/unwritable/too-open/`0644`/symlink audit path aborts before the action or discovery network access. New logs are created `0600`, and opening refuses symlinks or non-regular files. Records omit secrets (including short, escaped, password-file/stdin, and GUI-fallback values, trusted-device token forms, encrypted blobs, and scopes) and sanitize control characters so they cannot forge JSONL records or inject terminal control sequences. Read commands (`devices`, `devices search`, `tag ls`, `ping`, `ls`, `info`, `doctor`, `status`, `bench`, `auth status`) are audited too.

Illustrative record:

```json
{"version":1,"time":"2026-12-21T21:30:00Z","action":"exec","peer_id":"1234567890","server":"rs-ny.rustdesk.com:21116","outcome":"success","exit_code":0,"duration_ms":842}
```

Inspect records without assuming values:

```sh
jq -c '{time,action,peer_id,outcome,exit_code,error,duration_ms}' /var/lib/rdcli-deploy/audit.jsonl
```

Run commands with explicit policy and audit paths:

```sh
timeout 90s env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin \
  /usr/local/bin/rdcli \
    --policy /var/lib/rdcli-deploy/policy.json \
    --audit-log /var/lib/rdcli-deploy/audit.jsonl \
    exec --target 1234567890 --command-timeout 60s --json -- /usr/bin/uptime
```

## Hardened one-shot `sh`

`rdcli sh [<ref>] [command]` opens an interactive PTY without a command or script. One-shot flags:

- `--stdin`: reads local stdin, bounded at 1 MiB, and forwards it as data (base64/heredoc) to the remote command rather than interpolating it into shell source. One-shot only; larger input is rejected.
- `--cd <dir>`: changes to the remote directory before running; a failed `cd` or environment setup returns a remote nonzero status instead of running in the previous directory.
- `--env KEY=VALUE`: repeatable. `KEY` must be a valid POSIX identifier; the value is safely single-quoted for the remote shell and never evaluated as shell code. Invalid names are rejected.

Interactive mode rejects one-shot flags and JSON. Output combines stdout and stderr. Deprecated `--idle` is ignored. Only an explicit completion marker confirms a remote exit. Check `completion` and `failure_kind` in JSON. Status outside 0–255 is preserved in JSON and maps to local failure 1. Truncation stops reading at 1 MiB and may leave completion unknown. JSON strings are UTF-8, not a lossless binary transport.

On Linux/macOS a `--script` is checked with `sha256sum` or `shasum -a 256` before `sh -c`, with `$0` set to `rdcli-script`. It is not installed. Supply a UTF-8 source of at most 64 KiB. Use short arguments to stay within PTY and OS limits. Use `--script -` for source from stdin or `--stdin` with a local file for separate input.

Windows requires an interactive Windows PowerShell 5.1 or PowerShell 7 terminal; RustDesk picks the shell. The bootstrap removes PSReadLine only in that terminal, checks a framed request and starts the same PowerShell again, noninteractive and without profiles. Limit command text to 14,000 UTF-8 bytes and the child command line to 31,000 characters. `--stdin` feeds the child's standard input (for example `[Console]::In.ReadToEnd()`), not pipeline objects. Use `exit N` when status matters. Unhandled PowerShell errors stop the command. Ordering between streams is not guaranteed. The client checks numbered frames and exit status, not prompts. A different interpreter or restricted console may fail or time out.

`--interpreter powershell` creates an exclusive random `.ps1` in the remote account's temp directory, checks the staged bytes and runs the file under the host's execution policy. UTF-8 scripts get a BOM for Windows PowerShell. Use a trusted private temp directory. The wrapper removes its file in `finally`. Abrupt terminal or host loss can leave a file. Inspect before manual cleanup. No policy override, service or scheduled task is installed.

### Live owners

`session open` holds one verified terminal in the foreground. `session use` and `job start` accept command text, not `sh` options. All clients must specify the exact ID and same server. A local AF_UNIX socket is scoped to an owner-only directory (Windows requires AF_UNIX support and a private ACL). Anyone with access to the user's processes is trusted. The handle is a local selector, not a RustDesk service ID. Do not publish handles or output. Idle expiry defaults to 5 minutes (1 second to 1 hour), excluding running work. A crashed owner can leave a stale socket. It cannot reconnect.

Supply policy and audit paths to the owner at open and to the invoking client. The owner checks its original policy and rereads the policy file before use. It logs `session.run` before sending and on completion. Use a separate authorized owner per concurrent task. `job cancel` interrupts the wait and retires that connection. Polling `job status` and `job logs` never runs a command. States are `running`, `succeeded`, `failed` or `unknown`; `cancellation_requested` is not proof of termination.

Examples with exact IDs:

```sh
printf 'a b\n' | env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin \
  /usr/local/bin/rdcli \
    --policy /var/lib/rdcli-deploy/policy.json \
    --audit-log /var/lib/rdcli-deploy/audit.jsonl \
    sh --stdin 1234567890 'wc -c'

env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin \
  /usr/local/bin/rdcli \
    --policy /var/lib/rdcli-deploy/policy.json \
    --audit-log /var/lib/rdcli-deploy/audit.jsonl \
    sh --cd /srv/app --env MODE=readonly --env 'DOT=a b' \
      1234567890 './run.sh </dev/null' </dev/null
```

Use `</dev/null` on both sides when the command needs no input; this prevents a remote command from waiting on the PTY or consuming local bytes. Never put secrets in the command string (they may appear in remote process listings or shell history); use remote environment/file permissions or bounded stdin where appropriate.

## Fleet `exec`

`rdcli exec [flags] -- <command...>` runs one command over selected peers:

- Selection: `--target <ref>` (repeatable), `--tag <tag>` (repeatable), and `--online` (filters tag-selected devices to online peers). At least one `--target` or `--tag` is required. Prefer exact IDs via `--target` for critical work.
- `--parallel N` defaults to `4` and accepts `1..32`.
- `--command-timeout` defaults to `5m`.
- Inherited common flags include server/authentication, `--timeout`, `--json`, `--policy`, and `--audit-log`.
- Everything after `--` is joined with spaces for the peer shell. Preserve quoting by passing one string, for example `-- 'df -h / | tail -n 1'` on POSIX peers. Peer IDs are never interpolated into shell code.

Results are deterministic and sorted by ID. JSON output is one object:

```json
{
  "version": 1,
  "success": true,
  "results": [
    {
      "id": "1234567890",
      "success": true,
      "exit_code": 0,
      "output": "...",
      "duration_ms": 412
    }
  ]
}
```

Each result contains `id`, `success`, `exit_code`, `output`, `duration_ms`, and optional `error`. Human mode prints per-host headers and output. Aggregate exit is `0` only when every host succeeded; any nonzero remote exit, failure, or error gives `1`; usage errors give `2`. A timeout/disconnect does not guarantee remote cancellation. No automatic retries are performed; if an outcome is uncertain, inspect result/audit logs and remote state before retrying.

Direct example on Linux/macOS peers:

```sh
timeout 90s env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin \
  /usr/local/bin/rdcli \
    --policy /var/lib/rdcli-deploy/policy.json \
    --audit-log /var/lib/rdcli-deploy/audit.jsonl \
    exec --target 1234567890 --target 1234567891 \
      --parallel 4 --command-timeout 60s --json -- /usr/bin/uptime
```

Select compatible interpreters for each run. Each host uses its own stored password/trusted-device credential and conditional callbacks; `--trust-device` enforces `config_write` before selection/dialing and fails the whole batch before workers start if any selected peer is a direct IP. With peer 2FA, each connection needs a valid OTP unless a stored trusted-device v2 token for that peer and server is accepted without a 2FA challenge; one shared `--otp` cannot supply different per-peer codes.

## Fleet validation and parallel worker

Validate `devices --tag prod --online --json` before running anything. This example rejects unexpected schemas, non-numeric IDs, duplicates, empty batches, and batches over the cap. It writes validated IDs newline-separated, then NUL-delimited for `xargs -0`.

```sh
set -eu
umask 077
JOB=$(mktemp -d /var/lib/rdcli-deploy/jobs/fleet.XXXXXX)
mkdir -m 700 "$JOB/results" "$JOB/audit"
MAX_BATCH=25
POLICY=/var/lib/rdcli-deploy/policy.json
WORKER=/usr/local/libexec/rdcli-prod-worker.sh

env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin \
  /usr/local/bin/rdcli --policy "$POLICY" --audit-log "$JOB/audit/devices.jsonl" \
    devices --tag prod --online --json > "$JOB/devices.json"

jq -e -r --argjson cap "$MAX_BATCH" '
  if (.version == 1 and (.devices | type) == "array") then .devices
  else error("unexpected devices schema") end
  | map(.id)
  | if all(.[]; type == "string" and test("^[0-9]+$")) then . else error("non-numeric peer ID") end
  | if length == 0 then error("no online devices") else . end
  | if length == (unique | length) then . else error("duplicate peer ID") end
  | if length <= $cap then . else error("batch exceeds cap") end
  | .[]
' "$JOB/devices.json" > "$JOB/ids.txt"

tr '\n' '\0' < "$JOB/ids.txt" > "$JOB/ids.nul"
[ -s "$JOB/ids.nul" ] || { echo "no validated IDs" >&2; exit 1; }

xargs -0 -n1 -P4 "$WORKER" "$JOB" < "$JOB/ids.nul"
```

The trusted worker receives the exact ID as a positional argument, never via `sh -c`/`eval`, and stores per-host logs and return codes:

```sh
#!/bin/sh
set -eu
JOB=$1
ID=$2

case "$ID" in
  ''|*[!0-9]*) echo "invalid peer ID" >&2; exit 2 ;;
esac

HOST_DIR="$JOB/results/$ID"
mkdir -m 700 "$HOST_DIR"

rc=0
# Add timeout(1) around this invocation on hosts that provide it.
env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin \
  /usr/local/bin/rdcli \
    --policy /var/lib/rdcli-deploy/policy.json \
    --audit-log "$HOST_DIR/audit.jsonl" \
    exec --target "$ID" --command-timeout 60s --json -- /usr/bin/uptime \
    > "$HOST_DIR/result.json" 2> "$HOST_DIR/stderr.log" || rc=$?
printf '%s\n' "$rc" > "$HOST_DIR/exit_code"
exit 0
```

Use a policy whose `allowed_peers`/`allowed_tags` cover exactly the validated batch. Review `results/*/exit_code`, `results/*/result.json`, and `results/*/stderr.log` after the run. `xargs` does not retry; a `1`/`2` return or timeout is not proof the remote command did not run, so verify remote state before a manual retry. Keep the batch cap below fleet capacity and do not build remote command strings from device metadata or IDs.

## SSH through one-shot `tunnel --once`

Use a dedicated SSH host stanza with the exact peer ID, fixed absolute paths, a static `ProxyCommand`, a dedicated `known_hosts`, and `HostKeyAlias`. Do not use `StrictHostKeyChecking=no`, interactive prompts, agent forwarding, or secrets in `ProxyCommand`.

Pre-provision the remote host key in the dedicated `known_hosts` file through a trusted channel before first use; `StrictHostKeyChecking yes` rejects unknown or changed keys.

`/var/lib/rdcli-deploy/.ssh/config` (mode `0600`):

```sshconfig
Host rdcli-prod-1234567890
    HostName 127.0.0.1
    User deploy
    Port 22
    IdentityFile /var/lib/rdcli-deploy/.ssh/id_ed25519
    IdentitiesOnly yes
    HostKeyAlias rdcli-prod-1234567890
    UserKnownHostsFile /var/lib/rdcli-deploy/.ssh/known_hosts_rdcli
    StrictHostKeyChecking yes
    BatchMode yes
    ForwardAgent no
    ConnectTimeout 15
    ServerAliveInterval 15
    ServerAliveCountMax 3
    ProxyCommand /usr/bin/env -i HOME=/var/lib/rdcli-deploy PATH=/usr/bin:/usr/local/bin /usr/local/bin/rdcli --timeout 15s --policy /var/lib/rdcli-deploy/policy.json --audit-log /var/lib/rdcli-deploy/audit.jsonl -c 1234567890 tunnel --once --to 127.0.0.1:22
```

Notes:

- The `ProxyCommand` hard-codes the exact peer ID and fixed paths; no `%h` expansion or shell variables carry peer/host input. `rdcli`'s `--once` stream carries the SSH protocol on stdin/stdout and always uses the single legacy raw tunnel (no multiplex negotiation; mux applies only to listener-mode `-L` mappings). Never use `--password-stdin` inside `ProxyCommand`: it would consume the tunnel stream. Put the dedicated peer credential in the protected config under the dedicated `HOME` (mode `0600`); never put passwords, tokens, OTPs, or keys in `ProxyCommand`.
- `env -i` clears inherited `RDC_*` variables. The policy must permit the tunnel (`allow_tunnel: true`) and allow the exact peer/server.
- `HostKeyAlias` gives this dedicated entry a stable name in the dedicated `known_hosts`; do not reuse a personal `known_hosts` file. Keep `BatchMode yes` and `ForwardAgent no`.
- Run SSH under a local timeout where available and redirect stdin if the remote command needs none:

```sh
timeout 60s ssh -F /var/lib/rdcli-deploy/.ssh/config \
  rdcli-prod-1234567890 'id' </dev/null
```

A local timeout only stops the client; it does not guarantee the remote SSH session or command is cancelled.

## Staged upload and execution

Pre-provision a `0700` deploy-owned parent directory on the remote host, for example `/srv/rdcli-deploy/jobs` owned by `deploy:deploy`. Create one private `0700` job directory per deployment inside it; never stage into a shared/world-writable directory. Pin a local SHA-256 digest, verify it remotely with `sha256sum` on Linux or `shasum -a 256` on macOS, execute with `</dev/null` when no input is needed, and remove only the exact job directory on exit.

Policy above must allow `exec` and `copy` for this host. The artifact example is `./dist/deploy.sh`:

```sh
#!/bin/sh
set -eu
umask 077

POLICY=/var/lib/rdcli-deploy/policy.json
AUDIT=/var/lib/rdcli-deploy/audit.jsonl
PEER_ID=1234567890
JOBS=/srv/rdcli-deploy/jobs
ARTIFACT=./dist/deploy.sh

run_rdcli() {
  env -i HOME=/var/lib/rdcli-deploy PATH=/usr/local/bin:/usr/bin:/bin \
    /usr/local/bin/rdcli --policy "$POLICY" --audit-log "$AUDIT" "$@"
}

if command -v sha256sum >/dev/null 2>&1; then
  DIGEST=$(sha256sum "$ARTIFACT" | awk '{print $1}')
else
  DIGEST=$(shasum -a 256 "$ARTIFACT" | awk '{print $1}')
fi
printf '%s\n' "$DIGEST" | grep -Eq '^[0-9a-f]{64}$'

JOB="$JOBS/job.$(date +%s).$$"
run_rdcli -c "$PEER_ID" sh "umask 077 && mkdir -m 700 '$JOB'" </dev/null

cleanup() {
  status=$?
  trap - 0 1 2 15
  if [ -n "${JOB:-}" ]; then
    run_rdcli -c "$PEER_ID" sh "rm -rf -- '$JOB'" </dev/null || \
      echo "cleanup failed for exact job dir: $JOB" >&2
  fi
  exit "$status"
}
trap 'exit 129' 1
trap 'exit 130' 2
trap 'exit 143' 15
trap cleanup 0

run_rdcli -c "$PEER_ID" cp -d up --overwrite "$ARTIFACT" "$JOB/"

run_rdcli -c "$PEER_ID" sh --cd "$JOB" --env "EXPECTED=$DIGEST" '
  if command -v sha256sum >/dev/null 2>&1; then
    printf "%s  %s\n" "$EXPECTED" deploy.sh | sha256sum -c -
  else
    printf "%s  %s\n" "$EXPECTED" deploy.sh | shasum -a 256 -c -
  fi
' </dev/null

run_rdcli -c "$PEER_ID" sh --cd "$JOB" '/bin/sh ./deploy.sh </dev/null' </dev/null
```

Rules:

- `$JOB` is constructed locally from a fixed `0700` parent and safe characters and is always quoted. Cleanup removes only `$JOB`, never `$JOBS` or another job directory. If cleanup fails, inspect and remove that exact directory after confirming no deployment is active.
- Pin `DIGEST` from the trusted local build (or build-system metadata). The remote check uses the same pinned value; mismatch returns nonzero and `set -e` stops before execution.
- The upload uses the required `--overwrite` for `cp -d up`; if the policy denies `copy`, it fails before dialing. `--resume` is not available; retry with a fresh job/staging directory after confirming the prior state.
- Execute with `</dev/null` on the remote command (and locally) so the script cannot block on or steal PTY input. If input is required, use `sh --stdin` with at most 1 MiB rather than changing the execution wrapper.
- PTY output merges stdout/stderr; use exit status, staged logs, and the audit log to determine the outcome. A failure after upload may still have changed the host; verify before retrying.

## Live-verification checklist

Before trusting this playbook on a real peer, obtain explicit approval per [docs/VERIFICATION.md](VERIFICATION.md) and confirm against a controlled target:

1. Config mode/ownership and protected policy/audit paths; inherited `RDC_*` variables cleared.
2. Policy denial happens before dial/mutation (for example `read_only` or disallowed peer), and audit records are private JSONL without secrets.
3. Exact numeric ID is enforced for SSH `ProxyCommand`; dedicated `known_hosts` and `StrictHostKeyChecking yes` reject unknown/changed host keys.
4. `sh --stdin`, `--cd`, and `--env` behavior, 1 MiB boundary, invalid env rejection, interactive rejection, and Windows PowerShell status handling.
5. Staged upload digest mismatch stops execution; cleanup removes only the exact job directory.
6. Fleet validation rejects non-numeric/duplicate/oversized lists; per-host logs/rc are preserved; no automatic retry occurs.
7. 2FA/OTP per-connection behavior (including stored trusted-device v2 token reuse, explicit `--trust-device`/`auth trust` enrollment, `auth forget`, read-only commands leaving rejected credentials untouched, and no live interoperability claim until an approved 1.5.1+ peer actually succeeds).
8. Port-forward multiplexing against an approved RustDesk 1.5.0+ peer: shared connection per `-L` mapping, 256-channel cap and per-channel refusal, keepalives/timeout, no TCP half-close, legacy fallback latch on older peers, and `--once` remaining legacy. Existing mux evidence is mock/CLI only; do not claim a live 1.5.5 multiplex run.
