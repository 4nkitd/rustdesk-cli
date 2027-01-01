# Contributors

rdcli is maintained by [@4nkitd](https://github.com/4nkitd). These people
contributed code that was reviewed and merged:

- **[@akacdev](https://github.com/akacdev)** — `import-gui` on Windows (#2, #3):
  peers directory detection, `MachineGuid`-keyed password decryption, pre-1.4.7
  password blobs, RustDesk alias names, and the login-token path. Local
  disconnect key for interactive `sh` (#5, #6), including the Windows `Ctrl+Z`
  console fix. Per-peer `allow_insecure` for direct-IP peers (#7, #8).
- **[@andersonrfsilva](https://github.com/andersonrfsilva)** — one-shot
  PowerShell completion on live Windows peers (#9): boot-marker ordering and
  ConPTY cursor-move handling. Download keepalive against the peer's 30-second
  client-silence limit (#10).

Live-peer results reported by contributors are marked as such in their pull
requests; the limits each author listed remain open (for example, Windows 10
and service-install peers for #9, and silence while blocked in a single receive
for #10). Bugs in upstream RustDesk that rdcli only works around are referenced
in the relevant pull requests and in [README.md](README.md#limitations).

Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md). To be credited here,
open a focused pull request that states what changed, how it was checked, and
what remains unverified.
