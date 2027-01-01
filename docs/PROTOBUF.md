# Vendored protocol schemas

The checked-in `.proto` files define the wire messages used by this client.
Changing the Go module path changes only `go_package`, not wire field numbers.

The schemas were refreshed from RustDesk **1.5.5**:

- `message.proto`: [RustDesk 1.5.5 `libs/base/protos/message.proto`](https://github.com/rustdesk/rustdesk/blob/1.5.5/libs/base/protos/message.proto)
- `rendezvous.proto`: [hbb_common `protos/rendezvous.proto`](https://github.com/rustdesk/hbb_common/blob/4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae/protos/rendezvous.proto), the submodule revision pinned by RustDesk 1.5.5

Only `option go_package` was added; field numbers and messages are otherwise
unchanged. See the sources and version gates in [COMPATIBILITY.md](COMPATIBILITY.md),
including which 1.5.x fields the current client populates (trusted-device v2
and port-forward mux; KX v1, OSLogin, and `skip_unreadable` remain unused).
Review schema upgrades separately from regeneration. Do not fetch a moving
branch during a build.

## Regeneration

The Go files were regenerated with `protoc v7.37.0` (libprotoc 37.0) and
`protoc-gen-go v1.36.12`:

```sh
protoc -I internal/hbb/proto \
  --go_out=paths=source_relative:internal/hbb/proto \
  internal/hbb/proto/message.proto internal/hbb/proto/rendezvous.proto
go test ./...
```

Generated files are committed so normal builds do not require either generator.
Protocol compatibility still requires encrypted mock tests and approved live
peer testing; successful generation is not interoperability evidence.
