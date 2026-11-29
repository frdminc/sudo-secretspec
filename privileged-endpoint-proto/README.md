# sudo-secretspec provider endpoint

This experimental companion binary (`0.0.0-proto.2`, requiring `sudo-secretspec` 0.21.1-sudo.8+) serves the stable
`secretspec.provider/1` protocol over stdio. It ports the
[original endpoint prototype](https://github.com/djbclark/secretspec-sqlite/commit/a204898ab85256742a5a825c2b7ed26520b3356b)
to the published upstream source at
[`7244c9b3`](https://github.com/cachix/secretspec/commit/7244c9b36e2d3cd2279b06f8ca56c971342ca89d).
It builds in its own workspace against the pinned public `secretspec-ipc` API.

```sh
cargo build --locked --manifest-path privileged-endpoint-proto/Cargo.toml
cargo test --locked --manifest-path privileged-endpoint-proto/Cargo.toml
```

## Register with SecretSpec 0.21+

On Linux, an operator can install a root-owned executable launcher at
`/usr/libexec/sudo-secretspec-blue` to bind the provider to the installed
`blue` pool:

```sh
#!/bin/sh
[ "$#" -eq 1 ] && [ "$1" = provider ] || exit 2
exec /usr/libexec/sudo-secretspec-endpoint \
  --client /usr/bin/sudo-secretspec --pool blue
```

Register that launcher as scheme `ssblue` in the root-owned stock SecretSpec
claim `/etc/secretspec/providers.d/ssblue.secretspec.json`:

```json
{"executable":"/usr/libexec/sudo-secretspec-blue"}
```

A consumer `secretspec.toml` can address the pool's declared `PROOF_BYTES`
item by native reference:

```toml
[project]
name = "consumer"
revision = "1.0"

[providers]
blue = "ssblue://system"

[profiles.default]
PROOF_BYTES = { description = "Pool credential", providers = ["blue"], ref = { item = "PROOF_BYTES" }, encoding = "base64" }
```

```sh
secretspec --reason "read pool credential" get PROOF_BYTES
```

Keep the client executable, launcher, and their paths under operator control.
The endpoint passes the fixed pool to the public client,
which uses the installed sudo broker and the broker's protected pool registry.
The caller's provider URI, project, profile, working directory, and other
session fields cannot select that pool or its vault. The initialize request
must supply a nonblank reason, which the client digests for the broker's
audit record. Supply a reason suitable for a local process argument.

The endpoint advertises address resolution and reads. Address resolution maps
a convention key or native item to the corresponding declared secret name.
A native reference may supply only `item`. The endpoint rejects any explicit
`field`, `vault`, `section`, or `version`.
The broker authorizes each read. A successful missing response represents a
declared secret without a value. The endpoint encodes all values in standard
Base64 for the provider/1 string transport. **Set `encoding = "base64"` in each
consumer secret declaration** that uses this endpoint so SecretSpec decodes it
to the original bytes. Empty values, trailing newlines, embedded NULs, and
non-UTF-8 bytes are preserved. The machine response is bounded to 64 KiB of
value bytes plus its status byte. Failed client exits and malformed frames
are read errors.

Build with `--features conformance` to enable a stub backend for upstream’s
provider lifecycle driver. That build uses the stub when launched with no
arguments or with `--conformance`.

The build installs nothing. Test with an isolated registry, broker, and vault
before configuring any managed launcher.
