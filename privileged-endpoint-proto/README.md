# sudo-secretspec provider endpoint

This experimental companion binary (`0.0.0-proto.2`) serves the stable
`secretspec.provider/1` protocol over stdio. It ports the
[original endpoint prototype](https://github.com/djbclark/secretspec-sqlite/commit/a204898ab85256742a5a825c2b7ed26520b3356b)
to the published upstream source at
[`7244c9b3`](https://github.com/cachix/secretspec/commit/7244c9b36e2d3cd2279b06f8ca56c971342ca89d).
It builds in its own workspace against the pinned public `secretspec-ipc` API.

```sh
cargo build --locked --manifest-path privileged-endpoint-proto/Cargo.toml
cargo test --locked --manifest-path privileged-endpoint-proto/Cargo.toml
```

The endpoint requires a client path and pool name at startup. A managed
launcher selects one pool explicitly:

```sh
exec /absolute/path/to/sudo-secretspec-endpoint \
  --client /absolute/path/to/sudo-secretspec --pool example
```

Install and register the launcher using the operator's trusted provider
registration. Keep the client executable, launcher, and their paths under
operator control. The endpoint passes the fixed pool to the public client,
which uses the installed sudo broker and the broker's protected pool registry.
The caller's provider URI, project, profile, working directory, and other
session fields cannot select that pool or its vault. The initialize request
must supply a nonblank reason, which the client digests for the broker's
audit record. Supply a reason suitable for a local process argument.

The endpoint advertises address resolution and reads. Address resolution maps
a convention key or native item to the corresponding declared secret name.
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
