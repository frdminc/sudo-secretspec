#!/usr/bin/env bash
#
# Build a static libsqlite3.a from the SQLite source that the locked
# libsqlite3-sys crate ships, for a Linux artifact that must not depend on the
# SQLite of the system that loads it.
#
#     build-static-sqlite.sh <outdir>
#
# <outdir> receives libsqlite3.a and its headers. Point libsqlite3-sys at it
# with SQLITE3_LIB_DIR=<outdir>, SQLITE3_INCLUDE_DIR=<outdir>, SQLITE3_STATIC=1
# and SQLITE3_NO_PKG_CONFIG=1. Needs cargo, node and a C compiler.
set -euo pipefail

out="${1:?usage: build-static-sqlite.sh <outdir>}"

# The crate is covered by its checksum in Cargo.lock, so the source needs no
# download or pin of its own. The script passed to node is JavaScript, so its
# template literal must not expand in the shell.
# shellcheck disable=SC2016
source_dir=$(cargo metadata --format-version 1 | node -e '
  const path = require("node:path");
  let json = "";
  process.stdin.on("data", (chunk) => (json += chunk)).on("end", () => {
    const crates = JSON.parse(json).packages.filter((p) => p.name === "libsqlite3-sys");
    if (crates.length !== 1) {
      console.error(`expected one libsqlite3-sys package, found ${crates.length}`);
      process.exit(1);
    }
    console.log(path.join(path.dirname(crates[0].manifest_path), "sqlite3"));
  });
')

mkdir -p "$out"
"${CC:-cc}" -O2 -fPIC -DSQLITE_THREADSAFE=1 -DHAVE_USLEEP=1 \
  -c "$source_dir/sqlite3.c" -o "$out/sqlite3.o"
"${AR:-ar}" rcs "$out/libsqlite3.a" "$out/sqlite3.o"
rm "$out/sqlite3.o"
cp "$source_dir/sqlite3.h" "$source_dir/sqlite3ext.h" "$out/"
grep -m1 '^#define SQLITE_VERSION ' "$out/sqlite3.h"
