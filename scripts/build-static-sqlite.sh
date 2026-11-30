#!/usr/bin/env bash
#
# Build a static libsqlite3.a from a pinned SQLite release, for a Linux artifact
# that must not depend on the SQLite of the system that loads it.
#
#     build-static-sqlite.sh <outdir>
#
# <outdir> receives libsqlite3.a and its headers. Point libsqlite3-sys at it
# with SQLITE3_LIB_DIR=<outdir>, SQLITE3_INCLUDE_DIR=<outdir>, SQLITE3_STATIC=1
# and SQLITE3_NO_PKG_CONFIG=1. Needs curl, node, unzip and a C compiler.
#
# The source is the amalgamation from sqlite.org, not the copy inside the locked
# libsqlite3-sys crate: that copy is as old as the crate release, and a
# statically linked SQLite gets fixes only when the source it is built from
# moves. To update, take the file name, size and SHA3-256 of the
# "sqlite-amalgamation" zip from https://sqlite.org/download.html.
set -euo pipefail

year=2026
name=sqlite-amalgamation-3540100
size=2990966
sha3_256=92281c86e2957f9b9305890f9ac04204caa7b677cc868dc326d942689df28e30

out="${1:?usage: build-static-sqlite.sh <outdir>}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

archive="$work/$name.zip"
curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
  --retry 3 --output "$archive" "https://sqlite.org/$year/$name.zip"

# Nothing is unpacked or compiled unless the size and digest both match. Node
# computes the digest because sha256sum and its relatives have no SHA3. The
# script passed to it is JavaScript, so its template literal must not expand in
# the shell.
# shellcheck disable=SC2016
node -e '
  const [file, size, digest] = process.argv.slice(1);
  const data = require("node:fs").readFileSync(file);
  const actual = require("node:crypto").createHash("sha3-256").update(data).digest("hex");
  if (data.length !== Number(size) || actual !== digest) {
    console.error(`SQLite archive does not match the pin: expected ${size} bytes ${digest}, got ${data.length} bytes ${actual}`);
    process.exit(1);
  }
' "$archive" "$size" "$sha3_256"

unzip -q "$archive" -d "$work"
source_dir="$work/$name"

mkdir -p "$out"
"${CC:-cc}" -O2 -fPIC -DSQLITE_THREADSAFE=1 -DHAVE_USLEEP=1 \
  -c "$source_dir/sqlite3.c" -o "$work/sqlite3.o"
rm -f "$out/libsqlite3.a"
"${AR:-ar}" rcs "$out/libsqlite3.a" "$work/sqlite3.o"
cp "$source_dir/sqlite3.h" "$source_dir/sqlite3ext.h" "$out/"
grep -m1 '^#define SQLITE_VERSION ' "$out/sqlite3.h"
