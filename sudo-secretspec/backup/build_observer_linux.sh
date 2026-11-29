#!/bin/sh
# Build the Linux attribution helper: build_observer_linux.sh OUTDIR
#
# Needs clang, a C compiler, libbpf headers and library, and Linux UAPI
# headers. No vmlinux.h, bpftool or kernel headers: kernel types are relocated
# against the running kernel's BTF when the helper loads.
#
# Environment: CC, CLANG, EXTRA_CFLAGS (both compiles; only its -I, -isystem and
# -D words reach the BPF compile), EXTRA_LDFLAGS.
set -eu

[ "$#" -eq 1 ] || { echo "usage: $0 OUTDIR" >&2; exit 2; }
out=$(cd "$1" && pwd)
src=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-cc}
CLANG=${CLANG:-clang}
multiarch=$("$CC" -print-multiarch 2>/dev/null || true)
# Debian and Ubuntu keep <asm/types.h> in a per-architecture directory.
asm_include=
if [ -n "$multiarch" ] && [ -d "/usr/include/$multiarch" ]; then
	asm_include="/usr/include/$multiarch"
fi
case $(uname -m) in
	x86_64) target_arch=x86 ;;
	aarch64) target_arch=arm64 ;;
	*) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
bpf_flags=
previous=
for word in ${EXTRA_CFLAGS:-}; do
	if [ -n "$previous" ]; then
		bpf_flags="$bpf_flags $previous $word"
		previous=
		continue
	fi
	case $word in
		-I|-D|-isystem) previous=$word ;;
		-I*|-D*|-isystem*) bpf_flags="$bpf_flags $word" ;;
	esac
done
work=$(mktemp -d "$out/.fsobserve-build.XXXXXX")
trap 'rm -rf "$work"' EXIT

# shellcheck disable=SC2086 # the *FLAGS variables are word lists
"$CLANG" -g -O2 -target bpf -mcpu=v3 -Wall -Wno-unused-parameter \
	"-D__TARGET_ARCH_$target_arch" ${asm_include:+-idirafter "$asm_include"} $bpf_flags \
	-c "$src/observer_linux.bpf.c" -o "$work/observer_linux.bpf.o"
# shellcheck disable=SC2086
"$CC" -O2 -Wall -Wextra ${EXTRA_CFLAGS:-} \
	-DBPF_OBJECT="\"$work/observer_linux.bpf.o\"" \
	"$src/observer_linux.c" -o "$out/sudo-secretspec-fsobserve" \
	-lbpf ${EXTRA_LDFLAGS:-}
