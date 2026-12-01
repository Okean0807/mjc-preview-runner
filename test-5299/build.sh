#!/usr/bin/env bash
# MJC Phase 5.29.9 - build the exec argv detector: BPF objects (pristine + test mutations) and the libbpf loader.
# usage: build.sh OUTDIR     needs clang, libbpf-dev (>= 1.0), libelf-dev, zlib1g-dev, pkg-config
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"; OUT="$1"; mkdir -p "$OUT"
ARCH_INC="/usr/include/$(uname -m)-linux-gnu"
CFLAGS_BPF=(-g -O2 -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -I"$ARCH_INC" -I"$SRC" -Wall -Werror)
bpf() { clang "${CFLAGS_BPF[@]}" "$@"; }
bpf -c "$SRC/argvexec.bpf.c" -o "$OUT/argvexec.bpf.o"
bpf -DMUT_ONE_CHUNK -c "$SRC/argvexec.bpf.c" -o "$OUT/argvexec-dm1-one-chunk.bpf.o"
bpf -DMUT_NO_EXECVEAT -c "$SRC/argvexec.bpf.c" -o "$OUT/argvexec-dm2-no-execveat.bpf.o"
bpf -DMUT_NO_LINK -c "$SRC/argvexec.bpf.c" -o "$OUT/argvexec-dm7-no-link.bpf.o"
bpf -DMUT_VERIFIER_REJECT -c "$SRC/argvexec.bpf.c" -o "$OUT/argvexec-n4-broken.bpf.o"
cc -O2 -g -Wall -Werror -I"$SRC" "$SRC/argvexec.c" -o "$OUT/argvexec" $(pkg-config --cflags --libs libbpf)
ls -l "$OUT"
