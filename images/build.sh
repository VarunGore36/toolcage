#!/bin/bash
# images/build.sh — golden image assembly (manifest + hashes).
#
# The real kernel/rootfs build (pinned version, minimal config, measured)
# produces the artifacts; this script assembles the MANIFEST the runtime
# actually consumes: ImageManifest (crates/backend-fc), whose fields carry
# the sha256 of every artifact. GoldenImage::load() verifies those hashes
# and the Ed25519 signature over the manifest — the signature comes from
# `toolcage-cli image sign` (this script cannot hold a signing key).
#
# Usage: build.sh <outdir> <kernel> <rootfs> <snapshot> <mem-file> [vcpu] [mem-mib]
set -euo pipefail

if [ "$#" -lt 5 ]; then
  echo "usage: $0 <outdir> <kernel> <rootfs> <snapshot> <mem-file> [vcpu] [mem-mib]" >&2
  exit 2
fi
OUT=$1
KERNEL=$2
ROOTFS=$3
SNAPSHOT=$4
MEM=$5
VCPU=${6:-1}
MEM_MIB=${7:-512}

if ! [[ "$VCPU" =~ ^[1-9][0-9]*$ ]]; then
  echo "invalid vcpu count (must be positive integer): $VCPU" >&2
  exit 2
fi
if ! [[ "$MEM_MIB" =~ ^[1-9][0-9]*$ ]]; then
  echo "invalid mem-mib (must be positive integer): $MEM_MIB" >&2
  exit 2
fi

for f in "$KERNEL" "$ROOTFS" "$SNAPSHOT" "$MEM"; do
  [ -f "$f" ] || { echo "missing artifact: $f" >&2; exit 1; }
done

mkdir -p "$OUT"
sha() { sha256sum "$1" | awk '{print $1}'; }
# Host class: snapshots are host-specific (the runtime refuses to load one
# on a different class), so record what built it.
HOST_CLASS=$( (lscpu 2>/dev/null | awk -F: '/Model name/{gsub(/^ +/,"",$2); print $2; exit}') || true )
HOST_CLASS=${HOST_CLASS:-$(uname -m)}
CREATED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
VERSION=$(cat "$(dirname "$0")/../VERSION" 2>/dev/null || echo "0.1.0")
KERNEL_HASH=$(sha "$KERNEL")
ROOTFS_HASH=$(sha "$ROOTFS")
SNAPSHOT_HASH=$(sha "$SNAPSHOT")
MEM_HASH=$(sha "$MEM")

if command -v jq >/dev/null 2>&1; then
  jq -n \
    --arg version "$VERSION" \
    --arg host_class "$HOST_CLASS" \
    --arg kernel "$KERNEL" \
    --arg kernel_hash "$KERNEL_HASH" \
    --arg rootfs "$ROOTFS" \
    --arg rootfs_hash "$ROOTFS_HASH" \
    --arg snapshot_path "$SNAPSHOT" \
    --arg snapshot_hash "$SNAPSHOT_HASH" \
    --arg mem_file_path "$MEM" \
    --arg mem_file_hash "$MEM_HASH" \
    --argjson vcpu_count "$VCPU" \
    --argjson mem_size_mib "$MEM_MIB" \
    --arg created_at "$CREATED" \
    '{
      version: $version,
      host_class: $host_class,
      kernel: $kernel,
      kernel_hash: $kernel_hash,
      rootfs: $rootfs,
      rootfs_hash: $rootfs_hash,
      snapshot_path: $snapshot_path,
      snapshot_hash: $snapshot_hash,
      mem_file_path: $mem_file_path,
      mem_file_hash: $mem_file_hash,
      vcpu_count: $vcpu_count,
      mem_size_mib: $mem_size_mib,
      created_at: $created_at
    }' > "$OUT/manifest.json"
elif command -v python3 >/dev/null 2>&1; then
  python3 -c '
import json, sys
_, out, ver, hc, k, kh, r, rh, s, sh, m, mh, vcpu, mem, created = sys.argv
doc = {
    "version": ver,
    "host_class": hc,
    "kernel": k,
    "kernel_hash": kh,
    "rootfs": r,
    "rootfs_hash": rh,
    "snapshot_path": s,
    "snapshot_hash": sh,
    "mem_file_path": m,
    "mem_file_hash": mh,
    "vcpu_count": int(vcpu),
    "mem_size_mib": int(mem),
    "created_at": created,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
' "$OUT/manifest.json" \
    "$VERSION" "$HOST_CLASS" \
    "$KERNEL" "$KERNEL_HASH" \
    "$ROOTFS" "$ROOTFS_HASH" \
    "$SNAPSHOT" "$SNAPSHOT_HASH" \
    "$MEM" "$MEM_HASH" \
    "$VCPU" "$MEM_MIB" "$CREATED"
else
  echo "error: jq or python3 is required to write $OUT/manifest.json safely" >&2
  exit 1
fi
echo "wrote $OUT/manifest.json"
echo "sign it with: toolcage-cli image sign --dir $OUT --key-hex <key>"
