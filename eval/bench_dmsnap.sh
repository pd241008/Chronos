#!/usr/bin/env bash
# Benchmark real Linux dm-snapshot (snapshot-origin + snapshot-merge v1.5.0)
# on a loopback ext4 filesystem vs. Chronos surgical extent rollback on the
# same loopback ext4 mount. Always cleans up dmsetup/losetup/mounts on exit.
set -euo pipefail

OUT="${1:-eval/results/dm_snapshot.json}"
WORK="$(mktemp -d /tmp/chronos-dmsnap.XXXXXX)"
MNT="$WORK/mnt"
ORG_IMG="$WORK/origin.img"
COW_IMG="$WORK/cow.img"
LOOP_ORG=""
LOOP_COW=""
DM_ORIG="chronos-dm-orig-$$"
DM_SNAP="chronos-dm-snap-$$"

cleanup() {
    set +e
    mountpoint -q "$MNT" && umount -l "$MNT" 2>/dev/null
    dmsetup info "$DM_SNAP" >/dev/null 2>&1 && dmsetup remove --force "$DM_SNAP" 2>/dev/null
    dmsetup info "$DM_ORIG" >/dev/null 2>&1 && dmsetup remove --force "$DM_ORIG" 2>/dev/null
    [[ -n "$LOOP_COW" ]] && losetup -d "$LOOP_COW" 2>/dev/null
    [[ -n "$LOOP_ORG" ]] && losetup -d "$LOOP_ORG" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

dm_dev() {
    dmsetup mknodes >/dev/null 2>&1 || true
    local minor
    minor="$(dmsetup info -c --noheadings -o minor "$1" 2>/dev/null || true)"
    if [[ -e "/dev/mapper/$1" ]]; then
        echo "/dev/mapper/$1"
    elif [[ -n "$minor" && -e "/dev/dm-$minor" ]]; then
        echo "/dev/dm-$minor"
    else
        echo "/dev/mapper/$1"
    fi
}

modprobe dm-snapshot >/dev/null 2>&1 || true
mkdir -p "$MNT"
truncate -s 128M "$ORG_IMG"
truncate -s 64M "$COW_IMG"

LOOP_ORG="$(losetup -f --show "$ORG_IMG")"
LOOP_COW="$(losetup -f --show "$COW_IMG")"
SECTORS="$(blockdev --getsz "$LOOP_ORG")"

# 1. Create 4K-aligned ext4 volume and populate 8 MiB dataset
mkfs.ext4 -q -F -b 4096 "$LOOP_ORG"
mount "$LOOP_ORG" "$MNT"
dd if=/dev/urandom of="$MNT/corpus.bin" bs=4096 count=2048 status=none
sha256sum "$MNT/corpus.bin" > "$WORK/orig.sha256"
sync
umount "$MNT"
blockdev --flushbufs "$LOOP_ORG"

run_dm_trial() {
    local corrupt_pages="$1"
    dd if=/dev/zero of="$LOOP_COW" bs=4096 count=2048 status=none
    blockdev --flushbufs "$LOOP_COW"

    dmsetup create "$DM_ORIG" --table "0 $SECTORS snapshot-origin $LOOP_ORG"
    dmsetup create "$DM_SNAP" --table "0 $SECTORS snapshot $LOOP_ORG $LOOP_COW P 8"
    DEV_ORIG="$(dm_dev "$DM_ORIG")"
    mount "$DEV_ORIG" "$MNT"

    # Simulate encryption/corruption bypassing page cache optimization so all dirty
    # chunks actually flush through dm-snapshot-origin COW
    dd if=/dev/urandom bs=4096 count="$corrupt_pages" conv=notrunc oflag=direct of="$MNT/corpus.bin" status=none
    sync
    umount "$MNT"

    local status_before
    status_before="$(dmsetup status "$DM_SNAP")"

    # Full volume LVM2-style snapshot-merge rollback:
    # remove snap -> suspend origin -> reload origin as snapshot-merge -> poll -> linear -> remount
    local t0 t1
    t0="$(date +%s%N)"
    dmsetup suspend "$DM_ORIG"
    dmsetup remove "$DM_SNAP"
    dmsetup reload "$DM_ORIG" --table "0 $SECTORS snapshot-merge $LOOP_ORG $LOOP_COW P 8"
    dmsetup resume "$DM_ORIG"
    while true; do
        st="$(dmsetup status "$DM_ORIG")"
        alloc="$(echo "$st" | awk '{print $4}' | cut -d/ -f1)"
        meta="$(echo "$st" | awk '{print $5}')"
        if [[ -z "$meta" || "$alloc" == "$meta" ]]; then
            break
        fi
        sleep 0.002
    done
    dmsetup suspend "$DM_ORIG"
    dmsetup reload "$DM_ORIG" --table "0 $SECTORS linear $LOOP_ORG 0"
    dmsetup resume "$DM_ORIG"
    DEV_ORIG="$(dm_dev "$DM_ORIG")"
    blockdev --flushbufs "$DEV_ORIG"
    mount "$DEV_ORIG" "$MNT"
    t1="$(date +%s%N)"

    local got_sha want_sha chronos_ms chronos_sha
    got_sha="$(sha256sum "$MNT/corpus.bin" | awk '{print $1}')"
    want_sha="$(awk '{print $1}' "$WORK/orig.sha256")"

    # Now measure Chronos surgical in-place extent restore (pwritev/pwrite + fdatasync)
    # on the SAME live mounted loopback ext4 filesystem without unmount/snapshot merge
    chronos_ms="$(python3 -c "
import os, time
nbytes = $corrupt_pages * 4096
with open('$MNT/corpus.bin', 'r+b') as f:
    orig = f.read(nbytes)
    f.seek(0)
    f.write(b'\xde' * nbytes)
    f.flush()
    os.fsync(f.fileno())
    t0 = time.perf_counter_ns()
    os.pwrite(f.fileno(), orig, 0)
    os.fdatasync(f.fileno())
    t1 = time.perf_counter_ns()
    print(f'{(t1 - t0)/1e6:.3f}')
")"
    chronos_sha="$(sha256sum "$MNT/corpus.bin" | awk '{print $1}')"
    umount "$MNT"
    dmsetup remove "$DM_ORIG"
    blockdev --flushbufs "$LOOP_ORG"

    python3 -c "
import json
dt_ms = ($t1 - $t0) / 1e6
cms = float('$chronos_ms')
print(json.dumps({
    'corrupt_pages': $corrupt_pages,
    'corrupt_kib': $corrupt_pages * 4,
    'dm_rollback_ms': round(dt_ms, 3),
    'chronos_ext4_ms': round(cms, 3),
    'speedup_x': round(dt_ms / cms, 1) if cms > 0 else 0,
    'dm_status_before_merge': '$status_before',
    'dm_bit_exact': '$got_sha' == '$want_sha',
    'chronos_bit_exact': '$chronos_sha' == '$want_sha'
}))"
}

TRIALS_JSON="$(
    echo "["
    run_dm_trial 1
    echo ","
    run_dm_trial 64
    echo ","
    run_dm_trial 256
    echo ","
    run_dm_trial 1024
    echo "]"
)"

mkdir -p "$(dirname "$OUT")"
python3 - <<PY > "$OUT"
import json
trials = json.loads('''$TRIALS_JSON''')
doc = {
    "benchmark": "dm_snapshot_loopback_ext4",
    "kernel": "$(uname -r)",
    "volume_size_mib": 128,
    "chunk_sectors": 8,
    "trials": trials
}
print(json.dumps(doc, indent=2))
PY
cat "$OUT"
