#!/bin/sh
# oommaster footprint check: binary size and steady-state memory.
#
# Builds a release binary, runs it briefly (dry-run, against the
# checked-in test_proc/ synthetic cgroup fixture, so no root/real cgroups
# needed)
# and fails if binary size or steady-state VmRSS exceed the documented
# targets: stripped static binary at most ~700 KB (raised from the
# original ~500 KB goal after the action.hook support grew the binary),
# steady-state RSS ~2 MiB.
#
# Usage: contrib/footprint_check.sh [TARGET_TRIPLE [CARGO_ARGS...]]
#   TARGET_TRIPLE defaults to x86_64-unknown-linux-musl (the preferred
#   release target: static, no shared libs to lock); falls back
#   to a plain `cargo build --release` (host target) if that target isn't
#   installed. CARGO_ARGS are passed on to `cargo build`, e.g. to measure
#   the minimal build (no optional cargo features):
#     contrib/footprint_check.sh x86_64-unknown-linux-musl --no-default-features
#
# Override BIN_SIZE_LIMIT_KB / RSS_LIMIT_KB / SETTLE_SECS in the
# environment to tune the check without editing the script.

set -eu

BIN_SIZE_LIMIT_KB=${BIN_SIZE_LIMIT_KB:-700}
RSS_LIMIT_KB=${RSS_LIMIT_KB:-2048}
SETTLE_SECS=${SETTLE_SECS:-2}

cd "$(dirname "$0")/.."

TARGET="${1:-x86_64-unknown-linux-musl}"
[ "$#" -gt 0 ] && shift
if rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    cargo build --release --target "$TARGET" "$@"
    BIN="target/$TARGET/release/oommaster"
else
    echo "footprint_check: target $TARGET not installed, falling back to host target" >&2
    cargo build --release "$@"
    BIN="target/release/oommaster"
fi

BIN_SIZE_KB=$(($(stat -c%s "$BIN") / 1024))

WORKDIR=$(mktemp -d)
cleanup() {
    [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null || true
    [ -n "${PID:-}" ] && wait "$PID" 2>/dev/null || true
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# A disposable copy: register_trigger() opens each container's
# memory.pressure O_RDWR and writes a trigger string into it before the
# epoll_ctl that actually fails (EPERM: a plain file is not pollable); harmless
# against a real kernfs PSI file, but it visibly overwrites bytes of this
# plain-file fixture. Running against a copy keeps the checked-in
# test_proc/ tree, and `hg status`, clean.
cp -r test_proc "$WORKDIR/test_proc"

cat >"$WORKDIR/oommaster.conf" <<CONF
[global]
cgroup_root = $WORKDIR/test_proc
ct_dir = lxc
dry_run = true
log_target = file:$WORKDIR/oommaster.log
log_level = warn
CONF

"$BIN" -c "$WORKDIR/oommaster.conf" &
PID=$!

sleep "$SETTLE_SECS"

if ! kill -0 "$PID" 2>/dev/null; then
    echo "footprint_check: daemon exited early:" >&2
    cat "$WORKDIR/oommaster.log" >&2
    exit 1
fi

VMRSS_KB=$(awk '/^VmRSS:/ {print $2}' "/proc/$PID/status")
VMLCK_KB=$(awk '/^VmLck:/ {print $2}' "/proc/$PID/status")
VMRSS_KB=${VMRSS_KB:-0}
VMLCK_KB=${VMLCK_KB:-0}
CT_COUNT=$(find test_proc/lxc -maxdepth 1 -type d -name '[0-9]*' | wc -l)

echo "binary:  $BIN"
echo "version: $("$BIN" --version)"
echo "size:    ${BIN_SIZE_KB} KB   (target <= ${BIN_SIZE_LIMIT_KB} KB)"
echo "VmRSS:   ${VMRSS_KB} KB   (target <= ${RSS_LIMIT_KB} KB with ~50 containers; this ran against ${CT_COUNT} fixture containers)"
echo "VmLck:   ${VMLCK_KB} KB"

FAIL=0
if [ "$BIN_SIZE_KB" -gt "$BIN_SIZE_LIMIT_KB" ]; then
    echo "footprint_check: FAIL binary size ${BIN_SIZE_KB}KB > ${BIN_SIZE_LIMIT_KB}KB" >&2
    FAIL=1
fi
if [ "$VMRSS_KB" -gt "$RSS_LIMIT_KB" ]; then
    echo "footprint_check: FAIL VmRSS ${VMRSS_KB}KB > ${RSS_LIMIT_KB}KB" >&2
    FAIL=1
fi

exit "$FAIL"
