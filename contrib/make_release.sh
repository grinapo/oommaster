#!/bin/sh
# Builds the release binaries and assembles everything needed to deploy
# oommaster into ./release/: two stripped binaries, the annotated example
# config, the systemd unit and the sysvinit/runit/OpenRC service scripts,
# the example hook program, README, HOW_IT_WORKS, Changelog and LICENSE. The same tree
# is also packed as release/oommaster-TAG-TARGET.tar.gz. The binaries are
# `oommaster` (all cargo features, the default) and `oommaster-minimal`
# (`--no-default-features`: no action.hook, --observe, --list/config dump
# or local-time timestamps; smaller, less locked memory; protects
# containers exactly as well, since detection and killing are identical).
# Doesn't install anything itself: the output is a staging tree (and its
# tarball) the user copies from on the target PVE host.
#
# Usage: [RELEASE_TAG=vX.Y] contrib/make_release.sh [TARGET_TRIPLE]
#   RELEASE_TAG names the tarball and its top-level directory; it defaults
#   to "v" plus the release number the binary reports (the hg/git tag).
#   TARGET_TRIPLE defaults to x86_64-unknown-linux-musl (the preferred
#   release target: static, no shared libs to lock); falls back
#   to a plain `cargo build --release` (host target) if that target isn't
#   installed (the same fallback contrib/footprint_check.sh uses).
#
# Binary-size/RSS targets are contrib/footprint_check.sh's job, not this
# script's: this just reports the size it built, so a release that
# doesn't meet them is still produced (and visibly labeled), not silently
# blocked.

set -eu

cd "$(dirname "$0")/.."

TARGET="${1:-x86_64-unknown-linux-musl}"
if rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    TARGET_ARGS="--target $TARGET"
    BIN="target/$TARGET/release/oommaster"
else
    echo "make_release: target $TARGET not installed, falling back to host target" >&2
    TARGET="$(rustc -vV | sed -n 's/host: //p')"
    TARGET_ARGS=""
    BIN="target/release/oommaster"
fi

OUT="release"
rm -rf "$OUT"
mkdir -p "$OUT/sbin" "$OUT/etc" "$OUT/systemd" "$OUT/examples"

# build_into NAME [CARGO_ARGS...]: both builds write the same target path,
# so each result is copied out right after its build.
build_into() {
    name=$1
    shift
    # shellcheck disable=SC2086 # TARGET_ARGS must be word-split
    cargo build --release $TARGET_ARGS "$@"
    cp "$BIN" "$OUT/sbin/$name"
    chmod 755 "$OUT/sbin/$name"
}
build_into oommaster
build_into oommaster-minimal --no-default-features

VERSION=$("$OUT/sbin/oommaster" --version)
VERSION_MIN=$("$OUT/sbin/oommaster-minimal" --version)
BIN_SIZE_KB=$(($(stat -c%s "$OUT/sbin/oommaster") / 1024))
BIN_SIZE_MIN_KB=$(($(stat -c%s "$OUT/sbin/oommaster-minimal") / 1024))
cp oommaster.conf.example "$OUT/etc/oommaster.conf.example"
chmod 644 "$OUT/etc/oommaster.conf.example"
cp contrib/oommaster.service "$OUT/systemd/oommaster.service"
chmod 644 "$OUT/systemd/oommaster.service"
# Service scripts for the other init systems; cp -a keeps the executable
# bits the runit/sysvinit/OpenRC tools need.
cp -a contrib/sysvinit contrib/runit contrib/openrc "$OUT/"
cp contrib/oommaster-hook.example.sh "$OUT/examples/"
chmod 755 "$OUT/examples/oommaster-hook.example.sh"
for f in README.md HOW_IT_WORKS.md changelog LICENSE; do
    cp "$f" "$OUT/$f"
    chmod 644 "$OUT/$f"
done

cat >"$OUT/MANIFEST.txt" <<EOF
oommaster release
target:       $TARGET

sbin/oommaster          ${BIN_SIZE_KB} KB
  $VERSION
sbin/oommaster-minimal  ${BIN_SIZE_MIN_KB} KB
  $VERSION_MIN

Contents:
  sbin/            the two static binaries
  etc/             annotated example config (every setting explained)
  systemd/         systemd unit
  sysvinit/        sysvinit script + /etc/default file
  runit/           runit service directory (with svlogd log service)
  openrc/          OpenRC service script
  examples/        example action.hook program
  README.md HOW_IT_WORKS.md changelog LICENSE

Install the full binary unless you want the smallest footprint. The
minimal one protects containers exactly as well but has no action.hook,
no --observe, no --list or --check-config dump (it still validates), and
only utc/none log timestamps; a config using any of these is rejected
with a message naming the missing feature.

Deployment:
  install -Dm755 sbin/oommaster             /usr/local/sbin/oommaster
    (or: install -Dm755 sbin/oommaster-minimal /usr/local/sbin/oommaster)
  install -Dm640 etc/oommaster.conf.example /etc/oommaster/oommaster.conf   # edit first!

 For systemd:
  install -Dm644 systemd/oommaster.service  /etc/systemd/system/oommaster.service
  systemctl daemon-reload && systemctl enable --now oommaster

 For sysvinit, runit, OpenRC:
  see the scripts in sysvinit/, runit/ and openrc/ (each just launches
  the binary with the config above).

Then verify: oommaster -c /etc/oommaster/oommaster.conf --check-config
EOF

# Tarball of the tree above. It is written next to $OUT first so tar never
# sees its own output, then moved in. gzip -n keeps name and time out of the
# header; owner is fixed to root so extracting as root on the target gives
# root-owned files.
RELEASE_TAG="${RELEASE_TAG:-v${VERSION#oommaster }}"
RELEASE_TAG="${RELEASE_TAG%% *}"
NAME="oommaster-${RELEASE_TAG}-${TARGET}"
tar -C "$OUT" --sort=name --owner=0 --group=0 --numeric-owner \
    --transform "s,^\.,$NAME," -cf - . | gzip -9n >"$OUT.tar.gz.tmp"
mv "$OUT.tar.gz.tmp" "$OUT/$NAME.tar.gz"

echo "release assembled in $OUT/, tarball $NAME.tar.gz ($(du -sh "$OUT" | cut -f1), binaries ${BIN_SIZE_KB} KB / ${BIN_SIZE_MIN_KB} KB minimal)"
