#!/bin/sh
# Build noarch .apk packages for OpenWrt 25.12+ (apk v3).
# Uses local apk-tools 3 (apk3 / apk) if available, otherwise falls back to Docker alpine:edge.
# Optional env vars:
#   OUT         output directory (default: ./out)
#   KEY         ECDSA P-256 private key to also build signed packages.adb
#   USE_DOCKER  set to 1 to force building inside Docker alpine:edge
set -eu

REPO=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT=${OUT:-$REPO/out}

build_local() {
	APK=$1
	W=$(mktemp -d)
	trap 'rm -rf "$W"' EXIT
	mkdir -p "$OUT"
	for d in "$REPO/packages/warp-agent" "$REPO/packages/luci-app-warp-agent"; do
		name= version= description= license= depends=
		while IFS='=' read -r k v; do
			case "$k" in name|version|description|license|depends) eval "$k=\$v";; esac
		done < "$d/control"
		cp -a "$d" "$W/$name"
		P="$W/$name"
		find "$P/root" -type d -exec chmod 755 {} +
		find "$P/root" -type f -exec chmod 644 {} +
		for x in "$P"/root/etc/init.d/* "$P"/root/usr/sbin/* "$P"/root/usr/libexec/*/* "$P"/scripts/*; do
			[ -f "$x" ] && chmod 755 "$x"
		done
		[ "$(id -u)" = 0 ] && chown -R root:root "$P"
		set -- -I "name:$name" -I "version:$version" -I "arch:noarch" \
		       -I "description:$description" -I "license:$license"
		[ -n "$depends" ] && set -- "$@" -I "depends:$depends"
		for s in post-install post-upgrade pre-deinstall post-deinstall; do
			[ -f "$P/scripts/$s" ] && set -- "$@" -s "$s:$P/scripts/$s"
		done
		"$APK" mkpkg "$@" -F "$P/root" -o "$OUT/$name-$version.apk"
		echo "Built: $OUT/$name-$version.apk"
	done
	if [ -n "${KEY:-}" ] && [ -f "$KEY" ]; then
		"$APK" mkndx --allow-untrusted --sign-key "$KEY" -o "$OUT/packages.adb" "$OUT"/*.apk
		echo "Built signed index: $OUT/packages.adb"
	fi
}

APK_BIN=""
if [ "${USE_DOCKER:-0}" != "1" ]; then
	for cand in "${APK:-}" apk3 apk; do
		[ -n "$cand" ] || continue
		if command -v "$cand" >/dev/null 2>&1 && "$cand" --version 2>/dev/null | grep -q '^apk-tools 3' && "$cand" mkpkg --help >/dev/null 2>&1; then
			APK_BIN=$(command -v "$cand")
			break
		fi
	done
fi

if [ -n "$APK_BIN" ]; then
	[ "$(id -u)" = 0 ] || echo "Warning: running as non-root; package file ownership may not be root:root" >&2
	build_local "$APK_BIN"
elif command -v docker >/dev/null 2>&1; then
	echo "Building via Docker alpine:edge..."
	mkdir -p "$OUT"
	if [ -n "${KEY:-}" ] && [ -f "$KEY" ]; then
		KEY_ABS=$(CDPATH= cd -- "$(dirname -- "$KEY")" && pwd)/$(basename -- "$KEY")
		docker run --rm -v "$REPO:/w:ro" -v "$OUT:/out" -v "$KEY_ABS:/tmp/sign.key:ro" -w /w alpine:edge sh -euc '
			OUT=/out KEY=/tmp/sign.key sh /w/build-apk.sh
		'
	else
		docker run --rm -v "$REPO:/w:ro" -v "$OUT:/out" -w /w alpine:edge sh -euc '
			OUT=/out sh /w/build-apk.sh
		'
	fi
else
	echo "Error: neither apk-tools 3 (apk3) nor docker found." >&2
	exit 1
fi
