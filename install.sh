#!/bin/sh
# WARP Agent installer for OpenWrt 25.12+ (apk)
# One-liner from GitHub Releases:
#   wget -qO- https://github.com/spectr16/warp-agent/releases/latest/download/install.sh | sh
# Optional env vars:
#   WARP_AGENT_REPO  GitHub repo in owner/name format (filled automatically in releases)
#   NO_LUCI=1        install only warp-agent without LuCI web interface
set -eu

REPO=${WARP_AGENT_REPO:-@REPO@}
VER=${WARP_AGENT_VERSION:-@VERSION@}

say() { echo "warp-agent: $*"; }
die() { echo "warp-agent: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
[ -f /etc/openwrt_release ] || die "this is not OpenWrt"
command -v apk >/dev/null 2>&1 || die "needs OpenWrt 25.12+ with apk"

case "$REPO" in @*|''|*/*/*) die "repository not set: run with WARP_AGENT_REPO=owner/repo";; */*) ;; *) die "invalid REPO '$REPO' (expected owner/repo)";; esac

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "$1" -o "$2"
	else
		wget -qO "$2" "$1"
	fi
}

TMP=$(mktemp -d /tmp/warp-agent-install.XXXXXX)
trap 'rm -rf "$TMP"' EXIT

URLS=""
case "$VER" in
	@*|'')
		say "checking latest release of $REPO..."
		fetch "https://api.github.com/repos/$REPO/releases/latest" "$TMP/release.json" 			|| die "cannot fetch release info from GitHub API"
		URLS=$(grep -o '"browser_download_url"[[:space:]]*:[[:space:]]*"[^"]*\.apk"' "$TMP/release.json" 			| sed 's/.*"browser_download_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*//')
		;;
	*)
		BASE="https://github.com/$REPO/releases/latest/download"
		URLS="$BASE/warp-agent-$VER.apk
$BASE/luci-app-warp-agent-$VER.apk"
		;;
esac

[ -n "$URLS" ] || die "no .apk assets found in the latest release of $REPO"

PKGS=""
for u in $URLS; do
	fn=$(basename "$u")
	case "$fn" in
		luc*-app-warp-agent-*.apk)
			[ "${NO_LUCI:-0}" = "1" ] && continue
			;;
		warp-agent-*.apk)
			;;
		*)
			continue
			;;
	esac
	say "downloading $fn..."
	fetch "$u" "$TMP/$fn" || die "failed to download $u"
	PKGS="$PKGS $TMP/$fn"
done

[ -n "$PKGS" ] || die "nothing to install"

say "installing packages..."
# shellcheck disable=SC2086
apk add --allow-untrusted $PKGS

say "done: $(apk list -I warp-agent 2>/dev/null | cut -d' ' -f1)"
[ "${NO_LUCI:-0}" = "1" ] || say "open LuCI -> Services -> WARP Agent (re-login if menu does not appear)"
