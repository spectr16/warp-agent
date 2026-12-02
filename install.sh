#!/bin/sh
# Direct installer for WARP Agent on OpenWrt (copies files from extracted archive)
set -e

[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }
[ -f /etc/openwrt_release ] || { echo "This is not OpenWrt" >&2; exit 1; }

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ -d "$DIR/packages/warp-agent/root" ] || { echo "Run install.sh from the extracted warp-agent directory" >&2; exit 1; }

echo "Checking dependencies..."
MISSING=""
for cmd in ucode curl openssl ip; do
	command -v "$cmd" >/dev/null 2>&1 || MISSING="$MISSING $cmd"
done
if ! command -v wg >/dev/null 2>&1 && ! command -v awg >/dev/null 2>&1; then
	MISSING="$MISSING wireguard-tools(or amneziawg-tools)"
fi
if [ -n "$MISSING" ]; then
	echo "Warning: missing commands:$MISSING" >&2
	echo "Install required packages: curl openssl-util ucode ucode-mod-ubus ucode-mod-uloop ucode-mod-uci ucode-mod-fs ip-full wireguard-tools (or amneziawg-tools + kmod-amneziawg)" >&2
fi

echo "Installing warp-agent backend..."
# Preserve existing UCI config if present
if [ -f /etc/config/warp-agent ]; then
	cp /etc/config/warp-agent /tmp/warp-agent.cfg.bak
fi
cp -a "$DIR/packages/warp-agent/root/." /
if [ -f /tmp/warp-agent.cfg.bak ]; then
	mv /tmp/warp-agent.cfg.bak /etc/config/warp-agent
fi

if [ "${NO_LUCI:-0}" != "1" ]; then
	echo "Installing luci-app-warp-agent..."
	cp -a "$DIR/packages/luci-app-warp-agent/root/." /
	rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
	killall -HUP rpcd 2>/dev/null || true
fi

chmod 755 /etc/init.d/warp-agent /usr/sbin/warp-agent /usr/sbin/warp-agentd /usr/libexec/warp-agent/warp-i1

/etc/init.d/warp-agent enable
/etc/init.d/warp-agent restart

echo "Done! Open LuCI -> Services -> WARP Agent (re-login to LuCI if menu does not appear immediately)."
