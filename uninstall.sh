#!/bin/sh
set -e
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }

/etc/init.d/warp-agent stop 2>/dev/null || true
/etc/init.d/warp-agent disable 2>/dev/null || true

rm -f /etc/init.d/warp-agent
rm -f /lib/upgrade/keep.d/warp-agent
rm -f /usr/sbin/warp-agent /usr/sbin/warp-agentd
rm -rf /usr/libexec/warp-agent /usr/share/ucode/warpagent /tmp/warp-agent

rm -f /usr/share/luci/menu.d/luci-app-warp-agent.json
rm -f /usr/share/rpcd/acl.d/luci-app-warp-agent.json
rm -rf /www/luci-static/resources/warp-agent
rm -f /www/luci-static/resources/view/warp-agent/main.js
rmdir /www/luci-static/resources/view/warp-agent 2>/dev/null || true

rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
killall -HUP rpcd 2>/dev/null || true

echo "WARP Agent removed. Config /etc/config/warp-agent and /etc/warp-agent/ were kept."
