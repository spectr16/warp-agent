// WARP Agent core helpers: shell execution, logging with rotation, validation, interface state.
'use strict';

import { cursor } from 'uci';
import * as fs from 'fs';

export const VERSION = '1.1.2';
export const RUN = '/tmp/warp-agent';
export const PERSIST = '/etc/warp-agent';
export const VLOG = RUN + '/warp-agent.log';
const VLOG_MAX = 262144; // 256 KiB

export function valid_name(name) {
	return type(name) == 'string' && !!match(name, /^[a-z][a-z0-9_]{0,11}$/);
};

export function valid_zone(zone) {
	return type(zone) == 'string' && !!match(zone, /^[a-zA-Z0-9_-]{1,32}$/);
};

export function valid_dev(dev) {
	return type(dev) == 'string' && !!match(dev, /^[a-zA-Z0-9_.-]{1,15}$/);
};

export function shq(s) {
	return "'" + replace('' + s, "'", "'\\''") + "'";
};

export function log(msg) {
	system(['logger', '-t', 'warp-agent', '' + msg]);
};

function is_verbose() {
	const c = cursor();
	return c.get('warp-agent', 'main', 'log_level') == 'verbose';
}

export function vlog(area, msg) {
	if (!is_verbose()) return;
	fs.mkdir(RUN);
	const st = fs.stat(VLOG);
	if (st && st.size >= VLOG_MAX)
		fs.rename(VLOG, VLOG + '.1');
	const l = localtime(time());
	const ts = sprintf('%04d-%02d-%02d %02d:%02d:%02d', l.year, l.mon, l.mday, l.hour, l.min, l.sec);
	const f = fs.open(VLOG, 'a');
	if (!f) return;
	f.write(sprintf('%s [%s] %s\n', ts, area, replace('' + msg, /\n/g, ' | ')));
	f.close();
};

export function run(cmd) {
	const p = fs.popen(cmd + ' 2>&1', 'r');
	if (!p) return { code: -1, out: '' };
	const out = p.read('all') ?? '';
	const code = p.close();
	return { code, out };
};

export function dev_up(dev) {
	if (!dev) return false;
	const op = fs.readfile(sprintf('/sys/class/net/%s/operstate', dev));
	const fl = fs.readfile(sprintf('/sys/class/net/%s/flags', dev));
	if (op == null) return false;
	return trim(op) == 'up' || (fl != null && (hex(trim(fl)) & 1) == 1);
};

export function dev_stats(dev) {
	if (!dev) return null;
	const rx = fs.readfile(sprintf('/sys/class/net/%s/statistics/rx_bytes', dev));
	const tx = fs.readfile(sprintf('/sys/class/net/%s/statistics/tx_bytes', dev));
	if (rx == null || tx == null) return null;
	return { rx: int(trim(rx)), tx: int(trim(tx)) };
};

function words(v) {
	return (v == null) ? [] : filter((type(v) == 'array') ? v : split('' + v, /\s+/), (x) => length(x));
}

export function lan_zones() {
	const c = cursor();
	const devs = words(c.get('warp-agent', 'main', 'lan_dev') ?? 'br-lan');
	const ifs = [];
	c.foreach('network', 'interface', function(s) {
		const d = s.device ?? s.ifname;
		if (d && index(devs, d) >= 0) push(ifs, s['.name']);
	});
	const out = [];
	c.foreach('firewall', 'zone', function(z) {
		const nets = words(z.network ?? (z.name == 'lan' ? 'lan' : null));
		if (z.name && length(filter(nets, (n) => index(ifs, n) >= 0)) && index(out, z.name) < 0) push(out, z.name);
	});
	return length(out) ? out : [ 'lan' ];
};

export function list_tunnels() {
	const c = cursor();
	const out = [];
	c.foreach('warp-agent', 'tunnel', function(s) {
		const name = s['.name'];
		if (!valid_name(name)) return;
		const iface = s.iface ?? name;
		const proto = c.get('network', iface, 'proto');
		const reg_file = PERSIST + '/warp/' + name + '.json';
		push(out, {
			name,
			iface,
			device: s.device ?? iface,
			label: s.label ?? ('WARP ' + name),
			enabled: (s.enabled ?? '1') != '0',
			proto: proto ?? 'wireguard',
			awg: proto == 'amneziawg',
			added: !fs.access(reg_file),
			up: dev_up(s.device ?? iface),
		});
	});
	return out;
};

// WireGuard / AmneziaWG interfaces in /etc/config/network not yet managed by warp-agent
export function unmanaged_interfaces() {
	const c = cursor();
	const managed = {};
	c.foreach('warp-agent', 'tunnel', function(s) {
		managed[s['.name']] = true;
		if (s.iface) managed[s.iface] = true;
	});
	const out = [];
	c.foreach('network', 'interface', function(s) {
		const name = s['.name'];
		if (managed[name] || !valid_name(name)) return;
		if (s.proto != 'wireguard' && s.proto != 'amneziawg') return;
		let has_peer = false;
		c.foreach('network', s.proto + '_' + name, () => { has_peer = true; });
		if (!has_peer) return;
		push(out, { name, proto: s.proto, up: dev_up(name) });
	});
	return out;
};

// Active network interfaces / tunnel devices that can be used as 'via' for Cloudflare API registration
export function via_interfaces() {
	const c = cursor();
	const out = [];
	const seen = {};
	c.foreach('network', 'interface', function(s) {
		const name = s['.name'];
		if (name == 'loopback') return;
		const dev = s.device ?? s.ifname ?? name;
		if (!valid_dev(dev) || dev == 'lo' || index(dev, 'wgs') == 0 || seen[dev]) return;
		if (!dev_up(dev)) return;
		seen[dev] = true;
		const lbl = (name != dev) ? sprintf('%s (%s%s)', name, dev, s.proto ? ', ' + s.proto : '') : sprintf('%s%s', name, s.proto ? ' (' + s.proto + ')' : '');
		push(out, { dev, label: lbl });
	});
	for (let d in (fs.lsdir('/sys/class/net') ?? [])) {
		if (seen[d] || d == 'lo' || index(d, 'wgs') == 0 || !valid_dev(d)) continue;
		if (!match(d, /^(tun|tap|wg|awg|ppp|zt|tailscale|utun|sing|xray|ovpn)/)) continue;
		if (!dev_up(d)) continue;
		seen[d] = true;
		push(out, { dev: d, label: d });
	}
	return out;
};
