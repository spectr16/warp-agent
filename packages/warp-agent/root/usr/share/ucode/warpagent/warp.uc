// WARP: register/add/detach/unregister WireGuard & AmneziaWG interfaces on OpenWrt.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, shq, log, PERSIST, RUN, dev_up, lan_zones, list_tunnels, valid_name, valid_zone, valid_dev } from 'warpagent.core';

export const API = 'https://api.cloudflareclient.com/v0a2158';
export const MIRROR_API = 'https://edge-client-api.vercel.app';
const UA = 'okhttp/3.12.1', CV = 'a-6.10-2158';
export const WARP_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const DIR = PERSIST + '/warp';
const RE_ID = /^[A-Za-z0-9_.-]{1,64}$/;
const API_HOST = 'api.cloudflareclient.com';
const API_IPS = [ '162.159.137.105', '162.159.138.105' ];
const I1_PROFILES = [ 'quic', 'dtls', 'dns', 'stun', 'sip' ];
const CPS_RE = /^(<(b 0x([0-9a-fA-F]{2})+|r [1-9][0-9]{0,3}|rc [1-9][0-9]{0,3}|rd [1-9][0-9]{0,3}|c|t)>)+$/;

function make_i1(mask, custom_i1) {
	if (mask == 'custom') {
		const v = trim(custom_i1 ?? '');
		if (!length(v) || !match(v, CPS_RE)) return { error: 'invalid custom I1 CPS packet (use <b 0x..>, <r N>, <rc N>, <rd N>, <c>, <t>)' };
		return { mask: 'custom', i1: v };
	}
	const m = (mask != null && length(mask)) ? mask : 'quic';
	if (index(I1_PROFILES, m) < 0) return { error: 'I1 profile: quic, dtls, dns, stun, sip or custom' };
	const i1 = trim(run('/usr/libexec/warp-agent/warp-i1 ' + shq(m)).out);
	if (!match(i1, CPS_RE)) return { error: 'warp-i1 made no packet' };
	return { mask: m, i1 };
}

function tmpfile(name, text) {
	fs.mkdir(RUN);
	const f = RUN + '/' + name;
	fs.writefile(f, '');
	fs.chmod(f, 0600);
	fs.writefile(f, text);
	return f;
}

function keypair(tool) {
	const priv = trim(run(tool + ' genkey').out);
	if (!match(priv, /^[A-Za-z0-9+\/]{43}=$/)) return null;
	const f = tmpfile('warp.key', priv + '\n');
	const pub = trim(run(sprintf('%s pubkey < %s', tool, f)).out);
	fs.unlink(f);
	return match(pub, /^[A-Za-z0-9+\/]{43}=$/) ? { priv, pub } : null;
}

function iso_now() {
	const t = gmtime(time());
	return sprintf('%04d-%02d-%02dT%02d:%02d:%02d.000Z', t.year, t.mon, t.mday, t.hour, t.min, t.sec);
}

// Add the WARP interface to the chosen firewall zone (default: LAN zone; 'none' skips; 'warp' creates zone if missing)
export function ensure_zone(c, iface, want_zone) {
	if (want_zone == 'none') return;
	const target = (length(want_zone ?? '') && valid_zone(want_zone)) ? want_zone : (lan_zones()[0] ?? 'lan');
	let zone = null;
	c.foreach('firewall', 'zone', function(z) {
		const nets = (type(z.network) == 'array') ? z.network : split(z.network ?? '', /\s+/);
		if (index(nets, iface) >= 0) { zone = z['.name']; return false; }
		if (z.name == target) zone = z['.name'];
	});
	if (!zone) {
		if (target != 'warp') return;
		zone = 'warp';
		c.set('firewall', zone, 'zone');
		c.set('firewall', zone, 'name', 'warp');
		c.set('firewall', zone, 'input', 'REJECT');
		c.set('firewall', zone, 'output', 'ACCEPT');
		c.set('firewall', zone, 'forward', 'REJECT');
		c.set('firewall', zone, 'masq', '1');
		c.set('firewall', zone, 'mtu_fix', '1');
		c.set('firewall', 'warp_fwd', 'forwarding');
		c.set('firewall', 'warp_fwd', 'src', lan_zones()[0]);
		c.set('firewall', 'warp_fwd', 'dest', 'warp');
	}
	const nets = c.get('firewall', zone, 'network');
	const list = (type(nets) == 'array') ? nets : (nets ? split(nets, /\s+/) : []);
	if (index(list, iface) < 0) { push(list, iface); c.set('firewall', zone, 'network', list); }
};

function api_routes(via) {
	if (via) return [ via ];
	const out = [ null ];
	for (let t in list_tunnels()) if (t.enabled && dev_up(t.device)) push(out, t.device);
	return out;
}

function api_try(url, args, via, skip_dev) {
	const routes = api_routes(via);
	const ips = (index(url, 'https://' + API_HOST + '/') == 0) ? [ null, ...API_IPS ] : [ null ];
	let code = '';
	for (let dev in routes) {
		if (dev != null && dev == skip_dev) continue;
		for (let ip in ips) {
			const t = run(sprintf("curl -s --connect-timeout 8 -m 15 %s %s %s %s",
				dev ? '--interface ' + shq(dev) : '', ip ? '--resolve ' + shq(API_HOST + ':443:' + ip) : '', args, shq(url)));
			code = trim(t.out);
			if (code != '000' && code != '') return { code, dev, ip };
		}
	}
	return { code };
}

// Delete a registration at the API. Unlike registration, any answer but 2xx moves on to the next
// address and route: a relay may refuse DELETE while another path takes it.
function api_delete(reg, own_dev, t_end) {
	const bases = [];
	for (let b in [ reg.api ?? API, MIRROR_API + '/v0a2158', MIRROR_API, API ])
		if (index(bases, b) < 0) push(bases, b);
	const routes = [];
	const add = (d) => { if (index(routes, d) < 0) push(routes, d); };
	if (reg.via && dev_up(reg.via)) add(reg.via);
	for (let d in api_routes(null)) if (d == null || d != own_dev) add(d);
	// the tunnel being removed may be the only way out, so it is the last resort
	if (own_dev && dev_up(own_dev)) add(own_dev);

	const k = tmpfile('warp.curl', sprintf('header = "Authorization: Bearer %s"\n', reg.token));
	const tries = [];
	let ok = false;
	for (let dev in routes) {
		for (let b in bases) {
			if (time() >= t_end) break;
			const host = match(b, /^https:\/\/([^\/]+)/)?.[1];
			const cmd = sprintf("curl -s --connect-timeout 5 -m 10 %s -X DELETE -K %s -H %s -H %s -o /dev/null -w '%%{http_code}' %s",
				dev ? '--interface ' + shq(dev) : '', k, shq('User-Agent: ' + UA), shq('CF-Client-Version: ' + CV), shq(b + '/reg/' + reg.id));
			const note = (c) => push(tries, sprintf('%s %s: %s', replace(b, 'https://', ''), dev ?? 'direct', c));
			let code = trim(run(cmd).out);
			note(code);
			// a relay can delete the registration and still fail to pass the empty 204 answer back
			// (500): ask once more, "not found" then means it is gone
			let again = false;
			if (substr(code, 0, 1) == '5') {
				code = trim(run(cmd).out);
				note(code);
				again = true;
			}
			// 404 counts only from Cloudflare itself or right after that 500: a relay path may not exist
			if (match(code, /^2[0-9][0-9]$/) || (code == '404' && (b == API || again))) { ok = true; break; }
		}
		if (ok || time() >= t_end) break;
	}
	fs.unlink(k);
	return { ok, tries };
}

// registrations that could not be deleted earlier keep their token and are retried
function retry_pending(t_end) {
	for (let f in (fs.lsdir(DIR) ?? [])) {
		if (index(f, 'pending-') != 0 || time() >= t_end) continue;
		let reg = null;
		try { reg = json(fs.readfile(DIR + '/' + f)); } catch (e) { }
		if (!match(reg?.id ?? '', RE_ID) || !match(reg?.token ?? '', RE_ID)) continue;
		if (api_delete(reg, null, t_end).ok) {
			fs.unlink(DIR + '/' + f);
			log(sprintf('WARP %s: earlier registration is now deleted', reg.name ?? '?'));
		}
	}
}

// Which built-in profile an I1 packet belongs to, 'custom' for any other one. QUIC is new every
// time, so it is told by its shape; the rest are fixed templates.
let templates = null;
export function i1_profile(i1) {
	i1 = trim(i1 ?? '');
	if (!length(i1)) return null;
	if (match(i1, /^<b 0xc[0-9a-f]0000000108[0-9a-f]{16}0000[0-9a-f]+><r [0-9]+><b 0x[0-9a-f]+><r 16>$/)) return 'quic';
	if (!templates) {
		templates = {};
		for (let m in I1_PROFILES)
			if (m != 'quic') templates[trim(run('/usr/libexec/warp-agent/warp-i1 ' + m).out)] = m;
	}
	return templates[i1] ?? 'custom';
};

export function register(opts) {
	const name = opts.name;
	if (!valid_name(name))
		return { error: 'name: a-z, 0-9, _ (max 12 chars, starts with a letter)' };
	if (opts.zone != null && length(opts.zone) && !valid_zone(opts.zone))
		return { error: 'invalid firewall zone name' };
	if (opts.via != null && length(opts.via) && !valid_dev(opts.via))
		return { error: 'invalid via interface name' };
	const c = cursor();
	if (c.get('network', name)) return { error: 'network interface ' + name + ' already exists' };
	if (c.get('warp-agent', name)) return { error: 'WARP tunnel ' + name + ' already exists' };

	let i1_res = null;
	if (opts.awg) {
		i1_res = make_i1(opts.mask, opts.i1);
		if (i1_res.error) return { error: i1_res.error };
	}
	const tool = (opts.awg && fs.access('/usr/bin/awg')) ? 'awg' : 'wg';
	const kp = keypair(tool);
	if (!kp) return { error: tool + ' genkey failed (is ' + (opts.awg ? 'amneziawg-tools' : 'wireguard-tools') + ' installed?)' };

	let apis = [];
	if (opts.api != null && length(opts.api)) {
		const u = opts.api;
		if (!match(u, /^https:\/\/[a-zA-Z0-9.-]+(:[0-9]+)?(\/[a-zA-Z0-9._~\/-]*)?$/))
			return { error: 'invalid API URL' };
		apis = match(u, /\/v0a[0-9]+$/) ? [ u ] : [ u + '/v0a2158', u ];
	}
	else {
		apis = [ API, MIRROR_API + '/v0a2158', MIRROR_API ];
	}
	const body = tmpfile('warp.req', sprintf('%J', {
		key: kp.pub, install_id: '', fcm_token: '', tos: iso_now(),
		model: 'PC', serial_number: '', locale: 'en_US'
	}));
	const args = sprintf("-X POST -H %s -H %s -H 'Content-Type: application/json' --data-binary @%s -o %s/warp.resp -w '%%{http_code}'",
		shq('User-Agent: ' + UA), shq('CF-Client-Version: ' + CV), body, RUN);
	let api = null, r = { code: '000' };
	for (let a in apis) {
		r = api_try(a + '/reg', args, opts.via, null);
		if (r.dev || r.ip) log(sprintf('WARP %s: API reached %s%s', name, r.dev ? 'through ' + r.dev : 'directly', r.ip ? ' at ' + r.ip : ''));
		if (substr(r.code ?? '', 0, 1) == '2') { api = a; break; }
	}
	fs.unlink(body);
	if (!api) return { error: 'registration failed, HTTP ' + (r.code ?? '?') };

	const resp_s = fs.readfile(RUN + '/warp.resp');
	fs.unlink(RUN + '/warp.resp');
	let j;
	try { j = json(resp_s); } catch (e) { return { error: 'bad API answer' }; }
	const peer = j?.config?.peers?.[0];
	const want = opts.peer_key ?? WARP_PUB;
	if (peer?.public_key != want) return { error: 'the server key is not WARP\'s - refusing' };
	const v4 = j?.config?.interface?.addresses?.v4;
	const v6 = j?.config?.interface?.addresses?.v6;
	const ep = replace(peer?.endpoint?.v4 ?? '', /:[0-9]+$/, '');
	if (!match(v4 ?? '', /^[0-9.]+$/) || !match(ep, /^[0-9.]+$/)) return { error: 'API answer without addresses' };
	if (!match(j.id ?? '', RE_ID) || !match(j.token ?? '', RE_ID)) return { error: 'API answer without id/token' };

	fs.mkdir(PERSIST);
	fs.mkdir(DIR);
	const reg = tmpfile('warp.reg', sprintf('%.J\n', {
		name, id: j.id, token: j.token, api, via: opts.via, pub: kp.pub,
		peer: peer.public_key, v4, v6, endpoint: ep, at: time()
	}));
	run(sprintf('mv %s %s', reg, shq(DIR + '/' + name + '.json')));

	const use_v6 = !!(opts.ipv6 && v6 && match(v6, /^[0-9a-fA-F:]+$/));
	const addrs = use_v6 ? [ v4 + '/32', v6 + '/128' ] : [ v4 + '/32' ];
	const allowed = use_v6 ? [ '0.0.0.0/0', '::/0' ] : [ '0.0.0.0/0' ];

	// netifd WireGuard / AmneziaWG interface
	c.set('network', name, 'interface');
	c.set('network', name, 'proto', opts.awg ? 'amneziawg' : 'wireguard');
	c.set('network', name, 'private_key', kp.priv);
	c.set('network', name, 'addresses', addrs);
	c.set('network', name, 'mtu', '1280');
	c.set('network', name, 'defaultroute', '0');
	c.set('network', name, 'delegate', '0');
	if (opts.awg) {
		for (let k, v in { awg_jc: '4', awg_jmin: '40', awg_jmax: '70', awg_s1: '0', awg_s2: '0', awg_h1: '1', awg_h2: '2', awg_h3: '3', awg_h4: '4' })
			c.set('network', name, k, v);
		if (i1_res && i1_res.i1) c.set('network', name, 'awg_i1', i1_res.i1);
	}
	const ps = (opts.awg ? 'amneziawg_' : 'wireguard_') + name;
	const psec = c.add('network', ps);
	c.set('network', psec, 'public_key', peer.public_key);
	c.set('network', psec, 'endpoint_host', ep);
	c.set('network', psec, 'endpoint_port', '' + (opts.port ?? 2408));
	c.set('network', psec, 'allowed_ips', allowed);
	c.set('network', psec, 'route_allowed_ips', '0');
	c.set('network', psec, 'persistent_keepalive', '25');
	ensure_zone(c, name, opts.zone);

	c.set('warp-agent', name, 'tunnel');
	c.set('warp-agent', name, 'enabled', '1');
	c.set('warp-agent', name, 'iface', name);
	c.set('warp-agent', name, 'label', 'WARP ' + name);
	if (opts.awg && i1_res) c.set('warp-agent', name, 'warp_i1_mask', i1_res.mask);
	if (opts.colo && length(opts.colo)) {
		const cl = filter(split(uc(opts.colo), /[ \t,]+/), (x) => match(x, /^[A-Z]{3}$/));
		if (length(cl)) c.set('warp-agent', name, 'warp_colo', cl);
	}
	c.commit('network');
	c.commit('firewall');
	c.commit('warp-agent');
	run('/etc/init.d/network reload; fw4 -q reload 2>/dev/null || /etc/init.d/firewall reload 2>/dev/null');
	log(sprintf('WARP %s registered (address %s%s, endpoint %s)', name, v4, use_v6 ? ', ' + v6 : '', ep));
	return { name, address: v4, ipv6: use_v6 ? v6 : null, endpoint: ep };
};

// Take an existing WireGuard / AmneziaWG interface under WARP Agent monitoring without touching its keys
export function add(name, colo) {
	if (!valid_name(name)) return { error: 'invalid interface name' };
	const c = cursor();
	if (c.get('warp-agent', name)) return { error: 'WARP tunnel ' + name + ' is already managed' };
	const proto = c.get('network', name, 'proto');
	if (proto != 'wireguard' && proto != 'amneziawg')
		return { error: 'interface ' + name + ' is not wireguard or amneziawg' };
	let has_peer = false;
	c.foreach('network', proto + '_' + name, () => { has_peer = true; });
	if (!has_peer) return { error: 'interface ' + name + ' has no peer section' };

	c.set('warp-agent', name, 'tunnel');
	c.set('warp-agent', name, 'enabled', '1');
	c.set('warp-agent', name, 'iface', name);
	c.set('warp-agent', name, 'label', 'WARP ' + name);
	if (colo && length(colo)) {
		const cl = filter(split(uc(colo), /[ \t,]+/), (x) => match(x, /^[A-Z]{3}$/));
		if (length(cl)) c.set('warp-agent', name, 'warp_colo', cl);
	}
	c.commit('warp-agent');
	log(sprintf('WARP %s added for node monitoring (%s)', name, proto));
	return { name, proto, added: true };
};

// Stop monitoring a tunnel without deleting the OpenWrt network interface
export function detach(name) {
	if (!valid_name(name)) return { error: 'invalid tunnel name' };
	const c = cursor();
	if (c.get('warp-agent', name) != 'tunnel') return { error: 'no WARP tunnel ' + name };
	c.delete('warp-agent', name);
	c.commit('warp-agent');
	fs.unlink(DIR + '/' + name + '.pool');
	fs.unlink(DIR + '/' + name + '.junk');
	fs.unlink(DIR + '/' + name + '.hits');
	fs.unlink(sprintf('%s/warp-%s.pool.json', RUN, name));
	fs.unlink(sprintf('%s/warp-%s.colo', RUN, name));
	fs.unlink(sprintf('%s/warp-pick-%s.json', RUN, name));
	log(sprintf('WARP %s detached from monitoring (interface kept)', name));
	return { name, detached: true };
};

export function unregister(name) {
	if (!valid_name(name)) return { error: 'invalid tunnel name' };
	const f = DIR + '/' + name + '.json';
	let reg;
	try { reg = json(fs.readfile(f)); } catch (e) { reg = null; }
	if (reg == null) {
		const c = cursor();
		if (c.get('warp-agent', name) != 'tunnel') return { error: 'no WARP tunnel ' + name };
		reg = {};
	}
	let api_ok = false;
	const has_token = match(reg.id ?? '', RE_ID) && match(reg.token ?? '', RE_ID);
	const t_end = time() + 40;
	if (has_token) {
		const c0 = cursor();
		const r = api_delete(reg, c0.get('network', name, 'device') ?? name, t_end);
		api_ok = r.ok;
		if (!api_ok) log(sprintf('WARP %s: deregistration answers: %s', name, join('; ', r.tries)));
	}
	const c = cursor();
	const iface = c.get('warp-agent', name, 'iface') ?? name;
	c.delete('warp-agent', name);
	const del = [];
	c.foreach('network', 'wireguard_' + iface, (s) => push(del, s['.name']));
	c.foreach('network', 'amneziawg_' + iface, (s) => push(del, s['.name']));
	for (let s in del) c.delete('network', s);
	c.delete('network', iface);
	c.foreach('firewall', 'zone', function(z) {
		const nets = (type(z.network) == 'array') ? z.network : split(z.network ?? '', /\s+/);
		if (index(nets, iface) >= 0) c.set('firewall', z['.name'], 'network', filter(nets, (x) => x != iface));
	});
	c.commit('warp-agent');
	c.commit('network');
	c.commit('firewall');
	if (has_token && !api_ok) fs.rename(f, sprintf('%s/pending-%s.json', DIR, reg.id));
	else fs.unlink(f);
	fs.unlink(DIR + '/' + name + '.pool');
	fs.unlink(DIR + '/' + name + '.junk');
	fs.unlink(DIR + '/' + name + '.hits');
	fs.unlink(sprintf('%s/warp-%s.pool.json', RUN, name));
	fs.unlink(sprintf('%s/warp-%s.colo', RUN, name));
	fs.unlink(sprintf('%s/warp-pick-%s.json', RUN, name));
	run('/etc/init.d/network reload; fw4 -q reload 2>/dev/null || /etc/init.d/firewall reload 2>/dev/null');
	log(sprintf('WARP %s removed (API deregistration: %s)', name, api_ok ? 'ok' : has_token ? 'failed, token kept for a retry' : 'no token'));
	if (api_ok) retry_pending(t_end);
	return { name, deregistered: api_ok };
};

export function set_proto(name, awg, mask, custom_i1) {
	if (!valid_name(name)) return { error: 'invalid tunnel name' };
	const c = cursor();
	if (c.get('warp-agent', name) != 'tunnel') return { error: 'no WARP tunnel ' + name };
	if (awg && !fs.access('/usr/bin/awg'))
		return { error: 'AmneziaWG is not installed (kmod-amneziawg, amneziawg-tools)' };
	const iface = c.get('warp-agent', name, 'iface') ?? name;
	const was = c.get('network', iface, 'proto');
	if (was != 'wireguard' && was != 'amneziawg') return { error: 'no WireGuard interface ' + iface };
	const want = awg ? 'amneziawg' : 'wireguard';
	let i1_res = null;
	if (awg && (want != was || (mask != null && length(mask)))) {
		i1_res = make_i1(mask, custom_i1);
		if (i1_res.error) return { error: i1_res.error };
	}
	if (want != was) {
		const peers = [];
		c.foreach('network', was + '_' + iface, (s) => push(peers, s));
		for (let p in peers) {
			c.delete('network', p['.name']);
			const n = c.add('network', want + '_' + iface);
			for (let k, v in p) if (substr(k, 0, 1) != '.') c.set('network', n, k, v);
		}
		c.set('network', iface, 'proto', want);
	}
	if (awg) {
		for (let k, v in { awg_jc: '4', awg_jmin: '40', awg_jmax: '70', awg_s1: '0', awg_s2: '0', awg_h1: '1', awg_h2: '2', awg_h3: '3', awg_h4: '4' })
			if (want != was || c.get('network', iface, k) == null) c.set('network', iface, k, v);
		if (i1_res) {
			c.set('network', iface, 'awg_i1', i1_res.i1);
			c.set('warp-agent', name, 'warp_i1_mask', i1_res.mask);
		}
	}
	else {
		for (let k in [ 'jc', 'jmin', 'jmax', 's1', 's2', 'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5' ])
			c.delete('network', iface, 'awg_' + k);
		c.delete('warp-agent', name, 'warp_i1_mask');
	}
	c.commit('network');
	c.commit('warp-agent');
	run('/etc/init.d/network reload');
	log(sprintf('WARP %s: %s%s', name, want, awg ? ', I1 ' + (length(mask ?? '') ? mask : 'kept') : ''));
	return { name, proto: want, changed: want != was };
};
