// WARP endpoint checker and background scanner tunnel (no nftables dependency).
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { run, shq, log, vlog, RUN, valid_name } from 'warpagent.core';
import * as P from 'warpagent.warppool';
import * as J from 'warpagent.warpjunk';

const SCAN_TABLE = 31999, SCAN_PREF = 90;
const LOCK = RUN + '/warp-pick.lock';

function rnd(n) {
	const u = replace(fs.readfile('/proc/sys/kernel/random/uuid') ?? '', /[^0-9a-f]/g, '');
	return n > 0 ? (int(substr(u, 0, 7), 16) % n) : 0;
}

export function live_of(name) {
	if (!valid_name(name)) return null;
	const c = cursor();
	const e = c.get_all('warp-agent', name);
	if (e?.['.type'] != 'tunnel') return null;
	const iface = e.iface ?? name;
	const proto = c.get('network', iface, 'proto');
	const ptype = (proto == 'amneziawg') ? 'amneziawg_' + iface : 'wireguard_' + iface;
	let peer = null;
	c.foreach('network', ptype, (s) => { if (!peer) peer = s; });
	if (!peer) return null;
	let addr = null;
	for (let a in P.as_list(c.get('network', iface, 'addresses')))
		if (!addr && match(a, /^[0-9.]+(\/[0-9]+)?$/)) addr = a;
	return {
		name, iface, dev: e.device ?? iface, peer_sec: peer['.name'], proto,
		tool: (proto == 'amneziawg') ? 'awg' : 'wg',
		pub: peer.public_key, host: peer.endpoint_host, port: int(peer.endpoint_port ?? 2408),
		allowed: join(',', length(P.as_list(peer.allowed_ips)) ? P.as_list(peer.allowed_ips) : [ '0.0.0.0/0' ]),
		addr: addr ? (index(addr, '/') < 0 ? addr + '/32' : addr) : null,
	};
};

export function meta(dev, s) {
	const r = run(sprintf("curl -s -m 6 --interface %s -H 'Referer: https://speed.cloudflare.com' %s", shq(dev), shq(s.meta)));
	let j = null;
	try { j = json(r.out); } catch (x) { }
	const colo = (type(j?.colo) == 'object') ? j.colo.iata : j?.colo;
	if (r.code == 0 && type(colo) == 'string' && match(colo, /^[A-Z]{3}$/))
		return { ok: true, colo, country: (type(j.colo) == 'object' && match(j.colo.cca2 ?? '', /^[A-Z]{2}$/)) ? j.colo.cca2 : null };
	const t = run(sprintf('curl -s -m 6 --interface %s %s', shq(dev), shq(s.trace)));
	const w = match(t.out, /(^|\n)warp=([a-z]+)/), c = match(t.out, /(^|\n)colo=([A-Z0-9]+)/);
	return { ok: w?.[2] == 'on' || w?.[2] == 'plus', colo: c?.[2], country: null };
};

export function burst(dev, s, n) {
	const r = run(sprintf('ping -c %d -W 1 -I %s %s 2>/dev/null', n, shq(dev), shq(s.ping)));
	let last = -1, got = 0, sum = 0;
	for (let l in split(r.out, '\n')) {
		const m = match(l, /seq=([0-9]+).*time=([0-9.]+)/);
		if (!m) continue;
		got++; sum += +m[2];
		if (int(m[1]) > last) last = int(m[1]);
	}
	return { got, ms: got ? int(sum / got + 0.5) : null, loss: int((n - got) * 100 / n), tail: n - 1 - last };
};

export function handshake(t, dev) {
	const r = run(sprintf('%s show %s latest-handshakes', t.tool, shq(dev)));
	const m = match(r.out, /\t([0-9]+)/);
	return m ? int(m[1]) : 0;
};

function set_endpoint(t, dev, host, port) {
	run(sprintf('%s set %s peer %s remove', t.tool, shq(dev), shq(t.pub)));
	const aips = (dev == t.dev && t.allowed) ? t.allowed : '0.0.0.0/0';
	return run(sprintf('%s set %s peer %s endpoint %s:%d allowed-ips %s persistent-keepalive 25',
		t.tool, shq(dev), shq(t.pub), shq(host), port, shq(aips))).code == 0;
}

function try_one(t, dev, s, host, port, deep, wait) {
	const t0 = time();
	if (!set_endpoint(t, dev, host, port)) return { host, port, verdict: 'error' };
	run(sprintf('ping -q -c 1 -W 1 -I %s %s >/dev/null 2>&1', shq(dev), shq(s.ping)));
	let hs = 0;
	for (let i = 0; i < (wait ?? 5) && hs < t0; i++) { hs = handshake(t, dev); if (hs < t0) system('sleep 1'); }
	if (hs < t0) return { host, port, verdict: 'none' };
	const m = meta(dev, s);
	if (!m.ok) return { host, port, verdict: 'hs' };
	const r = { host, port, colo: m.colo, country: m.country };
	if (!P.passes(s, m.colo, m.country)) { r.verdict = 'filtered'; return r; }
	const b = burst(dev, s, deep ? 6 : 2);
	r.ms = b.ms; r.loss = b.loss;
	r.verdict = (b.got > 0 && b.tail >= 3) || (b.got == 0 && deep) ? 'torn' : 'pass';
	return r;
}

function persist(t, host, port) {
	const c = cursor();
	c.set('network', t.peer_sec, 'endpoint_host', host);
	c.set('network', t.peer_sec, 'endpoint_port', '' + port);
	c.commit('network');
}

function write_colo(name, colo, country) {
	fs.mkdir(RUN);
	fs.writefile(sprintf('%s/warp-%s.colo', RUN, name), (colo ?? '?') + (country ? ' ' + country : '') + '\n');
}

// --- parallel scanner tunnel (isolated in routing table 31999) ---
function scan_dev(t) { return substr('wgs' + t.name, 0, 15); }
function side_down(dev) {
	run(sprintf('ip rule del oif %s lookup %d pref %d 2>/dev/null; ip route flush table %d 2>/dev/null; ip link del %s 2>/dev/null',
		shq(dev), SCAN_TABLE, SCAN_PREF, SCAN_TABLE, shq(dev)));
}
function side_up(t, junk) {
	const dev = scan_dev(t);
	side_down(dev);
	if (!t.addr) return { error: 'the WARP interface has no IPv4 address' };
	const conf = run(sprintf('%s showconf %s', t.tool, shq(t.dev)));
	if (conf.code != 0 || !match(conf.out, /PrivateKey/)) return { error: 'cannot read settings of ' + t.dev };
	let lines = filter(split(conf.out, '\n'), (l) => !match(l, /^(ListenPort|Endpoint)[ \t]*=/));
	if (junk) {
		lines = filter(lines, (l) => !match(l, /^(Jc|Jmin|Jmax)[ \t]*=/));
		const at = index(lines, '[Interface]');
		if (at < 0) return { error: 'unexpected settings of ' + t.dev };
		splice(lines, at + 1, 0, 'Jc = ' + junk[0], 'Jmin = ' + junk[1], 'Jmax = ' + junk[2]);
	}
	const f = RUN + '/warp-scan.conf';
	fs.writefile(f, '');
	fs.chmod(f, 0600);
	fs.writefile(f, join('\n', lines) + '\n');
	const kind = (t.tool == 'awg') ? 'amneziawg' : 'wireguard';
	const r = run(sprintf('ip link add %s type %s && %s setconf %s %s && ip addr add %s dev %s && ip link set %s mtu 1280 up',
		shq(dev), kind, t.tool, shq(dev), shq(f), shq(t.addr), shq(dev), shq(dev)));
	fs.unlink(f);
	if (r.code != 0) { side_down(dev); return { error: 'scanner tunnel: ' + trim(r.out) }; }
	run(sprintf('ip route replace default dev %s table %d && ip rule add oif %s lookup %d pref %d',
		shq(dev), SCAN_TABLE, shq(dev), SCAN_TABLE, SCAN_PREF));
	return { dev };
}

const SCAN_MAX = 600;

function candidates(t, s, st, current, recheck, all) {
	const out = [], seen = {};
	const add = (h, p, src) => { const k = h + ':' + p; if (!seen[k] && k != current) { seen[k] = 1; push(out, { host: h, port: p, src }); } };
	const now = time();
	if (recheck) {
		const old = sort(filter(st.entries, (x) => all || now - (x.seen ?? 0) >= s.scan_every / 2), (a, b) => (a.seen ?? 0) - (b.seen ?? 0));
		for (let x in old) add(x.host, x.port, x.src);
	}
	const ports = [];
	for (let x in P.sorted(st.entries)) if (x.ok && index(ports, x.port) < 0) push(ports, x.port);
	if (t.port && index(ports, t.port) < 0) push(ports, t.port);
	for (let p in s.ports) if (index(ports, p) < 0) push(ports, p);
	if (length(s.hosts)) {
		for (let h in s.hosts) for (let p in ports) add(h, p, 'scan');
		return out;
	}
	if (t.host) for (let i = 0; i < length(ports) && i < 4; i++) add(t.host, ports[i], 'scan');
	const host_in = (net) => sprintf('%s.%d', net, 1 + rnd(254));
	// next to what gave a wanted point before
	const hits = filter(P.load_hits(t.name), (h) => P.passes(s, h.colo, h.country));
	for (let n = 0; n < 3; n++)
		for (let h in hits) add(host_in(h.net), h.port, 'scan');
	// then random addresses, far more than any time budget can take
	const nets = [ ...P.NETS ];
	for (let i = length(nets) - 1; i > 0; i--) { const j = rnd(i + 1); const x = nets[i]; nets[i] = nets[j]; nets[j] = x; }
	for (let i = 0; i < SCAN_MAX; i++)
		add(host_in(nets[i % length(nets)]), ports[(i + int(i / length(nets))) % length(ports)], 'scan');
	return out;
}

function scan(t, s, st, current, need, t_end, all) {
	const res = { tried: 0, added: 0, dropped: 0, results: [] };
	const tries = [];
	const up = side_up(t);
	if (up.error) { res.error = up.error; return res; }
	const now = time();
	try {
		for (let c in candidates(t, s, st, current, true, all)) {
			if (time() >= t_end) { res.out_of_time = true; break; }
			const was = filter(st.entries, (x) => P.key(x) == P.key(c))[0];
			if (!was && res.added >= need) continue;
			// a new address gets a short wait for the handshake, a known one the full wait
			const r = try_one(t, up.dev, s, c.host, c.port, true, was ? null : 2);
			r.src = c.src;
			res.tried++;
			push(res.results, { endpoint: P.key(r), verdict: r.verdict, colo: r.colo, country: r.country, ms: r.ms, loss: r.loss });
			push(tries, r);
			if (r.verdict == 'pass') P.add_hit(t.name, r);
			if (r.verdict == 'pass' && !was) res.added++;
			vlog('warp', sprintf('%s scan %s:%d -> %s %s%s', t.name, c.host, c.port, r.verdict, r.colo ?? '', r.ms != null ? sprintf(' %d ms %d%%', r.ms, r.loss) : ''));
		}
	}
	catch (x) { res.error = '' + x; }
	side_down(up.dev);
	const n0 = length(filter(st.entries, (x) => x.drop));
	res.outage = P.settle(st.entries, s, tries, time()) == 'outage';
	if (res.outage) res.added = 0;
	res.dropped = length(filter(st.entries, (x) => x.drop)) - n0;
	st.scan = now;
	return res;
}

// --- junk (jc/jmin/jmax) auto-selection ---
function junk_of(t) {
	const c = cursor();
	return [ int(c.get('network', t.iface, 'awg_jc') ?? 4),
		int(c.get('network', t.iface, 'awg_jmin') ?? 40),
		int(c.get('network', t.iface, 'awg_jmax') ?? 70) ];
}

// a block may be on the address rather than on the junk, so every set is tried on two of them
function junk_endpoints(t, s, st) {
	const out = [ { host: t.host, port: t.port } ];
	const other = P.usable(st.entries, P.key(out[0]))[0];
	if (other) push(out, { host: other.host, port: other.port });
	else {
		const port = filter(s.ports, (p) => p != t.port)[0];
		if (port) push(out, { host: length(s.hosts) ? s.hosts[0] : t.host, port });
	}
	return out;
}

// one attempt on a fresh scanner tunnel (new source port, so an already blocked flow does not count)
function junk_try(t, s, p, e) {
	const up = side_up(t, p);
	if (up.error) return { error: up.error };
	let r;
	try { r = try_one(t, up.dev, s, e.host, e.port, false); }
	catch (x) { r = { error: '' + x }; }
	side_down(up.dev);
	return r;
}

// apply to the running interface without restarting the network
function junk_apply(t, s, p, e) {
	const c = cursor();
	c.set('network', t.iface, 'awg_jc', '' + p[0]);
	c.set('network', t.iface, 'awg_jmin', '' + p[1]);
	c.set('network', t.iface, 'awg_jmax', '' + p[2]);
	c.commit('network');
	run(sprintf('awg set %s jc %d jmin %d jmax %d', shq(t.dev), p[0], p[1], p[2]));
	// the old source port may be remembered by the filter
	if (!c.get('network', t.iface, 'listen_port'))
		run(sprintf('awg set %s listen-port %d', shq(t.dev), 20000 + rnd(40000)));
	persist(t, e.host, e.port);
	t.host = e.host; t.port = e.port;
	set_endpoint(t, t.dev, e.host, e.port);
	run(sprintf('ping -q -c 1 -W 2 -I %s %s', shq(t.dev), shq(s.ping)));
}

function autotune(t, s, pool, t_end) {
	const res = { found: false, tried: 0 };
	const st = J.load(t.name);
	const current = junk_of(t);
	const ends = junk_endpoints(t, s, pool);
	for (let c in J.candidates(st, current)) {
		if (time() >= t_end) break;
		res.tried++;
		for (let e in ends) {
			let r = junk_try(t, s, c.p, e);
			if (r.error) { res.error = r.error; J.save(t.name, st); return res; }
			vlog('warp', sprintf('%s junk %s on %s -> %s', t.name, join('/', c.p), P.key(e), r.verdict));
			if (r.verdict != 'pass' && r.verdict != 'filtered') continue;
			// a single success can be luck: it has to repeat
			r = junk_try(t, s, c.p, e);
			if (r.verdict != 'pass' && r.verdict != 'filtered') continue;
			J.worked(st, c.p);
			J.save(t.name, st);
			junk_apply(t, s, c.p, e);
			log(sprintf('WARP %s: junk jc/jmin/jmax %s -> %s (endpoint %s, %d sets tried)', t.name, join('/', current), join('/', c.p), P.key(e), res.tried));
			res.found = true; res.junk = c.p;
			return res;
		}
		J.tried(st, c);
	}
	J.save(t.name, st);
	log(sprintf('WARP %s: no working jc/jmin/jmax among %d sets, the next run goes on', t.name, res.tried));
	return res;
}

function lock(wait) {
	const until = time() + wait;
	while (true) {
		if (fs.mkdir(LOCK)) return true;
		const st = fs.stat(LOCK);
		if (st && time() - st.mtime > 1200) { fs.rmdir(LOCK); continue; }
		if (time() >= until) return false;
		system('sleep 1');
	}
}
function unlock() { fs.rmdir(LOCK); }

function tend_locked(t, s, opts) {
	const name = t.name, now = time();
	const st = P.load(name);
	let current = sprintf('%s:%d', t.host, t.port);
	const out = { endpoint: current, moved: false, scanned: 0, added: 0, dropped: 0 };
	const t_end = now + s.budget;

	if (opts.drop) {
		const n0 = length(st.entries);
		st.entries = filter(st.entries, (x) => P.key(x) != opts.drop);
		out.dropped = n0 - length(st.entries);
		P.save(name, st);
		out.pool = length(st.entries);
		return out;
	}

	let cur = meta(t.dev, s);

	// junk selection: on request, or by itself when an AmneziaWG tunnel is dead
	const auto = cursor().get('warp-agent', name, 'warp_auto_junk') != '0' && !opts.use
		&& !cur.ok && handshake(t, t.dev) < now - 180;
	if (t.tool == 'awg' && (opts.tune || auto)) {
		// leave time for failover and scanning when run automatically
		const jt = autotune(t, s, st, opts.tune ? t_end : now + int(s.budget * 0.6));
		out.junk = jt.junk; out.junk_tried = jt.tried;
		if (jt.error) out.note = jt.error;
		else if (!jt.found) out.note = sprintf('no working jc/jmin/jmax among %d sets', jt.tried);
		if (jt.found) {
			current = out.endpoint = sprintf('%s:%d', t.host, t.port);
			cur = meta(t.dev, s);
		}
	}
	else if (opts.tune) out.note = 'jc/jmin/jmax need AmneziaWG';
	out.colo = cur.colo; out.country = cur.country;
	const fine = cur.ok && P.passes(s, cur.colo, cur.country);
	const live = [];
	if (cur.ok) P.apply(st.entries, s, { host: t.host, port: t.port, verdict: fine ? 'pass' : 'filtered', colo: cur.colo, country: cur.country, src: 'live' }, now);
	else push(live, { host: t.host, port: t.port, verdict: handshake(t, t.dev) > now - 180 ? 'hs' : 'none' });

	const move_to = function(list, why) {
		for (let x in list) {
			if (time() >= t_end) break;
			const r = try_one(t, t.dev, s, x.host, x.port, false);
			r.src = x.src;
			push(live, r);
			if (r.verdict == 'pass') P.apply(st.entries, s, r, time());
			vlog('warp', sprintf('%s %s %s:%d -> %s %s', name, why, x.host, x.port, r.verdict, r.colo ?? ''));
			if (r.verdict != 'pass') continue;
			persist(t, x.host, x.port);
			write_colo(name, r.colo, r.country);
			log(sprintf('WARP %s: %s -> %s:%d (colo %s)', name, cur.colo ?? 'no answer', x.host, x.port, r.colo));
			out.moved = true; out.from = cur.colo; out.endpoint = P.key(x); out.colo = r.colo; out.country = r.country;
			return true;
		}
		return false;
	};

	if (opts.use) {
		const u = P.parse_key(opts.use);
		if (!u) return { error: 'not an address: ' + opts.use };
		if (!move_to([ u ], 'use')) {
			set_endpoint(t, t.dev, t.host, t.port);
			out.note = opts.use + ' did not work: kept ' + current;
		}
	}
	else if (!fine || opts.force) {
		let done = move_to(P.usable(st.entries, current), 'failover');
		if (!done) {
			// keep some of the budget for moving to what the scan finds
			const sc = scan(t, s, st, current, s.size, t_end - min(20, int(s.budget / 4)));
			out.scanned = sc.tried; out.added = sc.added; out.results = sc.results; out.scan_ran = true;
			if (sc.error) out.note = sc.error;
			if (sc.outage) out.outage = true;
			done = move_to(P.usable(st.entries, current), 'failover');
		}
		if (!done) {
			set_endpoint(t, t.dev, t.host, t.port);
			write_colo(name, cur.ok ? cur.colo : null, cur.country);
			out.note = cur.ok ? sprintf('no endpoint outside the filters answered (%s)', P.why_not(s, cur.colo, cur.country))
				: 'no endpoint answered through the tunnel';
		}
	}
	else write_colo(name, cur.colo, cur.country);

	const good = length(P.usable(st.entries, null));
	if (!out.scanned && time() < t_end && (opts.scan || good < s.min || now - (st.scan ?? 0) >= s.scan_every)) {
		const sc = scan(t, s, st, out.endpoint, max(0, s.size - good), t_end, opts.scan);
		out.scanned = sc.tried; out.added += sc.added; out.results = sc.results; out.scan_ran = true;
		if (sc.error) out.note = sc.error;
		if (sc.outage) out.outage = true;
	}
	if (P.settle(st.entries, s, live, time()) == 'outage') out.outage = true;
	const pr = P.prune(st.entries, s, time(), out.endpoint);
	st.entries = pr.pool;
	out.dropped += length(pr.dropped);
	for (let x in pr.dropped) vlog('warp', sprintf('%s pool: %s out (%s)', name, P.key(x), x.drop));
	P.save(name, st);
	out.pool = length(filter(st.entries, (x) => x.ok));
	return out;
}

export function tend(name, opts) {
	if (!valid_name(name)) return { error: 'invalid tunnel name' };
	opts ??= {};
	const t = live_of(name);
	const s = P.settings(name);
	if (!t || !s) return { error: name + ' is not a WARP tunnel' };
	fs.mkdir(RUN);
	if (!lock(opts.wait ?? 0)) return { error: 'another WARP check is running' };
	let r;
	try { r = tend_locked(t, s, opts); }
	catch (x) { r = { error: '' + x }; }
	unlock();
	return r;
};

export function state(name) {
	if (!valid_name(name)) return { error: 'invalid tunnel name' };
	const t = live_of(name), s = P.settings(name);
	if (!t || !s) return { error: name + ' is not a WARP tunnel' };
	const st = P.load(name);
	const cf = split(trim(fs.readfile(sprintf('%s/warp-%s.colo', RUN, name)) ?? ''), ' ');
	let last = null;
	try { last = json(fs.readfile(sprintf('%s/warp-pick-%s.json', RUN, name))); } catch (x) { }
	return {
		name, endpoint: sprintf('%s:%d', t.host, t.port),
		colo: length(cf[0]) ? cf[0] : null, country: cf[1] ?? null,
		scan: st.scan ?? 0, busy: fs.access(LOCK) ? true : false,
		last: last ? { results: last.results ?? [], note: last.note, outage: last.outage ?? false, moved: last.moved ?? false } : null,
		settings: { colo: s.colo, xcolo: s.xcolo, country: s.country, xcountry: s.xcountry, size: s.size, min: s.min, check: s.check, scan_every: s.scan_every },
		entries: map(P.sorted(st.entries), (x) => ({
			endpoint: P.key(x), colo: x.colo, country: x.country,
			ms: x.ms, loss: x.loss, ok: x.ok, seen: x.seen, fails: x.fails ?? 0, src: x.src
		}))
	};
};

// Remove leftover scanner interfaces (wgs*), policy rules (pref 90 / table 31999) and stale lock on startup
export function cleanup_orphans() {
	for (let d in (fs.lsdir('/sys/class/net') ?? [])) {
		if (index(d, 'wgs') == 0) side_down(d);
	}
	run(sprintf('ip rule del lookup %d pref %d 2>/dev/null; ip route flush table %d 2>/dev/null',
		SCAN_TABLE, SCAN_PREF, SCAN_TABLE));
	fs.rmdir(LOCK);
};
