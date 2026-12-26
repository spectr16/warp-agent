// WARP endpoint pool: filtering by Cloudflare colo/country, ranking, rotation and flash persistence.
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { PERSIST, RUN } from 'warpagent.core';

export const PORTS = [ 891, 500, 1701, 4500, 854, 878, 894, 908, 2408 ];
export const NETS = [
	'8.6.112', '8.34.70', '8.34.146', '8.35.211', '8.39.125', '8.39.204', '8.39.214', '8.47.69',
	'162.159.192', '162.159.195', '162.159.198', '162.159.199',
	'188.114.96', '188.114.97', '188.114.98', '188.114.99'
];
export const MAX_FAILS = 2;
export const STALE = 3 * 86400;
const SAVE_EVERY = 3600;

export function as_list(v) {
	if (v == null) return [];
	return filter((type(v) == 'array') ? v : split('' + v, /[ \t\n,]+/), (x) => length(x));
};
function upper(l) { return map(l, (x) => uc(x)); }
function num(v, def, lo, hi) {
	const n = int(v ?? def);
	return (n >= lo && n <= hi) ? n : def;
}

export function settings_of(e, m) {
	m ??= {};
	const ex = e.warp_exclude_colo ?? m.warp_exclude_colo ?? 'DME';
	const ports = as_list(e.warp_ports ?? m.warp_ports);
	return {
		colo: upper(as_list(e.warp_colo)),
		xcolo: filter(upper(as_list(ex)), (c) => c != 'NONE'),
		country: upper(as_list(e.warp_country)),
		xcountry: upper(as_list(e.warp_exclude_country)),
		size: num(e.warp_pool, 6, 1, 20),
		min: num(e.warp_pool_min, 3, 0, 20),
		check: num(e.warp_check ?? m.warp_check, 900, 0, 86400),
		scan_every: num(e.warp_scan_every, 21600, 600, 7 * 86400),
		budget: num(e.warp_budget ?? m.warp_budget, 150, 20, 900),
		ports: length(ports) ? map(ports, (p) => int(p)) : PORTS,
		hosts: as_list(m.warp_hosts),
		meta: m.warp_meta ?? 'https://speed.cloudflare.com/meta',
		trace: m.warp_trace ?? 'https://1.1.1.1/cdn-cgi/trace',
		ping: m.warp_ping ?? '1.1.1.1',
	};
};

export function settings(name) {
	const c = cursor();
	const e = c.get_all('warp-agent', name);
	if (e?.['.type'] != 'tunnel') return null;
	return settings_of(e, c.get_all('warp-agent', 'main'));
};

export function passes(s, colo, country) {
	if (!colo) return false;
	colo = uc(colo); country = country ? uc(country) : null;
	if (index(s.xcolo, colo) >= 0) return false;
	if (length(s.colo) && index(s.colo, colo) < 0) return false;
	if (country && index(s.xcountry, country) >= 0) return false;
	if (length(s.country) && (!country || index(s.country, country) < 0)) return false;
	return true;
};

export function why_not(s, colo, country) {
	if (!colo) return 'no point';
	if (index(s.xcolo, uc(colo)) >= 0 || (length(s.colo) && index(s.colo, uc(colo)) < 0))
		return 'point ' + colo + ' filtered';
	return 'country ' + (country ?? '?') + ' filtered';
};

export function key(x) { return sprintf('%s:%d', x.host, x.port); };
export function parse_key(k) {
	const m = match(k ?? '', /^([0-9.]+):([0-9]+)$/);
	return m ? { host: m[1], port: int(m[2]) } : null;
};

export function rank(x) {
	return (x.ms ?? 1000) + (x.loss ?? 0) * 20 + (x.fails ?? 0) * 500;
};
export function sorted(pool) {
	return sort([ ...pool ], (a, b) => rank(a) - rank(b));
};

export function apply(pool, s, r, now) {
	const k = key(r);
	let e = null;
	for (let x in pool) if (key(x) == k) e = x;
	if (r.verdict == 'pass') {
		if (!e) { e = { host: r.host, port: r.port, src: r.src ?? 'scan', added: now }; push(pool, e); }
		e.colo = r.colo; e.country = r.country; e.fails = 0; e.ok = now; e.seen = now;
		if (r.ms != null) e.ms = r.ms;
		if (r.loss != null) e.loss = r.loss;
		return 'in';
	}
	if (!e) return null;
	e.seen = now;
	if (r.verdict == 'filtered' || r.verdict == 'torn') { e.drop = r.verdict; return 'out'; }
	e.fails = (e.fails ?? 0) + 1;
	if (e.fails >= MAX_FAILS) { e.drop = 'fails'; return 'out'; }
	return 'fail';
};

const HS = { pass: 1, filtered: 1, torn: 1, hs: 1 };
export function settle(pool, s, tries, now) {
	let any = false;
	for (let r in tries) if (HS[r.verdict]) any = true;
	if (!any && length(tries)) return 'outage';
	for (let r in tries) apply(pool, s, r, now);
	return 'applied';
};

export function prune(pool, s, now, current) {
	const keep = [], dropped = [];
	for (let x in pool) {
		const cur = current && key(x) == current;
		if (x.drop || (!cur && x.ok && now - x.ok > STALE) || (!cur && x.ok == null && now - (x.added ?? now) > STALE)
				|| (x.colo && !passes(s, x.colo, x.country))) {
			x.drop ??= 'stale';
			push(dropped, x);
		}
		else push(keep, x);
	}
	let out = sorted(keep);
	if (length(out) > s.size) {
		const extra = [], top = [];
		for (let x in out) {
			if (length(top) < s.size || (current && key(x) == current)) push(top, x); else push(extra, x);
		}
		while (length(top) > s.size) {
			let worst = null;
			for (let i = length(top) - 1; i >= 0; i--) if (!(current && key(top[i]) == current)) { worst = i; break; }
			if (worst == null) break;
			push(extra, splice(top, worst, 1)[0]);
		}
		for (let x in extra) { x.drop = 'worse'; push(dropped, x); }
		out = top;
	}
	return { pool: out, dropped };
};

export function usable(pool, current) {
	return filter(sorted(pool), (x) => x.ok && !x.drop && key(x) != current);
};

function run_file(name) { return sprintf('%s/warp-%s.pool.json', RUN, name); }
function flash_file(name) { return sprintf('%s/warp/%s.pool', PERSIST, name); }

export function load(name) {
	let st = null;
	try { st = json(fs.readfile(run_file(name))); } catch (x) { }
	if (type(st) == 'object' && type(st.entries) == 'array') return st;
	st = { entries: [], scan: 0, saved: 0, keys: '' };
	for (let l in split(fs.readfile(flash_file(name)) ?? '', '\n')) {
		const f = split(l, '\t');
		if (!match(f[0] ?? '', /^[0-9.]+$/) || !int(f[1])) continue;
		push(st.entries, {
			host: f[0], port: int(f[1]),
			colo: length(f[2] ?? '') ? f[2] : null,
			country: length(f[3] ?? '') ? f[3] : null,
			ms: length(f[4] ?? '') ? int(f[4]) : null,
			src: 'saved', added: time(), fails: 0
		});
	}
	st.keys = join(' ', sort(map(st.entries, key)));
	return st;
};

export function save(name, st, force) {
	if (cursor().get('warp-agent', name) != 'tunnel') return false;
	fs.mkdir(RUN);
	const tmp = run_file(name) + '.new';
	fs.writefile(tmp, sprintf('%J', st));
	fs.rename(tmp, run_file(name));
	const keys = join(' ', sort(map(st.entries, key)));
	if (keys == st.keys && !force) return false;
	if (!force && time() - (st.saved ?? 0) < SAVE_EVERY && fs.access(flash_file(name))) return false;
	fs.mkdir(PERSIST);
	fs.mkdir(PERSIST + '/warp');
	fs.writefile(flash_file(name), join('', map(st.entries, (x) =>
		sprintf('%s\t%d\t%s\t%s\t%s\n', x.host, x.port, x.colo ?? '', x.country ?? '', x.ms ?? ''))));
	st.saved = time(); st.keys = keys;
	fs.writefile(tmp, sprintf('%J', st));
	fs.rename(tmp, run_file(name));
	return true;
};

// where wanted points were found before: the /24 and the port
const HITS = 24;
function hits_file(name) { return sprintf('%s/warp/%s.hits', PERSIST, name); }

export function load_hits(name) {
	let l = null;
	try { l = json(fs.readfile(hits_file(name))); } catch (x) { }
	return filter(type(l) == 'array' ? l : [], (h) => match(h?.net ?? '', /^[0-9]+\.[0-9]+\.[0-9]+$/) && int(h.port) > 0);
};

export function add_hit(name, r) {
	const net = match(r.host, /^([0-9]+\.[0-9]+\.[0-9]+)\./)?.[1];
	if (!net || !r.colo) return;
	const old = load_hits(name);
	if (old[0]?.net == net && old[0]?.port == r.port && old[0]?.colo == r.colo) return;
	const rest = filter(old, (h) => h.net != net || h.port != r.port);
	fs.mkdir(PERSIST);
	fs.mkdir(PERSIST + '/warp');
	fs.writefile(hits_file(name), sprintf('%J\n', slice([ { net, port: r.port, colo: r.colo, country: r.country }, ...rest ], 0, HITS)));
};

export function remove(name) {
	fs.unlink(hits_file(name));
	fs.unlink(run_file(name));
	fs.unlink(flash_file(name));
};

export function cleanup_orphans() {
	const c = cursor();
	const dir = PERSIST + '/warp';
	const removed = [];
	for (let f in (fs.lsdir(dir) ?? [])) {
		const m = match(f, /^([a-z][a-z0-9_]{0,11})\.pool$/);
		if (!m) continue;
		const name = m[1];
		if (c.get('warp-agent', name) != 'tunnel') {
			remove(name);
			fs.unlink(sprintf('%s/warp-%s.colo', RUN, name));
			fs.unlink(sprintf('%s/warp-pick-%s.json', RUN, name));
			push(removed, name);
		}
	}
	return removed;
};
