// AmneziaWG junk packet (jc/jmin/jmax) auto-selection: candidates and memory of what worked.
// The WARP server ignores junk packets, so these values are free to differ on every network.
'use strict';

import * as fs from 'fs';
import { PERSIST } from 'warpagent.core';

// deliberately different shapes: few/many packets, tiny/large sizes
const BASE = [
	[ 4, 40, 70 ], [ 5, 20, 90 ], [ 3, 30, 60 ], [ 6, 50, 110 ], [ 8, 15, 45 ],
	[ 1, 8, 16 ], [ 10, 50, 1000 ], [ 2, 500, 900 ], [ 16, 40, 70 ], [ 4, 10, 30 ],
	[ 12, 100, 300 ], [ 1, 1000, 1200 ], [ 30, 8, 80 ], [ 7, 200, 500 ],
];
const KEEP = 8, RANDOM = 24;

function rnd(n) {
	const u = replace(fs.readfile('/proc/sys/kernel/random/uuid') ?? '', /[^0-9a-f]/g, '');
	return int(substr(u, 0, 7), 16) % n;
}

function file(name) { return sprintf('%s/warp/%s.junk', PERSIST, name); }

export function valid(p) {
	return type(p) == 'array' && length(p) == 3 && p[0] >= 1 && p[0] <= 128
		&& p[1] >= 1 && p[1] <= p[2] && p[2] <= 1200;
};

export function load(name) {
	let st = null;
	try { st = json(fs.readfile(file(name))); } catch (x) { }
	if (type(st) != 'object') st = {};
	st.good = filter(type(st.good) == 'array' ? st.good : [], (p) => valid(p));
	st.next = int(st.next ?? 0) % length(BASE);
	return st;
};

export function save(name, st) {
	fs.mkdir(PERSIST);
	fs.mkdir(PERSIST + '/warp');
	fs.writefile(file(name), sprintf('%J\n', st));
};

export function remove(name) { fs.unlink(file(name)); };

// order: what is set now, what worked before, the base list (from where the last run stopped), random
export function candidates(st, current) {
	const out = [], seen = {};
	const add = (p, base) => {
		const k = join(',', p);
		if (valid(p) && !seen[k]) { seen[k] = 1; push(out, { p, base }); }
	};
	add(current);
	for (let p in st.good) add(p);
	for (let i = 0; i < length(BASE); i++) add(BASE[(st.next + i) % length(BASE)], true);
	for (let i = 0; i < RANDOM; i++) {
		const lo = 1 + rnd(400);
		add([ 1 + rnd(20), lo, lo + rnd(700) ]);
	}
	return out;
};

export function tried(st, c) {
	if (c.base) st.next = (st.next + 1) % length(BASE);
};

export function worked(st, p) {
	st.good = slice([ p, ...filter(st.good, (x) => join(',', x) != join(',', p)) ], 0, KEEP);
};
