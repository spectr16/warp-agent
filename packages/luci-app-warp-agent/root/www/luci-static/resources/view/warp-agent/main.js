'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require poll';
'require warp-agent.warpui as warpui';

const E = function(tag, attr, data) {
	if (!(attr instanceof Object) || Array.isArray(attr)) { data = attr; attr = {}; }
	return L.dom.create(tag, attr, (typeof data == 'string' || typeof data == 'number') ? [ data ] : data);
};

const callStatus   = rpc.declare({ object: 'warp-agent', method: 'status' });
const callLogs     = rpc.declare({ object: 'warp-agent', method: 'logs' });
const callLogLevel = rpc.declare({ object: 'warp-agent', method: 'log_level', params: [ 'verbose' ] });
const callReg      = rpc.declare({ object: 'warp-agent', method: 'register',   params: [ 'name', 'awg', 'mask', 'colo', 'zone', 'via', 'ipv6' ] });
const callAdd      = rpc.declare({ object: 'warp-agent', method: 'add',        params: [ 'name', 'colo' ] });
const callDetach   = rpc.declare({ object: 'warp-agent', method: 'detach',     params: [ 'name' ] });
const callUnreg    = rpc.declare({ object: 'warp-agent', method: 'unregister', params: [ 'name' ] });
const callCheck    = rpc.declare({ object: 'warp-agent', method: 'check',      params: [ 'name' ] });
const callReload   = rpc.declare({ object: 'warp-agent', method: 'reload' });

function busy(btn, on) { btn.disabled = on; btn.classList.toggle('spinning', on); }

function row(title, field, descr) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, descr ? [ field, E('div', { 'class': 'cbi-value-description' }, descr) ] : field)
	]);
}

function loadCss() {
	if (document.querySelector('link[data-wg-css]')) return;
	const l = document.createElement('link');
	l.rel = 'stylesheet';
	l.dataset.wgCss = '1';
	l.href = L.resource('warp-agent/warp-agent.css');
	document.head.appendChild(l);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		loadCss();
		return Promise.all([
			L.resolveDefault(callStatus(), {}),
			uci.load('warp-agent')
		]);
	},

	openLogs: function() {
		const sysPre = E('pre', { 'class': 'wg-log' }, _('Loading…'));
		const verbWrap = E('div', {});
		const verbChk = E('input', { 'type': 'checkbox' });
		const loadLogs = function() {
			return L.resolveDefault(callLogs(), {}).then(function(r) {
				verbChk.checked = !!(r && r.verbose);
				sysPre.textContent = (r && r.syslog) ? r.syslog : _('(no syslog entries)');
				if (r && r.verbose_log) {
					verbWrap.replaceChildren(
						E('h4', {}, _('Verbose scan log (/tmp/warp-agent/warp-agent.log)')),
						E('pre', { 'class': 'wg-log' }, r.verbose_log)
					);
				} else {
					verbWrap.replaceChildren();
				}
			});
		};
		verbChk.addEventListener('change', function() {
			callLogLevel(verbChk.checked).then(loadLogs);
		});
		const bRef = E('button', { 'class': 'btn cbi-button-action', 'click': function() {
			busy(bRef, true);
			return loadLogs().finally(function() { busy(bRef, false); });
		} }, _('Refresh'));
		ui.showModal(_('WARP Agent logs'), [
			E('label', { 'style': 'display:flex;align-items:center;gap:.4rem;margin-bottom:.5rem' }, [
				verbChk, _('Enable verbose scan log (auto-rotated at 256 KiB)')
			]),
			E('h4', {}, _('System log (logread -e warp-agent)')),
			sysPre,
			verbWrap,
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Close')), ' ',
				bRef
			])
		]);
		loadLogs();
	},

	openSettings: function(x, onSaved) {
		const wf = warpui.fields(x);
		const err = E('div', { 'class': 'wg-bad' });
		const bSave = E('button', { 'class': 'btn cbi-button-positive', 'click': function() {
			err.replaceChildren();
			try { wf.save(); } catch (e) { err.replaceChildren(e.message); return; }
			busy(bSave, true);
			return uci.save()
				.then(function() { return uci.changes(); })
				.then(function(ch) {
					if (ch && Object.keys(ch).length)
						return uci.apply().catch(function(e) {
							if (!/code 5\b/i.test(String((e && e.message) || e))) throw e;
						});
				})
				.then(function() { if (ui.changes && ui.changes.init) ui.changes.init(); })
				.then(function() { return wf.after(); })
				.then(function() { return L.resolveDefault(callReload(), {}); })
				.then(function() { ui.hideModal(); if (onSaved) onSaved(); })
				.catch(function(e) { err.replaceChildren(e.message || String(e)); })
				.finally(function() { busy(bSave, false); });
		} }, _('Save'));
		ui.showModal(_('Settings of «%s»').format(x.label || x.name), [
			E('div', {}, wf.nodes),
			err,
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
				bSave
			])
		]);
	},

	renderCard: function(x, refresh) {
		const self = this;
		const badge = !x.enabled
			? E('span', { 'class': 'wg-badge off' }, _('disabled'))
			: (x.up ? E('span', { 'class': 'wg-badge ok' }, 'UP') : E('span', { 'class': 'wg-badge bad' }, 'DOWN'));

		const bPool = E('button', { 'class': 'btn cbi-button-action', 'click': function() {
			warpui.poolDialog(x, refresh);
		} }, _('Address pool'));

		const bCheck = E('button', { 'class': 'btn', 'click': function() {
			busy(bCheck, true);
			return callCheck(x.name)
				.then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					return refresh();
				})
				.finally(function() { busy(bCheck, false); });
		} }, _('Check now'));

		const bEdit = E('button', { 'class': 'btn', 'click': function() {
			self.openSettings(x, refresh);
		} }, _('Settings'));

		const bDetach = E('button', { 'class': 'btn', 'click': function() {
			if (!confirm(_('Stop monitoring «%s»? The OpenWrt network interface will be kept.').format(x.name))) return;
			busy(bDetach, true);
			return callDetach(x.name)
				.then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					return refresh();
				})
				.finally(function() { busy(bDetach, false); });
		} }, _('Detach'));

		const bDel = E('button', { 'class': 'btn cbi-button-negative', 'click': function() {
			if (!confirm(_('Remove WARP interface «%s» and deregister it at Cloudflare?').format(x.name))) return;
			busy(bDel, true);
			return callUnreg(x.name)
				.then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					return refresh();
				})
				.finally(function() { busy(bDel, false); });
		} }, _('Delete'));

		const btns = x.added ? [ bPool, bCheck, bEdit, bDetach, bDel ] : [ bPool, bCheck, bEdit, bDel ];

		return E('div', { 'class': 'wg-card' }, [
			E('div', { 'class': 'wg-card-head' }, [
				E('span', { 'class': 'wg-card-title' }, x.label || x.name),
				badge,
				x.checking ? E('span', { 'class': 'wg-badge warn' }, _('checking…')) : '',
				E('span', { 'class': 'wg-muted' }, (x.awg ? 'AmneziaWG' : 'WireGuard') + (x.added ? ' · added' : '')),
				E('span', { 'class': 'wg-muted' }, x.name)
			]),
			E('div', { 'class': 'wg-card-body' }, [
				E('div', {}, _('Endpoint: %s').format(x.endpoint || '—') + (x.address ? ' · ' + x.address : '')),
				warpui.summary(x),
				x.handshake ? E('div', { 'class': 'wg-muted' }, _('Last handshake: %s').format(warpui.ago(x.handshake))) : ''
			]),
			E('div', { 'class': 'wg-actions' }, btns)
		]);
	},

	render: function(data) {
		const self = this;
		const st = data[0] || {};
		const listBox = E('div', { 'class': 'wg-cards' });
		const addSec = E('div', {});
		const msgBox = E('div', { 'class': 'wg-result' });

		const drawAdd = function(state) {
			const un = (state && state.unmanaged) || [];
			if (!un.length) { addSec.replaceChildren(); return; }
			const sel = E('select', { 'class': 'cbi-input-select' }, un.map(function(u) {
				return E('option', { 'value': u.name }, u.name + ' (' + u.proto + ')');
			}));
			const colo = E('input', { 'class': 'cbi-input-text', 'placeholder': 'ARN HEL' });
			const aMsg = E('div', { 'class': 'wg-result' });
			const bAdd = E('button', { 'class': 'btn cbi-button-action', 'click': function() {
				busy(bAdd, true);
				return callAdd(sel.value, colo.value.trim())
					.then(function(r) {
						if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router'));
						return refresh();
					})
					.catch(function(e) { aMsg.replaceChildren(E('span', { 'class': 'wg-bad' }, e.message)); })
					.finally(function() { busy(bAdd, false); });
			} }, _('Add interface'));
			addSec.replaceChildren(E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Add existing WireGuard / AmneziaWG interface')),
				E('div', { 'class': 'cbi-section-node wg-node' }, [
					row(_('Existing interface'), sel, _('Take an already configured WARP/WARP+ interface under node monitoring without changing its keys.')),
					row(_('Target points (optional)'), colo, _('3-letter IATA codes separated by space, e.g. ARN.')),
					E('div', { 'class': 'wg-actions' }, [ bAdd ]),
					aMsg
				])
			]));
		};

		const drawList = function(state) {
			const tunnels = (state && state.tunnels) || [];
			if (!tunnels.length) {
				listBox.replaceChildren(E('em', { 'class': 'wg-muted' }, _('No WARP interfaces yet. Create one below.')));
			} else {
				listBox.replaceChildren.apply(listBox, tunnels.map(function(x) {
					return self.renderCard(x, refresh);
				}));
			}
		};

		const refresh = function() {
			return Promise.all([
				L.resolveDefault(callStatus(), {}),
				uci.unload('warp-agent') && uci.load('warp-agent')
			]).then(function(res) {
				drawList(res[0]);
				drawAdd(res[0]);
				const curVia = inVia.value;
				const nextOpts = [ E('option', { 'value': '' }, _('Direct (auto)')) ];
				((res[0] && res[0].via_ifaces) || []).forEach(function(v) {
					nextOpts.push(E('option', { 'value': v.dev, 'selected': v.dev == curVia ? '' : null }, v.label || v.dev));
				});
				inVia.replaceChildren.apply(inVia, nextOpts);
			});
		};

		drawList(st);
		drawAdd(st);

		// Live status refresh every 10s (updates only cards, leaves forms untouched)
		poll.add(function() {
			return L.resolveDefault(callStatus(), null).then(function(s) {
				if (s) drawList(s);
			});
		}, 10);

		// New WARP interface form
		const inName = E('input', { 'class': 'cbi-input-text', 'placeholder': 'warp0', 'maxlength': 12 });
		const defZone = st.default_zone || 'lan';
		const rawZones = Array.isArray(st.zones) && st.zones.length ? st.zones : [ 'lan', 'wan' ];
		const zoneOpts = rawZones.map(function(z) {
			return E('option', { 'value': z, 'selected': z == defZone ? '' : null }, z);
		});
		if (rawZones.indexOf('warp') < 0)
			zoneOpts.push(E('option', { 'value': 'warp' }, _('warp (create new zone)')));
		zoneOpts.push(E('option', { 'value': 'none' }, _('None (do not assign)')));
		const inZone = E('select', { 'class': 'cbi-input-select' }, zoneOpts);
		const viaOpts = [ E('option', { 'value': '' }, _('Direct (auto)')) ];
		((st && st.via_ifaces) || []).forEach(function(v) {
			viaOpts.push(E('option', { 'value': v.dev }, v.label || v.dev));
		});
		const inVia = E('select', { 'class': 'cbi-input-select' }, viaOpts);
		const inColo = E('input', { 'class': 'cbi-input-text', 'placeholder': 'ARN HEL' });
		const inIpv6 = E('input', { 'type': 'checkbox' });
		const inAwg = E('input', { 'type': 'checkbox', 'checked': st.awg_installed ? '' : null, 'disabled': st.awg_installed ? null : '' });
		const inMask = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'quic' }, 'QUIC'),
			E('option', { 'value': 'dns' }, 'DNS'),
			E('option', { 'value': 'stun' }, 'STUN')
		]);
		const maskRow = row(_('Imitation packet (I1)'), inMask, _('First packet sent before handshake (QUIC is recommended).'));
		const toggleMask = function() { maskRow.style.display = inAwg.checked ? '' : 'none'; };
		inAwg.addEventListener('change', toggleMask);
		toggleMask();

		const bReg = E('button', { 'class': 'btn cbi-button-add', 'click': function() {
			const n = inName.value.trim();
			if (!/^[a-z][a-z0-9_]{0,11}$/.test(n)) {
				msgBox.replaceChildren(E('span', { 'class': 'wg-bad' }, _('Name must start with a letter and contain only a-z, 0-9, _ (max 12 chars).')));
				return;
			}
			msgBox.replaceChildren(E('em', {}, _('Registering at Cloudflare…')));
			busy(bReg, true);
			return callReg(n, inAwg.checked, inAwg.checked ? inMask.value : '', inColo.value.trim(), inZone.value, inVia.value, inIpv6.checked)
				.then(function(r) {
					if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router'));
					inName.value = '';
					msgBox.replaceChildren(E('span', { 'class': 'wg-ok' }, _('WARP interface %s created (address %s, endpoint %s).').format(r.name, r.address, r.endpoint)));
					return refresh();
				})
				.catch(function(e) { msgBox.replaceChildren(E('span', { 'class': 'wg-bad' }, e.message)); })
				.finally(function() { busy(bReg, false); });
		} }, _('Create WARP interface'));

		const bLogs = E('button', { 'class': 'btn', 'click': function() { self.openLogs(); } }, _('Logs'));

		return E('div', { 'class': 'cbi-map' }, [
			E('div', { 'class': 'wg-head-bar' }, [
				E('h2', {}, 'WARP Agent'),
				bLogs
			]),
			E('div', { 'class': 'cbi-map-descr' }, _('Creates Cloudflare WARP WireGuard/AmneziaWG interfaces on OpenWrt and monitors their Cloudflare node (colo), switching automatically from the endpoint pool if the node changes.')),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('WARP interfaces')),
				E('div', { 'class': 'cbi-section-node wg-node' }, [ listBox ])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('New WARP interface')),
				E('div', { 'class': 'cbi-section-node wg-node' }, [
					row(_('Interface name'), inName, _('Lowercase letters, digits, underscore (e.g. warp0).')),
					row(_('Firewall zone'), inZone, _('Zone to assign the new interface to (default: lan).')),
					row(_('Register via (optional)'), inVia, _('Existing active interface to send the Cloudflare registration request through (use if your ISP blocks api.cloudflareclient.com).')),
					row(_('Target points (optional)'), inColo, _('3-letter IATA codes separated by space, e.g. ARN or ARN HEL. Leave empty for any non-excluded point.')),
					row(_('Enable IPv6'), inIpv6, _('Assign Cloudflare IPv6 /128 address and ::/0 allowed_ips to the interface.')),
					row(_('AmneziaWG masking'), inAwg, st.awg_installed ? _('Mask handshake with AmneziaWG (recommended if plain WireGuard is blocked).') : _('Install kmod-amneziawg and amneziawg-tools to enable masking.')),
					maskRow,
					E('div', { 'class': 'wg-actions' }, [ bReg ]),
					msgBox
				])
			]),
			addSec
		]);
	}
});
