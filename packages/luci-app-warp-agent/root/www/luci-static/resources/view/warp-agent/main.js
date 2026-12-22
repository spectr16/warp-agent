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
const callReg      = rpc.declare({ object: 'warp-agent', method: 'register',   params: [ 'name', 'awg', 'mask', 'i1', 'colo', 'zone', 'via', 'ipv6', 'api' ] });
const CPS_RE = /^(<(b 0x([0-9a-fA-F]{2})+|r [1-9][0-9]{0,3}|rc [1-9][0-9]{0,3}|rd [1-9][0-9]{0,3}|c|t)>)+$/;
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
				sysPre.textContent = (r && r.syslog) ? r.syslog : _('(empty)');
				if (r && r.verbose_log) {
					verbWrap.replaceChildren(
						E('h4', {}, _('Verbose scan log')),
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
		ui.showModal(_('Logs'), [
			E('label', { 'style': 'display:flex;align-items:center;gap:.4rem;margin-bottom:.5rem' }, [
				verbChk, _('Verbose scan log')
			]),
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
		uci.unload('warp-agent');
		return uci.load('warp-agent').then(function() {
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
					.then(function() { ui.hideModal(); return onSaved ? onSaved() : null; })
					.catch(function(e) { err.replaceChildren(e.message || String(e)); })
					.finally(function() { busy(bSave, false); });
			} }, _('Save'));
			ui.showModal(_('Settings — %s').format(x.label || x.name), [
				E('div', {}, wf.nodes),
				err,
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
					bSave
				])
			]);
		});
	},

	openAddModal: function(st, onDone) {
		const un = (st && st.unmanaged) || [];
		const msg = E('div', {});
		let mode = 'new';

		// New WARP fields
		const inName = E('input', { 'class': 'cbi-input-text', 'placeholder': 'warp0', 'maxlength': 12 });
		const defZone = (st && st.default_zone) || 'lan';
		const rawZones = (st && Array.isArray(st.zones) && st.zones.length) ? st.zones : [ 'lan', 'wan' ];
		const zoneOpts = rawZones.map(function(z) {
			return E('option', { 'value': z, 'selected': z == defZone ? '' : null }, z);
		});
		if (rawZones.indexOf('warp') < 0)
			zoneOpts.push(E('option', { 'value': 'warp' }, _('warp (new)')));
		zoneOpts.push(E('option', { 'value': 'none' }, _('None')));
		const inZone = E('select', { 'class': 'cbi-input-select' }, zoneOpts);

		const viaOpts = [ E('option', { 'value': '' }, _('Direct (auto)')) ];
		((st && st.via_ifaces) || []).forEach(function(v) {
			viaOpts.push(E('option', { 'value': v.dev }, v.label || v.dev));
		});
		const inVia = E('select', { 'class': 'cbi-input-select' }, viaOpts);
		const inApi = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '' }, _('Cloudflare (direct)')),
			E('option', { 'value': 'https://edge-client-api.vercel.app' }, _('Mirror: edge-client-api.vercel.app')),
		]);
		const inColo = E('input', { 'class': 'cbi-input-text', 'placeholder': 'ARN HEL' });
		const inIpv6 = E('input', { 'type': 'checkbox' });
		const inAwg = E('input', { 'type': 'checkbox', 'checked': st && st.awg_installed ? '' : null, 'disabled': st && st.awg_installed ? null : '' });
		const inMask = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'quic' }, 'QUIC'),
			E('option', { 'value': 'dtls' }, 'DTLS 1.2'),
			E('option', { 'value': 'dns' }, 'DNS'),
			E('option', { 'value': 'stun' }, 'STUN'),
			E('option', { 'value': 'sip' }, 'SIP'),
			E('option', { 'value': 'custom' }, _('Custom'))
		]);
		const inCustomI1 = E('input', { 'class': 'cbi-input-text', 'placeholder': '<b 0x...><r 16>' });
		const maskRow = row(_('I1 packet'), inMask);
		const customI1Row = row(_('Custom I1'), inCustomI1, _('CPS tags: <b 0x..> <r N> <rc N> <rd N> <c> <t>'));
		const toggleMask = function() {
			maskRow.style.display = inAwg.checked ? '' : 'none';
			customI1Row.style.display = (inAwg.checked && inMask.value == 'custom') ? '' : 'none';
		};
		inAwg.addEventListener('change', toggleMask);
		inMask.addEventListener('change', toggleMask);
		toggleMask();

		const newPane = E('div', {}, [
			row(_('Name'), inName, _('a-z, 0-9, _ (max 12)')),
			row(_('Firewall zone'), inZone),
			row(_('Register via'), inVia, _('Interface for API request if blocked.')),
			row(_('Registration API'), inApi, _('Use the mirror if the official API is unreachable.')),
			row(_('Target points'), inColo, _('IATA codes, optional.')),
			row(_('IPv6'), inIpv6),
			row(_('AmneziaWG'), inAwg, st && st.awg_installed ? null : _('Install kmod-amneziawg & amneziawg-tools.')),
			maskRow,
			customI1Row
		]);

		// Existing interface fields
		const selEx = E('select', { 'class': 'cbi-input-select' }, un.map(function(u) {
			return E('option', { 'value': u.name }, u.name + ' (' + u.proto + ')');
		}));
		const exColo = E('input', { 'class': 'cbi-input-text', 'placeholder': 'ARN HEL' });
		const exPane = E('div', { 'style': 'display:none' }, [
			row(_('Interface'), selEx),
			row(_('Target points'), exColo, _('IATA codes, optional.'))
		]);

		const bSubmit = E('button', { 'class': 'btn cbi-button-positive', 'click': function() {
			msg.replaceChildren();
			if (mode == 'new') {
				const n = inName.value.trim();
				if (!/^[a-z][a-z0-9_]{0,11}$/.test(n)) {
					msg.replaceChildren(E('span', { 'class': 'wg-bad' }, _('Invalid name (a-z, 0-9, _, max 12).')));
					return;
				}
				const ci1 = inCustomI1.value.trim();
				if (inAwg.checked && inMask.value == 'custom' && (!ci1 || !CPS_RE.test(ci1))) {
					msg.replaceChildren(E('span', { 'class': 'wg-bad' }, _('Invalid Custom I1 CPS syntax.')));
					return;
				}
				msg.replaceChildren(E('em', {}, _('Registering…')));
				busy(bSubmit, true);
				return callReg(n, inAwg.checked, inAwg.checked ? inMask.value : '', (inAwg.checked && inMask.value == 'custom') ? ci1 : '', inColo.value.trim(), inZone.value, inVia.value, inIpv6.checked, inApi.value)
					.then(function(r) {
						if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router'));
						ui.hideModal();
						if (onDone) return onDone();
					})
					.catch(function(e) { msg.replaceChildren(E('span', { 'class': 'wg-bad' }, e.message)); })
					.finally(function() { busy(bSubmit, false); });
			} else {
				busy(bSubmit, true);
				return callAdd(selEx.value, exColo.value.trim())
					.then(function(r) {
						if (!r || r.error) throw new Error((r && r.error) || _('No answer from the router'));
						ui.hideModal();
						if (onDone) return onDone();
					})
					.catch(function(e) { msg.replaceChildren(E('span', { 'class': 'wg-bad' }, e.message)); })
					.finally(function() { busy(bSubmit, false); });
			}
		} }, _('Create'));

		const content = [];
		if (un.length) {
			const bTabNew = E('button', { 'class': 'btn cbi-button-action' }, _('New WARP'));
			const bTabEx  = E('button', { 'class': 'btn' }, _('Existing'));
			const setMode = function(m) {
				mode = m;
				msg.replaceChildren();
				newPane.style.display = m == 'new' ? '' : 'none';
				exPane.style.display  = m == 'existing' ? '' : 'none';
				bTabNew.classList.toggle('cbi-button-action', m == 'new');
				bTabEx.classList.toggle('cbi-button-action', m == 'existing');
				bSubmit.textContent = m == 'new' ? _('Create') : _('Add');
			};
			bTabNew.addEventListener('click', function() { setMode('new'); });
			bTabEx.addEventListener('click', function() { setMode('existing'); });
			content.push(E('div', { 'class': 'wg-tabs' }, [ bTabNew, bTabEx ]));
		}
		content.push(newPane);
		if (un.length) content.push(exPane);
		content.push(msg);
		content.push(E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
			bSubmit
		]));

		ui.showModal(_('Add WARP interface'), content);
	},

	renderCard: function(x, refresh) {
		const self = this;
		const badge = !x.enabled
			? E('span', { 'class': 'wg-badge off' }, _('disabled'))
			: (x.up ? E('span', { 'class': 'wg-badge ok' }, 'UP') : E('span', { 'class': 'wg-badge bad' }, 'DOWN'));

		const bPool = E('button', { 'class': 'btn cbi-button-action', 'click': function() {
			warpui.poolDialog(x, refresh);
		} }, _('Pool'));

		const bCheck = E('button', { 'class': 'btn', 'click': function() {
			busy(bCheck, true);
			return callCheck(x.name)
				.then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					return refresh();
				})
				.finally(function() { busy(bCheck, false); });
		} }, _('Check'));

		const bEdit = E('button', { 'class': 'btn', 'click': function() {
			self.openSettings(x, refresh);
		} }, _('Settings'));

		const bDetach = E('button', { 'class': 'btn', 'click': function() {
			if (!confirm(_('Stop monitoring «%s»? Interface will be kept.').format(x.name))) return;
			busy(bDetach, true);
			return callDetach(x.name)
				.then(function(r) {
					if (r && r.error) ui.addNotification(null, E('p', r.error), 'danger');
					return refresh();
				})
				.finally(function() { busy(bDetach, false); });
		} }, _('Detach'));

		const bDel = E('button', { 'class': 'btn cbi-button-negative', 'click': function() {
			if (!confirm(_('Delete «%s» and deregister at Cloudflare?').format(x.name))) return;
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
				E('div', {}, (x.endpoint || '—') + (x.address ? ' · ' + x.address : '')),
				warpui.summary(x),
				x.handshake ? E('div', { 'class': 'wg-muted' }, _('Handshake: %s').format(warpui.ago(x.handshake))) : ''
			]),
			E('div', { 'class': 'wg-actions' }, btns)
		]);
	},

	render: function(data) {
		const self = this;
		let lastState = data[0] || {};
		const listBox = E('div', { 'class': 'wg-cards' });

		const openAdd = function() {
			return L.resolveDefault(callStatus(), lastState).then(function(s) {
				lastState = s || lastState;
				self.openAddModal(lastState, refresh);
			});
		};

		const drawList = function(state) {
			lastState = state || lastState;
			const tunnels = (state && state.tunnels) || [];
			if (!tunnels.length) {
				listBox.replaceChildren(
					E('button', { 'class': 'wg-empty-add', 'type': 'button', 'click': openAdd }, [
						E('span', { 'class': 'wg-empty-plus' }, '+'),
						E('span', { 'class': 'wg-empty-label' }, _('Add WARP interface'))
					])
				);
			} else {
				const nodes = tunnels.map(function(x) {
					return self.renderCard(x, refresh);
				});
				nodes.push(
					E('button', { 'class': 'wg-add-more', 'type': 'button', 'click': openAdd }, [
						E('span', {}, '+'),
						E('span', {}, _('Add interface'))
					])
				);
				listBox.replaceChildren.apply(listBox, nodes);
			}
		};

		// the version of the running daemon, filled in as soon as it answers
		const verBox = E('span', { 'class': 'wg-muted' });
		const showVersion = function(s) { if (s && s.version) verBox.textContent = ' v' + s.version; };
		showVersion(lastState);

		const refresh = function() {
			uci.unload('warp-agent');
			return Promise.all([
				L.resolveDefault(callStatus(), {}),
				uci.load('warp-agent')
			]).then(function(res) {
				showVersion(res[0]);
				drawList(res[0]);
			});
		};

		drawList(lastState);

		poll.add(function() {
			return L.resolveDefault(callStatus(), null).then(function(s) {
				showVersion(s);
				if (s) drawList(s);
			});
		}, 10);

		const bLogs = E('button', { 'class': 'btn', 'click': function() { self.openLogs(); } }, _('Logs'));

		return E('div', { 'class': 'cbi-map' }, [
			E('div', { 'class': 'wg-head-bar' }, [
				E('h2', {}, [ 'WARP Agent', verBox ]),
				bLogs
			]),
			E('div', { 'class': 'cbi-section wg-section' }, [ listBox ])
		]);
	}
});
