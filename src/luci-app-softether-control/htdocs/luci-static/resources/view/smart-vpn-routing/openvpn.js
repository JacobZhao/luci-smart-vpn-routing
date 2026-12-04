'use strict';
'require view';
'require smartvpn.policy as policyUI';
'require rpc';
'require ui';
'require poll';

function method(name, params) {
	return rpc.declare({ object: 'luci.softether-control', method: name,
		params: params || [], expect: { '': {} }, reject: true, nobatch: true });
}
var callStatus = method('status');
var callSetup = method('setup');
var callConnect = method('connect');
var callDisconnect = method('disconnect');
var callReplaceCA = method('replace_ca', [ 'pem' ]);

function text(tag, value, attrs) {
	var node = E(tag, attrs || {});
	node.textContent = value == null ? '' : String(value);
	return node;
}

// Extract locally: the surrounding profile, client certificate and key are never sent.
function extractCA(value) {
	var input = String(value || '').replace(/\r\n?/g, '\n').trim();
	if (!input) throw new Error(_('Paste a PEM CA certificate or select a certificate file.'));
	var opens = input.match(/<ca\s*>/gi) || [];
	var closes = input.match(/<\/ca\s*>/gi) || [];
	if (opens.length || closes.length) {
		if (opens.length !== 1 || closes.length !== 1)
			throw new Error(_('The OpenVPN profile must contain exactly one inline <ca> block.'));
		var inline = input.match(/<ca\s*>([\s\S]*?)<\/ca\s*>/i);
		if (!inline) throw new Error(_('The inline <ca> block is incomplete.'));
		input = inline[1].trim();
	}
	var pattern = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
	var blocks = input.match(pattern) || [];
	if (!blocks.length || input.replace(pattern, '').trim())
		throw new Error(_('Only PEM CERTIFICATE blocks are accepted. Profiles need an inline <ca> block.'));
	var pem = blocks.map(function(block) {
		var body = block.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, '');
		if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body))
			throw new Error(_('The certificate contains invalid Base64 data.'));
		try { window.atob(body); }
		catch (e) { throw new Error(_('The certificate contains invalid Base64 data.')); }
		return '-----BEGIN CERTIFICATE-----\n' + body.match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';
	}).join('\n');
	if (pem.length > 65536) throw new Error(_('The CA certificate bundle exceeds 64 KiB.'));
	return { pem: pem, count: blocks.length };
}

return view.extend({
	load: function() {
		// LuCI 24.10 rpc.declare has no per-method timeout; rpc.call uses this value.
		L.env.rpctimeout = Math.max(Number(L.env.rpctimeout) || 20, 45);
		this.readonly = !L.hasViewPermission();
		this.busy = false;
		return callStatus().catch(function(e) { return { ok: false, error: e.message }; });
	},

	buttons: function() {
		var s = this.state || {}, locked = this.readonly || this.busy || !this.healthy;
		var conflict = s.l2tp_active && !s.parallel_allowed;
		this.connect.disabled = locked || !!s.routing_error || conflict || !s.configured || !s.manual_boot || s.registered || s.running || s.tunnel_present || !(s.ca || {}).exists;
		this.disconnect.disabled = locked || !(s.registered || s.running || s.tunnel_present);
		this.setup.disabled = locked || !!s.routing_error || !!conflict;
		this.replace.disabled = locked || s.registered || s.running || s.tunnel_present || !this.pem.value.trim();
		this.pem.disabled = this.readonly || this.busy;
		this.file.disabled = this.readonly || this.busy;
		this.refreshButton.disabled = this.busy;
	},

	update: function(reply) {
		this.healthy = !!reply && reply.ok === true;
		this.error.textContent = this.healthy ? '' : (reply && reply.error || _('Unable to read VPN status.'));
		this.error.style.display = this.healthy ? 'none' : '';
		if (this.healthy) {
			this.state = reply;
			var s = reply, ca = s.ca || {};
			this.headline.textContent = s.running ? (s.tunnel_present ? _('Tunnel active') : _('Starting or reconnecting')) :
				(s.registered ? _('Restart pending or stopping') : (s.tunnel_present ? _('Tunnel present; process not running') : _('Disconnected')));
			this.summary.textContent = s.running && s.tunnel_present ?
				_('The OpenVPN process and tunnel are active. Verify access to a remote host to confirm connectivity.') :
				_('A running process alone does not confirm a working VPN connection.');
			this.boot.textContent = s.manual_boot ? _('Off after reboot; connect manually') : _('Manual startup is not configured');
			this.configuration.textContent = s.l2tp_active && !s.parallel_allowed ? _('Reconnect L2TP/IPsec with a VPN service selected on the Routing tab') : s.configured ? _('Split routing setup complete') : _('Split routing setup required');
			this.device.textContent = (s.device || '—') + (s.pid ? ' · PID ' + s.pid : '');
			this.destinations.textContent = policyUI.destinations(s);
			this.sourceScope.textContent = policyUI.sources(s);
			this.policyInfo.textContent = s.policy_status || '';
			this.geoCredit.hidden = !(s.countries || []).length || (s.all_destinations && (!s.via || s.via.geoip === 'auto'));
			this.addresses.textContent = s.addresses || _('No tunnel address.');
			this.routes.textContent = s.routes || _('No tunnel routes.');
			var end = this.logs.scrollTop + this.logs.clientHeight >= this.logs.scrollHeight - 16;
			if (this.logs.value !== (s.logs || '')) {
				this.logs.value = s.logs || _('No recent instance logs.');
				if (end) this.logs.scrollTop = this.logs.scrollHeight;
			}
			Object.keys(this.caFields).forEach(function(key) {
				this.caFields[key].textContent = ca.exists ? (ca[key] || _('Unavailable')) : _('No CA certificate found');
			}, this);
			this.updated.textContent = _('Updated at %s').format(new Date().toLocaleTimeString());
		}
		else {
			this.headline.textContent = _('Status unavailable');
			this.summary.textContent = _('Displayed values may be stale. Refresh status before taking action.');
		}
		this.buttons();
	},

	refresh: function(force) {
		if (this.refreshing) return this.refreshing;
		if (this.busy && !force) return Promise.resolve();
		this.refreshing = callStatus().then(this.update.bind(this)).catch(function(e) {
			this.update({ ok: false, error: e.message });
		}.bind(this)).finally(function() { this.refreshing = null; }.bind(this));
		return this.refreshing;
	},

	action: function(label, fn, args, success, requireOff) {
		if (this.busy || this.readonly || !this.healthy) return Promise.resolve();
		this.busy = true;
		this.progress.textContent = label;
		this.progress.style.display = '';
		this.output.textContent = '';
		this.buttons();
		var sent = false, confirmed = false;
		return Promise.resolve(this.refreshing).then(function() {
			return requireOff ? callStatus().then(function(s) {
				this.update(s);
				if (!s || s.ok !== true || s.registered || s.running || s.tunnel_present)
					throw new Error(_('The VPN must be fully off before replacing its CA certificate.'));
			}.bind(this)) : null;
		}.bind(this)).then(function() {
			sent = true;
			return fn.apply(null, args || []);
		}).then(function(reply) {
			confirmed = !!reply && typeof reply.ok === 'boolean';
			this.output.textContent = reply && reply.output || '';
			if (!reply || reply.ok !== true) throw new Error(reply && reply.error || _('Invalid backend response.'));
			if (fn === callReplaceCA) this.pem.value = '';
			ui.addNotification(null, text('p', success), 'info');
		}.bind(this)).catch(function(e) {
			var message = e.message || String(e);
			if (sent && !confirmed)
				message += ' ' + _('The outcome is unknown. Check the refreshed status and logs before retrying; no action was retried automatically.');
			ui.addNotification(null, text('p', message), 'error');
		}).finally(function() {
			return this.refresh(true).finally(function() {
				this.busy = false;
				this.progress.style.display = 'none';
				this.buttons();
			}.bind(this));
		}.bind(this));
	},

	confirm: function(title, message, label, run) {
		if (this.busy || this.readonly || !this.healthy) return;
		ui.showModal(title, [ text('p', message), E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
			E('button', { 'class': 'btn cbi-button-action important', 'click': function() {
				ui.hideModal(); run();
			} }, label)
		]) ]);
	},

	configure: function() {
		this.confirm(_('Configure split routing'),
			_('This stops OpenVPN and configures the profile to use the destinations on the Routing tab. You can then connect manually.'),
			_('Configure and disconnect'), function() {
				return this.action(_('Configuring split routing…'), callSetup, [], _('Split routing configured. The VPN is off.'));
			}.bind(this));
	},

	replaceCA: function() {
		if (!this.state || this.state.registered || this.state.running || this.state.tunnel_present) return;
		try {
			var candidate = extractCA(this.pem.value);
			this.pem.value = candidate.pem;
			this.confirm(_('Replace CA certificate'),
				_('Replace this VPN’s trusted CA with the %d certificate(s) shown in the text box? The VPN will remain off.').format(candidate.count),
				_('Replace CA'), function() {
					return this.action(_('Replacing CA certificate…'), callReplaceCA, [ candidate.pem ], _('CA certificate replaced. Review the metadata before connecting.'), true);
				}.bind(this));
		}
		catch (e) { ui.addNotification(null, text('p', e.message), 'error'); }
	},

	importFile: function(ev) {
		var file = ev.target.files && ev.target.files[0];
		if (!file || this.readonly || this.busy) return;
		if (file.size > 1048576) {
			ui.addNotification(null, text('p', _('Select a text certificate or OpenVPN profile smaller than 1 MiB.')), 'error');
			this.file.value = ''; return;
		}
		var reader = new FileReader();
		reader.onload = function() {
			try {
				var ca = extractCA(reader.result);
				this.pem.value = ca.pem;
				this.importNote.textContent = _('Extracted %d CA certificate(s) locally. Review the text, then choose Replace CA.').format(ca.count);
			}
			catch (e) { ui.addNotification(null, text('p', e.message), 'error'); }
			this.file.value = ''; this.buttons();
		}.bind(this);
		reader.onerror = function() {
			ui.addNotification(null, text('p', _('The selected file could not be read.')), 'error');
			this.file.value = '';
		}.bind(this);
		reader.readAsText(file);
	},

	render: function(initial) {
		this.headline = text('h3', _('Loading status…'));
		this.summary = text('p', ''); this.updated = text('small', '');
		this.error = text('p', '', { 'class': 'alert-message warning', 'role': 'alert' });
		this.progress = text('p', '', { 'class': 'spinning', 'role': 'status', 'style': 'display:none' });
		this.configuration = text('span', ''); this.boot = text('span', ''); this.device = text('span', '');
		this.destinations = text('span', ''); this.sourceScope = text('span', ''); this.policyInfo = text('span', '');
		this.geoCredit = E('a', { href:'https://db-ip.com/', target:'_blank', rel:'noopener noreferrer' }, 'IP Geolocation by DB-IP'); this.addresses = text('pre', ''); this.routes = text('pre', ''); this.output = text('pre', '');
		this.logs = E('textarea', { 'rows': 12, 'readonly': true, 'aria-label': _('Recent VPN logs'), 'style': 'width:100%;font-family:monospace;white-space:pre' });
		this.connect = E('button', { 'class': 'cbi-button cbi-button-positive', 'click': function() {
			return this.action(_('Starting VPN…'), callConnect, [], _('Connection requested. Check the status and logs.'));
		}.bind(this) }, _('Connect'));
		this.disconnect = E('button', { 'class': 'cbi-button cbi-button-negative', 'click': function() {
			return this.action(_('Stopping VPN…'), callDisconnect, [], _('VPN stopped.'));
		}.bind(this) }, _('Disconnect'));
		this.setup = E('button', { 'class': 'cbi-button cbi-button-action', 'click': this.configure.bind(this) }, _('Configure split routing'));
		this.refreshButton = E('button', { 'class': 'cbi-button', 'click': function() { return this.refresh(); }.bind(this) }, _('Refresh status'));
		this.pem = E('textarea', { 'rows': 9, 'maxlength': 1048576, 'spellcheck': false, 'aria-label': _('Replacement CA certificate'),
			'placeholder': '-----BEGIN CERTIFICATE-----', 'style': 'width:100%;font-family:monospace', 'input': this.buttons.bind(this) });
		this.file = E('input', { 'id': 'softether-ca-file', 'type': 'file', 'accept': '.pem,.crt,.cer,.ovpn,text/plain', 'change': this.importFile.bind(this) });
		this.importNote = text('p', _('Files are read locally in your browser. For an OpenVPN profile, only its inline <ca> certificate bundle is extracted.'));
		this.replace = E('button', { 'class': 'cbi-button cbi-button-action', 'click': this.replaceCA.bind(this) }, _('Replace CA'));
		this.caFields = {};
		var caRows = [ [ 'subject', _('Subject') ], [ 'issuer', _('Issuer') ], [ 'not_before', _('Valid from') ],
			[ 'not_after', _('Valid until') ], [ 'fingerprint', _('SHA-256 fingerprint') ] ].map(function(item) {
			this.caFields[item[0]] = text('td', '', { 'class': 'td', 'style': 'overflow-wrap:anywhere' });
			return E('tr', { 'class': 'tr' }, [ text('th', item[1], { 'class': 'th', 'scope': 'row' }), this.caFields[item[0]] ]);
		}, this);
		var root = E('div', {}, [ text('h2', _('OpenVPN')),
			this.readonly ? text('p', _('Read-only access. Connection and certificate controls are disabled.'), { 'class': 'alert-message notice' }) : '',
			this.error, E('div', { 'class': 'cbi-section' }, [ this.headline, this.summary,
				E('p', {}, [ this.configuration, ' · ', this.boot ]), E('p', {}, [ this.device ]),
				E('p', {}, [ this.connect, ' ', this.disconnect, ' ', this.setup, ' ', this.refreshButton ]), this.progress, this.updated ]),
			E('div', { 'class': 'cbi-section' }, [ text('h3', _('Routing')),
				E('p', {}, [ text('strong', _('VPN destinations')), ' · ', this.destinations ]),
				E('p', {}, [ text('strong', _('Local devices')), ' · ', this.sourceScope ]), this.policyInfo, ' ', this.geoCredit,
				E('p', {}, [ E('a', { href: L.url('admin', 'services', 'softether-control', 'routing') }, _('Edit routing table')) ]),
				text('h4', _('Tunnel addresses')), this.addresses, text('h4', _('Current tunnel routes')), this.routes ]),
			E('div', { 'class': 'cbi-section' }, [ text('h3', _('CA certificate')),
				text('p', _('Metadata below describes the first certificate if the installed CA is a bundle.')),
				E('table', { 'class': 'table' }, caRows), text('p', _('Disconnect the VPN before replacing its CA. PEM bundles up to 64 KiB are accepted.')),
				E('label', { 'for': 'softether-ca-file' }, _('Import certificate or OpenVPN profile')), ' ', this.file, this.importNote, this.pem,
				E('p', {}, [ this.replace ]) ]),
			E('div', { 'class': 'cbi-section' }, [ text('h3', _('Recent instance logs')), this.logs,
				text('h4', _('Last action output')), this.output ]) ]);
		this.update(initial);
		var refresh = this.refresh.bind(this, false);
		poll.add(refresh, 5);
		window.addEventListener('pagehide', function() { poll.remove(refresh); }, { once: true });
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
