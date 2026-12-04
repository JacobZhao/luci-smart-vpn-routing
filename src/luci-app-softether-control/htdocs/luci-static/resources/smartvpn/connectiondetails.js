'use strict';
'require baseclass';
'require rpc';
'require ui';
'require poll';

var read = rpc.declare({
	object: 'luci.softether-control',
	method: 'client_diagnostics',
	params: ['id'],
	expect: { '': {} },
	reject: true,
	nobatch: true
});
var dismiss;
function when(seconds) {
	return seconds == null ? '' : new Date(seconds * 1000).toLocaleString();
}
function endpoint(s) {
	var host = s.server || '';
	if (host.indexOf(':') >= 0) host = '[' + host + ']';
	return host ? host + ':' + s.port + ' · ' + String(s.transport).toUpperCase().replace('-CLIENT', '') : '—';
}
function line(item) {
	return [when(item.time), _(item.message), item.detail].filter(Boolean).join('  ');
}
function logBox(label) {
	return E('pre', {
		'aria-label': label,
		tabindex: '0',
		style: 'white-space:pre-wrap;overflow-wrap:anywhere;max-height:16em;overflow:auto;margin:.4em 0'
	});
}
function show(row, opener) {
	if (dismiss) dismiss(false);
	var facts = E('dl', {
		style: 'display:grid;grid-template-columns:max-content minmax(0,1fr);gap:.35em 1em;margin:.6em 0'
	});
	var problem = E('div', { class: 'alert-message warning' }),
		readError = E('p', { role: 'alert' });
	var events = logBox(_('Recent connection events')),
		routes = logBox(_('Tunnel IPv4 routes'));
	var updated = E('small', { 'aria-live': 'polite' }),
		filter = E('code'),
		filterLine = E('p', {}, [_('Router log command'), ' ', filter]);
	var body = E('div', { class: 'smartvpn-connection-details' }, [
		readError,
		problem,
		facts,
		E('details', {}, [E('summary', {}, _('Tunnel IPv4 routes')), routes]),
		E('h5', {}, _('Recent connection events')),
		events,
		filterLine,
		updated
	]);
	var refreshButton = E(
		'button',
		{ type: 'button', class: 'btn cbi-button cbi-button-action', click: refresh },
		_('Refresh now')
	);
	var closeButton = E(
		'button',
		{
			type: 'button',
			class: 'btn cbi-button cbi-button-neutral',
			click: function () {
				close(true);
			}
		},
		_('Close')
	);
	var alive = true,
		loading = false;
	problem.hidden = readError.hidden = filterLine.hidden = true;
	updated.textContent = _('Reading connection details…');
	function visible() {
		return body.isConnected && document.body.classList.contains('modal-overlay-active');
	}
	function close(hide) {
		if (!alive) return;
		alive = false;
		poll.remove(refresh);
		window.removeEventListener('pagehide', leave);
		window.removeEventListener('hashchange', leave);
		if (dismiss === close) dismiss = null;
		if (hide && visible()) {
			ui.hideModal();
			var button = document.getElementById(opener.id);
			if (button) button.focus();
		}
	}
	function leave() {
		close(true);
	}
	function render(s) {
		var rows = [
			[_('Connection stage'), _(s.stage)],
			[_('Configured endpoint'), endpoint(s)]
		];
		if (s.process) rows.push([s.protocol === 'OpenVPN' ? _('OpenVPN process') : _('Client process'), _(s.process) + (s.pid ? ' · PID ' + s.pid : '')]);
		if ('ipsec' in s)
			rows.push([
				_('IPsec transport association'),
				s.ipsec == null ? _('Unavailable') : s.ipsec ? _('Installed') : _('Absent')
			]);
		rows.push(
			[_('Tunnel interface'), s.device],
			[_('Tunnel IPv4 address'), s.addresses || _('No tunnel address.')]
		);
		if (s.table != null)
			rows.push([
				_('Policy routing table'),
				String(s.table) + ' · ' + (s.installed ? _('Installed') : _('Installing'))
			]);
		facts.replaceChildren();
		rows.forEach(function (pair) {
			facts.appendChild(E('dt', {}, pair[0]));
			facts.appendChild(E('dd', { style: 'margin:0;overflow-wrap:anywhere' }, pair[1]));
		});
		problem.hidden = !s.issue;
		if (s.issue)
			problem.replaceChildren(
				E('strong', {}, _('Last recorded error')),
				E('div', {}, line(s.issue)),
				E('div', {}, _(s.issue.hint))
			);
		var joined = [
			s.routes,
			s.table_routes ? _('Policy routing table') + ' ' + s.table + '\n' + s.table_routes : ''
		]
			.filter(Boolean)
			.join('\n');
		routes.textContent = joined || _('No tunnel routes.');
		var end = events.scrollTop + events.clientHeight >= events.scrollHeight - 8;
		var text =
			s.events.map(line).join('\n') ||
			(s.log_available
				? _('No connection events retained for this client.')
				: _('The router log is unavailable.'));
		if (events.textContent !== text) {
			events.textContent = text;
			if (end) events.scrollTop = events.scrollHeight;
		}
		filterLine.hidden = !s.instance;
		if (s.instance) filter.textContent = 'logread -e ' + s.instance;
		updated.textContent = _('Updated at %s').format(new Date().toLocaleTimeString());
		readError.hidden = true;
	}
	async function refresh() {
		if (!alive || !visible()) {
			close(false);
			return;
		}
		if (loading) return;
		loading = true;
		refreshButton.disabled = true;
		try {
			var reply = await read(row.id);
			if (!alive || !visible()) return;
			if (!reply || !reply.ok) throw Error((reply && reply.error) || _('Could not read connection details.'));
			render(reply);
		} catch (e) {
			if (alive && visible()) {
				readError.textContent = e.message || _('Could not read connection details.');
				readError.hidden = false;
				if (!facts.childElementCount) updated.textContent = '';
			}
		} finally {
			loading = false;
			if (alive) refreshButton.disabled = false;
		}
	}
	ui.showModal(_('Connection details') + ' · ' + row.name, [
		body,
		E('div', { class: 'right', style: 'display:flex;justify-content:flex-end;gap:.5rem' }, [
			refreshButton,
			closeButton
		])
	]);
	dismiss = close;
	window.addEventListener('pagehide', leave);
	window.addEventListener('hashchange', leave);
	poll.add(refresh, 5);
	refresh();
}
return baseclass.extend({
	statusButton: function (row, label) {
		var help = _('Connection details for %s').format(row.name);
		return E(
			'button',
			{
				id: 'smartvpn-status-' + row.id,
				type: 'button',
				class: 'cbi-button cbi-button-neutral',
				'aria-label': help + ' · ' + label,
				'aria-haspopup': 'dialog',
				title: help,
				click: function (e) {
					show(row, e.currentTarget);
				}
			},
			label
		);
	}
});
