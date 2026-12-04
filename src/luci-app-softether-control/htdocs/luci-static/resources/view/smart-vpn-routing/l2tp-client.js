'use strict';
'require smartvpn.clientview as clientView';
'require rpc';

function method(name, params) {
	return rpc.declare({
		object: 'luci.softether-control',
		method: name,
		params: params || [],
		expect: { '': {} },
		reject: true,
		nobatch: true
	});
}
var getClient = method('l2tp_get', ['id']);
var listClients = method('l2tp_clients');
var saveClient = method('l2tp_profile_save', ['id', 'revision', 'profile', 'apply']);
var enableClients = method('l2tp_enable', ['changes', 'apply']);
var action = method('l2tp_action', ['id', 'action', 'revision']);
return clientView.create(
	{
		'smartvpn.clientlist': '4f4b38cc978ced9a',
		'smartvpn.connectiondetails': 'dbd8ff1de2a2a5e6',
		'smartvpn.policy': '875d2b3b100a25b9'
	},
	function (clientList, connectionDetails, policyUI) {
		function fresh() {
			return { name: '', enabled: true, server: '', remote_id: '', zone: 'auto', has_credentials: false };
		}

		return Object.assign(
			clientList.page({
				statusButton: connectionDetails.statusButton,
				title: _('L2TP/IPsec Client'),
				deleteQuestion: _('Delete the L2TP/IPsec client “%s”?'),
				list: listClients,
				get: getClient,
				enable: enableClients,
				action: action,
				fresh: fresh,
				idPattern: /^(l2tp|l2p[0-9a-f]{8})$/
			}),
			{
				edit: function (id, profile, revision, status) {
					this.editor = { id: id, revision: revision };
					var self = this,
						inputs = (this.inputs = {}),
						items = [],
						locked = this.readonly;
					function input(key, label, type, max, value, hint) {
						var attrs = {
							id: 'l2tp-' + key,
							type: type,
							disabled: locked || null,
							class: type === 'checkbox' ? 'cbi-input-checkbox' : 'cbi-input-text',
							autocomplete: type === 'password' ? 'new-password' : 'off',
							spellcheck: 'false'
						};
						if (max) attrs.maxlength = max;
						var el = (inputs[key] = E('input', attrs));
						if (type === 'checkbox') el.checked = value;
						else el.value = value || '';
						items.push(clientList.field(label, el.id, el, hint));
						return el;
					}
					input('enabled', _('Enable'), 'checkbox', 0, profile.enabled, _('Available for manual start.'));
					input('name', _('Client name'), 'text', 64, profile.name);
					input('server', _('Server IP / hostname'), 'text', 253, profile.server);
					input(
						'remote_id',
						_('Remote IKE identity'),
						'text',
						254,
						profile.remote_id,
						_('Optional. Defaults to the server IP. Use @name for a DNS identity.')
					);
					var zone = input(
						'zone',
						_('Firewall zone'),
						'text',
						31,
						profile.zone === 'auto' ? '' : profile.zone,
						_('Automatic uses the VPN firewall zone. Enter a zone name to select another.')
					);
					zone.placeholder = _('Automatic');
					input(
						'username',
						_('PPP username'),
						'text',
						127,
						'',
						profile.has_credentials ? _('Saved credentials. Leave blank to keep them for this server.') : ''
					);
					input('password', _('PPP password'), 'password', 255, '');
					input(
						'psk',
						_('IPsec pre-shared key'),
						'password',
						255,
						'',
						profile.has_credentials
							? _(
									'Re-enter the account, password and pre-shared key when changing the server or IKE identity.'
								)
							: ''
					);
					var details = E('div');
					function showStatus(s) {
						if (!s) return;
						details.replaceChildren(
							E('p', {}, s.phase),
							E('dl', {}, [
								E('dt', {}, _('IPsec transport association')),
								E('dd', {}, s.ipsec == null ? _('Unavailable') : s.ipsec ? _('Installed') : _('Absent')),
								E('dt', {}, _('VPN destinations')),
								E('dd', {}, policyUI.destinations(s)),
								E('dt', {}, _('Local devices')),
								E('dd', {}, policyUI.sources(s))
							]),
							s.policy_status ? E('p', {}, s.policy_status) : '',
							E('h4', {}, _('PPP address')),
							E('pre', {}, s.addresses || _('No PPP address.')),
							E('h4', {}, _('Current PPP routes')),
							E('pre', {}, s.routes || _('No PPP routes.')),
							E('h4', {}, _('Recent session activity')),
							E('pre', {}, s.events || _('No session activity yet.'))
						);
					}
					if (id) {
						showStatus(status);
						items.push(
							E('details', {}, [
								E('summary', {}, _('Connection details')),
								details,
								clientList.button(
									_('Refresh status'),
									'cbi-button-neutral',
									async function () {
										var editor = self.editor;
										try {
											var reply = clientList.ok(await getClient(id));
											if (editor === self.editor) showStatus(reply.status);
										} catch (e) {
											if (editor === self.editor) self.error(e.message);
										}
									},
									false
								),
								' ',
								E(
									'a',
									{ href: L.url('admin', 'services', 'softether-control', 'routing') },
									_('Edit routing table')
								)
							])
						);
					}
					this.host.replaceChildren(
						E('h2', {}, id ? _('Edit L2TP/IPsec client') : _('Add L2TP/IPsec client')),
						E('div', { class: 'cbi-section cbi-section-node' }, items),
						clientList.actionBar(
							[
								clientList.button(
									_('Save & Apply'),
									'cbi-button-apply',
									this.submit.bind(this, true),
									locked
								),
								' ',
								clientList.button(_('Save'), 'cbi-button-save', this.submit.bind(this, false), locked),
								' ',
								clientList.button(_('Reset'), 'cbi-button-reset', this.navigate.bind(this), locked)
							],
							clientList.button(
								_('Back to overview'),
								'cbi-button-neutral',
								function () {
									self.go('');
								},
								false
							)
						)
					);
				},
				submit: async function (apply) {
					await this.work(
						async function () {
							var f = this.inputs,
								edit = this.editor,
								data = { enabled: f.enabled.checked };
							['name', 'server', 'remote_id', 'zone', 'username', 'password', 'psk'].forEach(function (k) {
								data[k] = f[k].value;
							});
							clientList.ok(await saveClient(edit.id, edit.revision, data, apply));
							['username', 'password', 'psk'].forEach(function (k) {
								f[k].value = '';
							});
							this.clients = clientList.ok(await listClients()).clients;
							this.queued.delete(edit.id);
							this.editor = null;
							this.go('');
							clientList.notify(_('L2TP/IPsec client saved.'));
						}.bind(this)
					);
				}
			}
		);
	}
);
