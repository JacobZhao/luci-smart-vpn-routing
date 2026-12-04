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
var listClients = method('ovpn_clients'),
	getClient = method('ovpn_get', ['id']),
	importProfile = method('ovpn_import', ['name', 'content']),
	saveProfile = method('ovpn_save', ['id', 'revision', 'profile', 'content', 'apply']),
	enableClients = method('ovpn_enable', ['changes', 'apply']),
	run = method('ovpn_action', ['id', 'action', 'revision']);
return clientView.create(
	{ 'smartvpn.clientlist': '958d9cf63ff6d56f', 'smartvpn.connectiondetails': '9e1049522d437d71' },
	function (clientList, connectionDetails) {
		var baseURL = function (page) {
			return L.url('admin', 'services', 'softether-control', page);
		};
		var ok = clientList.ok,
			btn = clientList.button,
			field = clientList.field,
			actionBar = clientList.actionBar,
			notify = clientList.notify;
		function fresh() {
			return {
				name: '',
				enabled: true,
				server: '',
				port: 1194,
				proto: 'tcp-client',
				device: 'tun',
				lzo: 'off',
				allow_server: false,
				auth: 'none',
				proxy: 'none',
				proxy_host: '',
				proxy_port: 8080,
				tls: 'none',
				direction: '',
				routes: [],
				remotes: [],
				present: [],
				ca: '',
				cert: '',
				'extra-certs': '',
				extra: 'nobind\npersist-key\npersist-tun\nauth-nocache\nremote-cert-tls server\nverb 3'
			};
		}
		function opt(v, label) {
			return E('option', { value: v }, label);
		}
		function selection(items, value) {
			var el = E(
				'select',
				{ class: 'cbi-input-select' },
				items.map(function (o) {
					return opt(o[0], o[1]);
				})
			);
			el.value = value;
			return el;
		}
		function nameFromFile(file) {
			return (file.name.replace(/\.ovpn$/i, '').trim() || _('Imported client')).slice(0, 64);
		}
		return Object.assign(
			clientList.page({
				statusButton: connectionDetails.statusButton,
				list: listClients,
				get: getClient,
				enable: enableClients,
				action: run,
				fresh: fresh,
				title: _('OpenVPN Client'),
				deleteQuestion: _('Delete the OpenVPN client “%s”?'),
				idPattern: /^(openvpn|svp[0-9a-f]{8})$/,
				footer: function (clients) {
					return clients.some(function (r) {
						return r.id === 'openvpn';
					})
						? E(
								'p',
								{},
								E(
									'a',
									{ href: baseURL('openvpn') + '/diagnostics' },
									_('Migrated client diagnostics and split routing setup')
								)
							)
						: '';
				}
			}),
			{
				pickImport: function () {
					var input = E('input', { type: 'file', accept: '.ovpn,application/x-openvpn-profile,text/plain' });
					input.addEventListener(
						'change',
						function () {
							if (input.files[0]) this.importFile(input.files[0]);
						}.bind(this)
					);
					input.click();
				},
				importFile: async function (file) {
					await this.work(
						async function () {
							if (file.size > 131072) throw Error(_('Choose an .ovpn file of 128 KiB or less.'));
							var text = await file.text(),
								name = nameFromFile(file),
								reply = ok(await importProfile(name, text));
							var key = this.editor ? this.editor.id : '',
								rev = this.editor ? this.editor.revision : '';
							if (!this.editor) {
								window.history.replaceState(null, '', '#add');
								++this.epoch;
							}
							this.edit(key, reply.profile, rev);
							this.content = text;
							var notes = [_('Imported settings are ready to review.')].concat(reply.notes || []);
							if (reply.needed.length)
								notes.push(_('Supply external credentials') + ' · ' + reply.needed.join(', '));
							this.importNotice.textContent = notes.join(' ');
						}.bind(this)
					);
				},
				edit: function (id, profile, rev) {
					var p = Object.assign(fresh(), profile),
						self = this,
						locked = this.readonly;
					this.editor = { id: id, revision: rev, profile: p };
					this.content = '';
					this.fields = {};
					this.secretFields = {};
					var fields = this.fields,
						items = [];
					function add(key, label, el, hint) {
						el.id = 'svp-' + key;
						if (locked) el.disabled = true;
						fields[key] = el;
						var block = field(label, el.id, el, hint);
						items.push(block);
						return block;
					}
					function input(key, label, kind, val, hint) {
						var el = E('input', {
							class: 'cbi-input-text',
							type: kind,
							autocomplete: kind === 'password' ? 'new-password' : 'off'
						});
						el.value = val == null ? '' : val;
						return add(key, label, el, hint);
					}
					function check(key, label, v, hint) {
						var e = E('input', { type: 'checkbox', class: 'cbi-input-checkbox' });
						e.checked = v;
						return add(key, label, e, hint);
					}
					function select(key, label, options, val) {
						return add(key, label, selection(options, val));
					}
					function area(key, label, val, rows, hint) {
						var el = E('textarea', {
							class: 'cbi-input-textarea',
							rows: rows,
							spellcheck: false,
							style: 'max-width:100%;width:31em;font-family:monospace'
						});
						el.value = val || '';
						return add(key, label, el, hint);
					}
					function secret(k, label, multiline) {
						var hint = p.present.includes(k) ? _('Saved. Leave blank to keep it.') : '';
						var block = multiline ? area(k, label, '', 5, hint) : input(k, label, 'password', '', hint);
						self.secretFields[k] = fields[k];
						return block;
					}
					this.importNotice = E('span', { class: 'cbi-value-description', 'aria-live': 'polite' });
					var file = E('input', {
						type: 'file',
						accept: '.ovpn,application/x-openvpn-profile,text/plain',
						disabled: locked || null,
						change: function (ev) {
							var f = ev.target.files[0];
							if (f) self.importFile(f);
						}
					});
					items.push(field(_('Import .ovpn file'), 'svp-import', E('div', {}, [file, this.importNotice])));
					file.id = 'svp-import';
					check('enabled', _('Enable'), p.enabled, _('Available for manual start.'));
					input('name', _('Client name'), 'text', p.name);
					input('server', _('Server IP / hostname'), 'text', p.server);
					input('port', _('Port'), 'number', p.port);
					fields.port.min = 1;
					fields.port.max = 65535;
					fields.port.style.cssText = 'width:100%;max-width:18rem';
					select(
						'proto',
						_('Protocol'),
						[
							['tcp-client', 'TCP'],
							['udp', 'UDP'],
							['tcp4-client', 'TCP IPv4'],
							['udp4', 'UDP IPv4'],
							['tcp6-client', 'TCP IPv6'],
							['udp6', 'UDP IPv6']
						],
						p.proto
					);
					select(
						'device',
						_('Type'),
						[
							['tun', 'TUN'],
							['tap', 'TAP']
						],
						p.device
					);
					check('lzoOn', _('LZO compression'), p.lzo !== 'off');
					var lzo = select(
						'lzo',
						_('LZO mode'),
						[
							['adaptive', _('Adaptive')],
							['yes', _('Yes')],
							['no', _('Framing only')]
						],
						p.lzo === 'off' ? 'adaptive' : p.lzo
					);
					check(
						'nopull',
						_('Ignore pushed routes'),
						true,
						E('a', { href: baseURL('routing') }, _('Managed on the Routing tab'))
					);
					fields.nopull.disabled = true;
					var routeBox = E('div');
					this.routeInputs = [];
					function addRoute(value) {
						var el = E('input', {
							type: 'text',
							class: 'cbi-input-text',
							placeholder: '203.0.113.0/24',
							disabled: locked || null,
							'aria-label': _('Suggested IPv4 route')
						});
						el.value = value;
						self.routeInputs.push(el);
						var line = E('div', { class: 'cbi-dynlist' }, [
							el,
							' ',
							btn(
								'−',
								'cbi-button-remove',
								function () {
									self.routeInputs = self.routeInputs.filter(function (x) {
										return x !== el;
									});
									line.remove();
								},
								locked
							)
						]);
						routeBox.appendChild(line);
					}
					p.routes.forEach(addRoute);
					this.routeEntry = E('input', {
						id: 'svp-static-route',
						type: 'text',
						class: 'cbi-input-text',
						placeholder: '203.0.113.0/24',
						disabled: locked || null
					});
					function appendRoute() {
						var v = self.routeEntry.value.trim();
						if (v) {
							addRoute(v);
							self.routeEntry.value = '';
						}
						self.routeEntry.focus();
					}
					this.routeEntry.addEventListener('keydown', function (ev) {
						if (ev.key === 'Enter') {
							ev.preventDefault();
							appendRoute();
						}
					});
					items.push(
						field(
							_('Static routes'),
							'svp-static-route',
							E('div', {}, [
								routeBox,
								E('div', { class: 'cbi-dynlist' }, [
									this.routeEntry,
									btn('+', 'cbi-button-add', appendRoute, locked)
								])
							]),
							_('Saved as suggestions. Add the routes you want on the Routing tab.')
						)
					);
					check('allow_server', _('Allow VPN server access to this router'), p.allow_server);
					select(
						'auth',
						_('Authentication'),
						[
							['none', _('None')],
							['password', _('Username and password')]
						],
						p.auth
					);
					var user = input(
						'username',
						_('Username'),
						'text',
						'',
						p.present.includes('auth-user-pass')
							? _('Account saved. Leave both fields blank to keep it.')
							: ''
					);
					var pass = input('password', _('Password'), 'password', '');
					area('ca', _('CA certificate'), p.ca, 6);
					area('cert', _('Client certificate'), p.cert, 6);
					secret('key', _('Private key'), true);
					var keypass = secret('askpass', _('Private key passphrase'), false);
					select(
						'tls',
						_('TLS control-channel key'),
						[
							['none', _('None')],
							['tls-auth', 'tls-auth'],
							['tls-crypt', 'tls-crypt'],
							['tls-crypt-v2', 'tls-crypt-v2']
						],
						p.tls
					);
					var tlsGroups = ['tls-auth', 'tls-crypt', 'tls-crypt-v2'].map(function (k) {
						return secret(k, k, true);
					});
					var direction = select(
						'direction',
						_('Key direction'),
						[
							['', _('Unspecified')],
							['0', '0'],
							['1', '1']
						],
						p.direction
					);
					select(
						'proxy',
						_('Proxy'),
						[
							['none', _('None')],
							['http', 'HTTP'],
							['socks', 'SOCKS']
						],
						p.proxy
					);
					var proxyHost = input('proxy_host', _('Proxy server'), 'text', p.proxy_host),
						proxyPort = input('proxy_port', _('Proxy port'), 'number', p.proxy_port);
					area('extra', _('Additional configuration'), p.extra, 6);
					var details = E('details', {}, [E('summary', {}, _('Additional servers and certificates'))]);
					var advancedStart = items.length;
					area(
						'remotes',
						_('Additional servers'),
						p.remotes
							.map(function (r) {
								return r.join(' ');
							})
							.join('\n'),
						3,
						_('One server, port and protocol per line.')
					);
					area('extra-certs', _('Additional certificate chain'), p['extra-certs'], 4);
					items.splice(advancedStart).forEach(function (el) {
						details.appendChild(el);
					});
					items.push(details);
					function toggle() {
						lzo.hidden = !fields.lzoOn.checked;
						user.hidden = pass.hidden = fields.auth.value !== 'password';
						proxyHost.hidden = proxyPort.hidden = fields.proxy.value === 'none';
						direction.hidden = fields.tls.value !== 'tls-auth';
						tlsGroups.forEach(function (el, i) {
							el.hidden = fields.tls.value !== ['tls-auth', 'tls-crypt', 'tls-crypt-v2'][i];
						});
						keypass.hidden = !(
							p.present.includes('askpass') ||
							p.present.includes('key') ||
							fields.key.value ||
							fields.cert.value
						);
					}
					['lzoOn', 'auth', 'proxy', 'tls', 'cert', 'key'].forEach(function (k) {
						fields[k].addEventListener('input', toggle);
						fields[k].addEventListener('change', toggle);
					});
					toggle();
					this.host.replaceChildren(
						E('h2', {}, id ? _('Edit OpenVPN client') : _('Add OpenVPN client')),
						E('div', { class: 'cbi-section cbi-section-node' }, items),
						actionBar(
							[
								btn(_('Save & Apply'), 'cbi-button-apply', this.submit.bind(this, true), locked),
								' ',
								btn(_('Save'), 'cbi-button-save', this.submit.bind(this, false), locked),
								' ',
								btn(
									_('Reset'),
									'cbi-button-reset',
									function () {
										self.navigate();
									},
									locked
								)
							],
							btn(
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
							var edit = this.editor,
								f = this.fields,
								params = { material: {} };
							[
								'name',
								'server',
								'port',
								'proto',
								'device',
								'auth',
								'tls',
								'direction',
								'proxy',
								'proxy_host',
								'proxy_port',
								'extra'
							].forEach(function (k) {
								params[k] = f[k].value;
							});
							params.enabled = f.enabled.checked;
							params.allow_server = f.allow_server.checked;
							params.lzo = f.lzoOn.checked ? f.lzo.value : 'off';
							params.routes = this.routeInputs
								.concat(this.routeEntry)
								.map(function (input) {
									return input.value.trim();
								})
								.filter(Boolean);
							params.remotes = f.remotes.value
								.split('\n')
								.map(function (row) {
									return row.trim();
								})
								.filter(Boolean)
								.map(function (row) {
									return row.split(/\s+/);
								});
							['ca', 'cert', 'extra-certs'].forEach(function (k) {
								if (f[k].value !== (edit.profile[k] || '')) params.material[k] = f[k].value;
							});
							Object.keys(this.secretFields).forEach(function (k) {
								if (f[k].value) params.material[k] = f[k].value;
							});
							if (params.auth === 'password' && (f.username.value || f.password.value)) {
								if (!f.username.value || !f.password.value)
									throw Error(_('Enter both the username and password.'));
								params.material['auth-user-pass'] = f.username.value + '\n' + f.password.value;
							}
							// Clearing a previously stored certificate also clears its corresponding private key.
							if (params.material.cert === '') params.material.key = '';
							ok(await saveProfile(edit.id, edit.revision, params, this.content, apply));
							this.clients = ok(await listClients()).clients;
							this.content = '';
							this.editor = null;
							this.queued.delete(edit.id);
							this.go('');
							notify(_('OpenVPN client saved.'));
						}.bind(this)
					);
				}
			}
		);
	}
);
