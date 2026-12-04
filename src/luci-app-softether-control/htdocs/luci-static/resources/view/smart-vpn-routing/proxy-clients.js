'use strict';
'require smartvpn.clientview as clientView';
'require rpc';
'require ui';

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

var listRaw = method('proxy_clients'),
	getRaw = method('proxy_get', ['id']),
	importRaw = method('proxy_import', ['uri']),
	resolveImport = method('proxy_resolve', ['uri', 'url']),
	importBatch = method('proxy_import_batch', ['token', 'indices', 'enabled']),
	saveClient = method('proxy_save', ['id', 'revision', 'profile', 'uri', 'apply']),
	enableClients = method('proxy_enable', ['changes', 'apply']),
	runAction = method('proxy_action', ['id', 'action', 'revision']);

var latestCores = null;
function listClients() {
	return listRaw().then(function (r) {
		if (r && r.cores) latestCores = r.cores;
		return r;
	});
}
function getClient(id) {
	return getRaw(id).then(function (r) {
		if (r && r.cores) latestCores = r.cores;
		return r;
	});
}

var PROTOCOLS = [
	['vless', 'V2Ray / Xray · VLESS'],
	['vmess', 'V2Ray · VMess'],
	['trojan', 'Trojan'],
	['shadowsocks', 'Shadowsocks (SS)'],
	['shadowsocksr', 'ShadowsocksR (SSR)'],
	['hysteria', 'Hysteria'],
	['hysteria2', 'Hysteria2'],
	['tuic', 'TUIC'],
	['wireguard', 'WireGuard'],
	['socks5', 'Socks5'],
	['http', 'HTTP'],
	['sing-box', 'sing-box (Custom JSON)'],
	['xray', 'Xray (Custom JSON)']
];

var PROTOCOL_CORES = {
	vless: ['auto', 'sing-box', 'xray'],
	vmess: ['auto', 'sing-box', 'xray'],
	trojan: ['auto', 'sing-box', 'xray'],
	shadowsocks: ['auto', 'sing-box', 'xray', 'ss-rust'],
	shadowsocksr: ['auto', 'ssr'],
	hysteria: ['auto', 'sing-box'],
	hysteria2: ['auto', 'sing-box', 'xray'],
	tuic: ['auto', 'sing-box'],
	wireguard: ['auto', 'sing-box', 'xray'],
	socks5: ['auto', 'sing-box', 'xray'],
	http: ['auto', 'sing-box', 'xray'],
	'sing-box': ['sing-box'],
	xray: ['xray']
};

var CORE_LABELS = {
	auto: _('Automatic'),
	'sing-box': 'sing-box',
	xray: 'Xray',
	'ss-rust': 'Shadowsocks-Rust',
	ssr: 'ShadowsocksR-Libev'
};

var DEFAULT_PORTS = {
	vless: 443,
	vmess: 443,
	trojan: 443,
	shadowsocks: 8388,
	shadowsocksr: 8388,
	hysteria: 443,
	hysteria2: 443,
	tuic: 443,
	wireguard: 51820,
	socks5: 1080,
	http: 8080,
	'sing-box': 443,
	xray: 443
};

var SS_METHODS = [
	'aes-128-gcm',
	'aes-256-gcm',
	'chacha20-ietf-poly1305',
	'xchacha20-ietf-poly1305',
	'2022-blake3-aes-128-gcm',
	'2022-blake3-aes-256-gcm',
	'2022-blake3-chacha8-poly1305',
	'2022-blake3-chacha20-poly1305',
	'none',
	'plain',
	'aes-128-cfb',
	'aes-192-cfb',
	'aes-256-cfb',
	'aes-128-ctr',
	'aes-192-ctr',
	'aes-256-ctr',
	'rc4-md5'
];

var SSR_METHODS = [
	'aes-256-cfb',
	'aes-192-cfb',
	'aes-128-cfb',
	'aes-256-ctr',
	'aes-192-ctr',
	'aes-128-ctr',
	'chacha20-ietf',
	'chacha20',
	'salsa20',
	'rc4-md5',
	'rc4-md5-6',
	'rc4',
	'table',
	'none',
	'bf-cfb',
	'camellia-128-cfb',
	'camellia-192-cfb',
	'camellia-256-cfb',
	'cast5-cfb',
	'des-cfb',
	'idea-cfb',
	'rc2-cfb',
	'seed-cfb'
];

var SSR_PROTOCOLS = [
	'origin',
	'verify_simple',
	'verify_deflate',
	'verify_sha1',
	'auth_simple',
	'auth_sha1',
	'auth_sha1_v2',
	'auth_sha1_v4',
	'auth_aes128_md5',
	'auth_aes128_sha1',
	'auth_chain_a',
	'auth_chain_b',
	'auth_chain_c',
	'auth_chain_d',
	'auth_chain_e',
	'auth_chain_f'
];

var SSR_OBFS = [
	'plain',
	'http_simple',
	'http_post',
	'random_head',
	'tls_simple',
	'tls1.0_session_auth',
	'tls1.2_ticket_auth'
];

return clientView.create(
	{
		'smartvpn.clientlist': '4f4b38cc978ced9a',
		'smartvpn.connectiondetails': 'dbd8ff1de2a2a5e6',
		'smartvpn.policy': '875d2b3b100a25b9'
	},
	function (clientList, connectionDetails, policyUI) {
		var ok = clientList.ok,
			btn = clientList.button,
			field = clientList.field,
			actionBar = clientList.actionBar,
			notify = clientList.notify;

		function fresh() {
			return {
				name: '',
				enabled: true,
				protocol: 'vless',
				core: 'auto',
				server: '',
				port: 443,
				zone: 'auto',
				mtu: 1420,
				username: '',
				ss_method: 'aes-256-gcm',
				uot: false,
				plugin: '',
				plugin_opts: '',
				shadowtls: false,
				shadowtls_version: '3',
				shadowtls_sni: '',
				shadowtls_fp: '',
				ssr_method: 'aes-256-cfb',
				ssr_protocol: 'origin',
				ssr_protocol_param: '',
				ssr_obfs: 'plain',
				ssr_obfs_param: '',
				security: 'auto',
				alter_id: 0,
				flow: '',
				encryption: 'none',
				transport: 'tcp',
				ws_host: '',
				ws_path: '/',
				http_host: '',
				http_path: '/',
				grpc_service: '',
				grpc_multi: false,
				xhttp_mode: 'auto',
				mkcp_header: 'none',
				mkcp_seed: '',
				tcp_guise: 'none',
				tcp_http_host: '',
				tcp_http_path: '/',
				user_agent: '',
				tls: false,
				sni: '',
				alpn: '',
				insecure: false,
				disable_sni: false,
				pin_sha256: '',
				utls_fp: '',
				reality: false,
				reality_pbk: '',
				reality_sid: '',
				reality_spx: '',
				ech_config: '',
				auth_type: 'string',
				up_mbps: 0,
				down_mbps: 0,
				obfs_type: '',
				hop_ports: '',
				hop_interval: '30',
				congestion: 'cubic',
				udp_relay_mode: 'native',
				zero_rtt: false,
				heartbeat: 3,
				public_key: '',
				local_address: '',
				reserved: '',
				keepalive: 25,
				present: []
			};
		}

		function opt(v, label) {
			return E('option', { value: v }, label);
		}

		function coreBadge(cores) {
			if (!cores) return '';
			var names = ['sing-box', 'xray', 'ss-rust', 'ssr'].map(function (k) {
				var c = cores[k];
				return CORE_LABELS[k] + ': ' + (c && c.installed ? c.version || _('Installed') : _('Not installed'));
			});
			return E('p', { class: 'cbi-value-description' }, _('Available cores') + ' · ' + names.join(' · '));
		}

		return Object.assign(
			clientList.page({
				statusButton: connectionDetails.statusButton,
				title: _('Proxy / Tunnel Client'),
				deleteQuestion: _('Delete the proxy client “%s”?'),
				importLabel: _('Import URI / URL'),
				list: listClients,
				get: getClient,
				enable: enableClients,
				action: runAction,
				fresh: fresh,
				idPattern: /^pxy[0-9a-f]{8}$/,
				footer: function () {
					return coreBadge(latestCores);
				}
			}),
			{
				pickImport: function () {
					var self = this;
					var urlInput = E('input', {
						type: 'url',
						class: 'cbi-input-text',
						spellcheck: 'false',
						style: 'width:100%',
						placeholder: 'https://raw.githubusercontent.com/...'
					});
					var textInput = E('textarea', {
						class: 'cbi-input-textarea',
						rows: 5,
						spellcheck: 'false',
						style: 'width:100%;font-family:monospace',
						placeholder: 'vless://...\nvmess://...\nss://...\nhy2://...\n{...}'
					});
					var err = E('div', { class: 'alert-message error', style: 'display:none;margin-bottom:.5em' });
					var warn = E('div', { class: 'alert-message warning', style: 'display:none;margin-top:.5em' });
					var previewWrap = E('div', { style: 'display:none;margin-top:.8rem' });
					var resolved = null;
					var checks = [];

					var importSelectedBtn = btn(_('Import selected'), 'cbi-button-apply', async function () {
						if (!resolved) return;
						var indices = checks.filter(function (c) { return c.input.checked; }).map(function (c) { return c.index; });
						if (!indices.length) {
							err.textContent = _('Select at least one resolved client to import.');
							err.style.display = '';
							return;
						}
						setBusy(true);
						err.style.display = 'none';
						try {
							var reply = ok(await importBatch(resolved.token, indices, enableCheck.checked));
							self.clients = ok(await listClients()).clients;
							ui.hideModal();
							if (!self.editor) self.drawList();
							notify(_('Imported %d proxy client(s).').format(reply.imported));
						} catch (e) {
							err.textContent = e.message;
							err.style.display = '';
						} finally {
							setBusy(false);
						}
					});
					importSelectedBtn.style.display = 'none';

					var summaryLine = E('p', { style: 'font-weight:600;margin:.4em 0' });
					var filterInput = E('input', {
						type: 'search',
						class: 'cbi-input-text',
						style: 'width:100%;max-width:20em',
						placeholder: _('Filter resolved clients')
					});
					var enableCheck = E('input', { type: 'checkbox', class: 'cbi-input-checkbox', checked: true });
					var tbody = E('tbody');

					function updateCount() {
						var n = checks.filter(function (c) { return c.input.checked; }).length;
						importSelectedBtn.textContent = _('Import selected (%d)').format(n);
						importSelectedBtn.disabled = !n;
					}

					function applyFilter() {
						var q = filterInput.value.trim().toLowerCase();
						checks.forEach(function (c) {
							c.row.style.display = !q || c.text.indexOf(q) !== -1 ? '' : 'none';
						});
					}
					filterInput.addEventListener('input', applyFilter);

					var selectAllBtn = btn(_('Select all'), 'cbi-button-neutral', function () {
						checks.forEach(function (c) { if (c.row.style.display !== 'none') c.input.checked = true; });
						updateCount();
					});
					var selectNoneBtn = btn(_('Select none'), 'cbi-button-neutral', function () {
						checks.forEach(function (c) { if (c.row.style.display !== 'none') c.input.checked = false; });
						updateCount();
					});

					previewWrap.appendChild(summaryLine);
					previewWrap.appendChild(
						E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin-bottom:.5rem' }, [
							filterInput,
							selectAllBtn,
							selectNoneBtn,
							E('label', { style: 'display:inline-flex;align-items:center;gap:.35em;margin-inline-start:auto' }, [
								enableCheck,
								_('Enable imported clients')
							])
						])
					);
					previewWrap.appendChild(
						E('div', { style: 'max-height:16em;overflow:auto;border:1px solid var(--border-color-medium,#ccc)' }, [
							E('table', { class: 'table' }, [
								E('thead', {}, E('tr', { class: 'tr' }, [
									E('th', { class: 'th', style: 'width:2.5em' }, ''),
									E('th', { class: 'th' }, _('Client name')),
									E('th', { class: 'th' }, _('Protocol')),
									E('th', { class: 'th' }, _('Server IP / hostname')),
									E('th', { class: 'th' }, _('Port'))
								])),
								tbody
							])
						])
					);
					previewWrap.appendChild(warn);

					var resolveUrlBtn = btn(_('Resolve URL'), 'cbi-button-action', function () {
						doResolve('', urlInput.value.trim());
					});
					var parseTextBtn = btn(_('Parse pasted text'), 'cbi-button-action', function () {
						doResolve(textInput.value.trim(), '');
					});

					function setBusy(busy) {
						resolveUrlBtn.disabled = busy;
						parseTextBtn.disabled = busy;
						urlInput.disabled = busy;
						textInput.disabled = busy;
						if (busy) importSelectedBtn.disabled = true;
						else if (resolved) updateCount();
					}

					async function doResolve(uri, url) {
						if (!uri && !url) return;
						setBusy(true);
						err.style.display = 'none';
						warn.style.display = 'none';
						try {
							var reply = ok(await resolveImport(uri, url));
							resolved = reply;
							checks = [];
							tbody.replaceChildren();
							filterInput.value = '';
							(reply.items || []).forEach(function (item) {
								var cb = E('input', { type: 'checkbox', class: 'cbi-input-checkbox', checked: true });
								cb.addEventListener('change', updateCount);
								var row = E('tr', { class: 'tr' }, [
									E('td', { class: 'td' }, cb),
									E('td', { class: 'td' }, item.name),
									E('td', { class: 'td' }, item.protocol_label || item.protocol),
									E('td', { class: 'td' }, item.server || '—'),
									E('td', { class: 'td' }, String(item.port || '—'))
								]);
								checks.push({
									index: item.index,
									input: cb,
									row: row,
									text: [item.name, item.protocol_label, item.protocol, item.server, item.port].join(' ').toLowerCase()
								});
								tbody.appendChild(row);
							});
							summaryLine.textContent = _('Resolved %d client(s).').format(reply.total || 0);
							if (reply.skipped_count) {
								var reasons = (reply.skipped || []).slice(0, 3).map(function (s) {
									return '#' + s.index + ': ' + s.reason;
								}).join(' · ');
								warn.textContent = _('Skipped %d unsupported or invalid line(s).').format(reply.skipped_count) + (reasons ? ' ' + reasons : '');
								warn.style.display = '';
							}
							previewWrap.style.display = '';
							importSelectedBtn.style.display = '';
							updateCount();
						} catch (e) {
							err.textContent = e.message;
							err.style.display = '';
						} finally {
							setBusy(false);
						}
					}

					ui.showModal(_('Import URI / URL'), [
						err,
						E('div', { style: 'margin-bottom:.6rem' }, [
							E('label', { style: 'display:block;font-weight:600;margin-bottom:.25rem' }, _('Subscription URL (resolves single or multiple clients)')),
							E('div', { style: 'display:flex;gap:.5rem' }, [urlInput, resolveUrlBtn])
						]),
						E('div', {}, [
							E('label', { style: 'display:block;font-weight:600;margin-bottom:.25rem' }, _('Or paste share link(s), base64 subscription, or JSON')),
							textInput,
							E('div', { style: 'margin-top:.35rem' }, [parseTextBtn])
						]),
						previewWrap,
						E('div', { class: 'right', style: 'display:flex;justify-content:flex-end;gap:.5rem;margin-top:.8rem' }, [
							importSelectedBtn,
							btn(_('Cancel'), 'cbi-button-neutral', function () {
								ui.hideModal();
							})
						])
					]);
					urlInput.focus();
				},

				edit: function (id, profile, revision, status, importedUri, importNotes) {
					var p = Object.assign(fresh(), profile),
						self = this,
						locked = this.readonly;
					this.editor = { id: id, revision: revision };
					this.importedUri = importedUri || '';
					var f = (this.inputs = {}),
						rows = {},
						items = [];

					function add(key, label, el, hint) {
						el.id = 'pxy-' + key;
						if (locked) el.disabled = true;
						f[key] = el;
						rows[key] = field(label, el.id, el, hint);
						items.push(rows[key]);
						return rows[key];
					}
					function input(key, label, type, val, hint, attrs) {
						var el = E(
							'input',
							Object.assign(
								{
									class: type === 'checkbox' ? 'cbi-input-checkbox' : 'cbi-input-text',
									type: type,
									autocomplete: type === 'password' ? 'new-password' : 'off',
									spellcheck: 'false'
								},
								attrs || {}
							)
						);
						if (type === 'checkbox') el.checked = !!val;
						else el.value = val == null ? '' : val;
						return add(key, label, el, hint);
					}
					function select(key, label, options, val, hint) {
						var el = E(
							'select',
							{ class: 'cbi-input-select' },
							options.map(function (o) {
								return Array.isArray(o) ? opt(o[0], o[1]) : opt(o, o);
							})
						);
						el.value = val == null ? '' : val;
						return add(key, label, el, hint);
					}
					function area(key, label, val, rowCount, hint) {
						var el = E('textarea', {
							class: 'cbi-input-textarea',
							rows: rowCount,
							spellcheck: 'false',
							style: 'max-width:100%;width:32em;font-family:monospace'
						});
						el.value = val || '';
						return add(key, label, el, hint);
					}
					function secret(key, label, isArea) {
						var saved = (p.present || []).includes(key);
						var hint = saved
							? self.importedUri
								? _('Imported from URI/JSON. Leave blank to keep.')
								: _('Saved. Leave blank to keep it.')
							: '';
						return isArea ? area(key, label, '', 8, hint) : input(key, label, 'password', '', hint);
					}

					var importInput = E('textarea', {
						id: 'pxy-import-uri',
						class: 'cbi-input-textarea',
						rows: 2,
						spellcheck: 'false',
						disabled: locked || null,
						style: 'max-width:100%;width:32em;font-family:monospace',
						placeholder: 'vless://...  vmess://...  trojan://...  ss://...  ssr://...  hy2://...  tuic://...  wireguard://...  socks5://...  http://...  {...}'
					});
					var importNotice = E('div', { class: 'cbi-value-description', 'aria-live': 'polite' });
					if (importNotes && importNotes.length) importNotice.textContent = importNotes.join(' ');
					var parseBtn = btn(
						_('Parse URI / JSON'),
						'cbi-button-action',
						async function () {
							var raw = importInput.value.trim();
							if (!raw) return;
							await self.work(async function () {
								var reply = ok(await importRaw(raw));
								self.edit(self.editor.id, reply.profile, self.editor.revision, status, raw, [
									_('Imported settings are ready to review.')
								].concat(reply.notes || []));
							});
						},
						locked
					);
					items.push(
						field(
							_('Quick import'),
							'pxy-import-uri',
							E('div', {}, [importInput, E('div', { style: 'margin-top:.35rem' }, [parseBtn]), importNotice])
						)
					);

					input('enabled', _('Enable'), 'checkbox', p.enabled, _('Available for manual start.'));
					input('name', _('Client name'), 'text', p.name, '', { maxlength: 64 });
					select('protocol', _('Protocol'), PROTOCOLS, p.protocol);
					select(
						'core',
						_('Execution core'),
						(PROTOCOL_CORES[p.protocol] || ['auto']).map(function (c) {
							return [c, CORE_LABELS[c] || c];
						}),
						p.core
					);
					input('server', _('Server IP / hostname'), 'text', p.server, '', { maxlength: 253 });
					input('port', _('Port'), 'number', p.port, '', { min: 0, max: 65535, style: 'width:100%;max-width:12rem' });
					input('mtu', _('TUN MTU'), 'number', p.mtu, '', { min: 576, max: 9000, style: 'width:100%;max-width:12rem' });
					input(
						'zone',
						_('Firewall zone'),
						'text',
						p.zone === 'auto' ? '' : p.zone,
						_('Automatic uses the VPN firewall zone. Enter a zone name to select another.'),
						{ maxlength: 31, placeholder: _('Automatic') }
					);

					// Auth fields
					secret('uuid', 'UUID', false);
					input('username', _('Username'), 'text', p.username, '', { maxlength: 255 });
					secret('password', _('Password'), false);
					secret('auth_password', _('Authentication password'), false);
					select('auth_type', _('Authentication type'), [['string', 'STRING'], ['base64', 'BASE64']], p.auth_type);

					// VMess / VLESS
					select('security', _('VMess encryption'), ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero'], p.security);
					input('alter_id', 'AlterID', 'number', p.alter_id, '', { min: 0, max: 65535, style: 'width:100%;max-width:12rem' });
					select('flow', _('Flow'), [['', _('None')], ['xtls-rprx-vision', 'xtls-rprx-vision']], p.flow);
					input('encryption', _('VLESS encryption'), 'text', p.encryption);

					// Shadowsocks
					select('ss_method', _('Shadowsocks method'), SS_METHODS, p.ss_method);
					input('uot', 'UDP over TCP (UoT)', 'checkbox', p.uot);
					input('plugin', _('SIP003 plugin'), 'text', p.plugin, _('e.g. obfs-local, v2ray-plugin'));
					input('plugin_opts', _('Plugin options'), 'text', p.plugin_opts);
					input('shadowtls', 'ShadowTLS', 'checkbox', p.shadowtls);
					select('shadowtls_version', _('ShadowTLS version'), ['1', '2', '3'], p.shadowtls_version);
					input('shadowtls_sni', _('ShadowTLS SNI'), 'text', p.shadowtls_sni);
					secret('shadowtls_password', _('ShadowTLS password'), false);
					input('shadowtls_fp', _('ShadowTLS uTLS fingerprint'), 'text', p.shadowtls_fp);

					// ShadowsocksR
					select('ssr_method', _('SSR cipher'), SSR_METHODS, p.ssr_method);
					select('ssr_protocol', _('SSR protocol'), SSR_PROTOCOLS, p.ssr_protocol);
					input('ssr_protocol_param', _('SSR protocol param'), 'text', p.ssr_protocol_param);
					select('ssr_obfs', _('SSR obfs'), SSR_OBFS, p.ssr_obfs);
					input('ssr_obfs_param', _('SSR obfs param'), 'text', p.ssr_obfs_param);

					// Hysteria / Hysteria2
					input('up_mbps', _('Upload bandwidth (Mbps)'), 'number', p.up_mbps, _('0 uses BBR in Hysteria2; required for Hysteria v1.'), { min: 0, max: 100000 });
					input('down_mbps', _('Download bandwidth (Mbps)'), 'number', p.down_mbps, '', { min: 0, max: 100000 });
					select('obfs_type', _('Obfuscation type'), [['', _('None')], ['salamander', 'salamander'], ['gecko', 'gecko']], p.obfs_type);
					secret('obfs_password', _('Obfuscation password'), false);
					input('hop_ports', _('Port hopping range'), 'text', p.hop_ports, _('Optional, e.g. 20000-30000'));
					input('hop_interval', _('Hop interval (s)'), 'text', p.hop_interval);

					// TUIC
					select('congestion', _('Congestion control'), ['cubic', 'bbr', 'new_reno'], p.congestion);
					select('udp_relay_mode', _('UDP relay mode'), ['native', 'quic'], p.udp_relay_mode);
					input('zero_rtt', '0-RTT handshake', 'checkbox', p.zero_rtt);
					input('heartbeat', _('Heartbeat (s)'), 'number', p.heartbeat, '', { min: 1, max: 300 });

					// WireGuard
					secret('private_key', _('Local private key'), false);
					input('public_key', _('Peer public key'), 'text', p.public_key);
					secret('pre_shared_key', _('Pre-shared key'), false);
					input('local_address', _('Local tunnel CIDR(s)'), 'text', p.local_address, _('e.g. 10.0.0.2/32'));
					input('reserved', _('Reserved bytes'), 'text', p.reserved, _('Optional, e.g. 0,0,0 or base64'));
					input('keepalive', _('Persistent keepalive (s)'), 'number', p.keepalive, '', { min: 0, max: 3600 });

					// Transport
					select(
						'transport',
						_('Transport'),
						[
							['tcp', 'TCP / Raw'],
							['ws', 'WebSocket (WS)'],
							['http', 'HTTP / H2'],
							['grpc', 'gRPC'],
							['httpupgrade', 'HTTPUpgrade'],
							['xhttp', 'XHTTP (Xray)'],
							['mkcp', 'mKCP (Xray)']
						],
						p.transport
					);
					input('ws_host', _('WebSocket Host'), 'text', p.ws_host);
					input('ws_path', _('WebSocket Path'), 'text', p.ws_path);
					input('http_host', _('HTTP / XHTTP Host'), 'text', p.http_host);
					input('http_path', _('HTTP / XHTTP Path'), 'text', p.http_path);
					input('grpc_service', _('gRPC serviceName'), 'text', p.grpc_service);
					input('grpc_multi', _('gRPC multi mode'), 'checkbox', p.grpc_multi);
					select('xhttp_mode', _('XHTTP mode'), ['auto', 'packet-up', 'stream-up', 'stream-one'], p.xhttp_mode);
					select('mkcp_header', _('mKCP header'), ['none', 'srtp', 'utp', 'wechat-video', 'dtls', 'wireguard', 'dns'], p.mkcp_header);
					input('mkcp_seed', _('mKCP seed'), 'text', p.mkcp_seed);
					select('tcp_guise', _('TCP masquerade'), [['none', _('None')], ['http', 'HTTP']], p.tcp_guise);
					input('tcp_http_host', _('TCP HTTP Host'), 'text', p.tcp_http_host);
					input('tcp_http_path', _('TCP HTTP Path'), 'text', p.tcp_http_path);
					input('user_agent', 'User-Agent', 'text', p.user_agent);

					// TLS & Reality
					input('tls', 'TLS', 'checkbox', p.tls);
					input('sni', _('TLS Server Name (SNI)'), 'text', p.sni);
					input('alpn', 'ALPN', 'text', p.alpn, _('Comma-separated, e.g. h2,http/1.1 or h3'));
					input('insecure', _('Allow insecure certificate'), 'checkbox', p.insecure);
					input('disable_sni', _('Disable SNI'), 'checkbox', p.disable_sni);
					input('utls_fp', _('uTLS fingerprint'), 'text', p.utls_fp, _('e.g. chrome, firefox, safari, random'));
					input('pin_sha256', _('Pinned cert SHA-256'), 'text', p.pin_sha256);
					input('reality', 'REALITY', 'checkbox', p.reality);
					input('reality_pbk', 'REALITY Public Key', 'text', p.reality_pbk);
					input('reality_sid', 'REALITY Short ID', 'text', p.reality_sid);
					input('reality_spx', 'REALITY SpiderX', 'text', p.reality_spx);
					input('ech_config', 'ECH Config', 'text', p.ech_config);

					// Custom JSON
					secret('custom_outbound', _('Outbound JSON'), true);

					var lastProto = p.protocol;
					function refreshCoreOptions(proto) {
						var allowed = PROTOCOL_CORES[proto] || ['auto'];
						var prev = f.core.value;
						f.core.replaceChildren.apply(
							f.core,
							allowed.map(function (c) {
								return opt(c, CORE_LABELS[c] || c);
							})
						);
						f.core.value = allowed.includes(prev) ? prev : allowed[0];
					}

					function setVis(keys, visible) {
						keys.forEach(function (k) {
							if (rows[k]) rows[k].hidden = !visible;
						});
					}

					function toggle() {
						var proto = f.protocol.value;
						if (proto !== lastProto) {
							refreshCoreOptions(proto);
							if (!id && Object.values(DEFAULT_PORTS).includes(Number(f.port.value))) {
								f.port.value = DEFAULT_PORTS[proto] || 443;
							}
							if (proto === 'hysteria' || proto === 'hysteria2' || proto === 'tuic' || proto === 'trojan') {
								f.tls.checked = true;
							}
							lastProto = proto;
						}

						var isCustom = proto === 'sing-box' || proto === 'xray';
						var isVless = proto === 'vless';
						var isVmess = proto === 'vmess';
						var isTrojan = proto === 'trojan';
						var isSS = proto === 'shadowsocks';
						var isSSR = proto === 'shadowsocksr';
						var isHy1 = proto === 'hysteria';
						var isHy2 = proto === 'hysteria2';
						var isTuic = proto === 'tuic';
						var isWg = proto === 'wireguard';
						var isSocksHttp = proto === 'socks5' || proto === 'http';
						var hasTransport = isVless || isVmess || isTrojan || isSS;
						var tp = f.transport.value;
						var hasTlsOption = isVless || isVmess || isTrojan || isSS || isHy1 || isHy2 || isTuic || proto === 'http';
						var tlsOn = f.tls.checked || isHy1 || isHy2 || isTuic;

						setVis(['custom_outbound'], isCustom);
						setVis(['uuid'], isVless || isVmess || isTuic);
						setVis(['username'], isSocksHttp);
						setVis(['password'], isTrojan || isSS || isSSR || isTuic || isSocksHttp);
						setVis(['auth_password'], isHy1 || isHy2);
						setVis(['auth_type'], isHy1);

						setVis(['security', 'alter_id'], isVmess);
						setVis(['flow', 'encryption'], isVless);

						setVis(['ss_method', 'plugin', 'plugin_opts', 'shadowtls'], isSS);
						setVis(['uot'], isSS || isSocksHttp);
						setVis(
							['shadowtls_version', 'shadowtls_sni', 'shadowtls_password', 'shadowtls_fp'],
							isSS && f.shadowtls.checked
						);

						setVis(['ssr_method', 'ssr_protocol', 'ssr_protocol_param', 'ssr_obfs', 'ssr_obfs_param'], isSSR);

						setVis(['up_mbps', 'down_mbps', 'hop_ports', 'hop_interval'], isHy1 || isHy2);
						setVis(['obfs_type'], isHy2);
						setVis(['obfs_password'], isHy1 || (isHy2 && !!f.obfs_type.value));

						setVis(['congestion', 'udp_relay_mode', 'zero_rtt', 'heartbeat'], isTuic);
						setVis(['private_key', 'public_key', 'pre_shared_key', 'local_address', 'reserved', 'keepalive'], isWg);

						setVis(['transport'], hasTransport);
						setVis(['ws_host', 'ws_path'], hasTransport && tp === 'ws');
						setVis(['http_host', 'http_path'], hasTransport && (tp === 'http' || tp === 'httpupgrade' || tp === 'xhttp'));
						setVis(['xhttp_mode'], hasTransport && tp === 'xhttp');
						setVis(['grpc_service', 'grpc_multi'], hasTransport && tp === 'grpc');
						setVis(['mkcp_header', 'mkcp_seed'], hasTransport && tp === 'mkcp');
						setVis(['tcp_guise'], hasTransport && tp === 'tcp');
						setVis(['tcp_http_host', 'tcp_http_path'], hasTransport && tp === 'tcp' && f.tcp_guise.value === 'http');
						setVis(['user_agent'], hasTransport && (tp === 'ws' || tp === 'http' || tp === 'httpupgrade' || tp === 'xhttp' || (tp === 'tcp' && f.tcp_guise.value === 'http')));

						setVis(['tls'], hasTlsOption && !isHy1 && !isHy2 && !isTuic);
						setVis(['sni', 'alpn', 'insecure', 'disable_sni', 'utls_fp', 'pin_sha256', 'ech_config'], hasTlsOption && tlsOn);
						setVis(['reality'], (isVless || isTrojan || isSS) && tlsOn);
						setVis(['reality_pbk', 'reality_sid', 'reality_spx'], (isVless || isTrojan || isSS) && tlsOn && f.reality.checked);
					}

					['protocol', 'transport', 'tcp_guise', 'tls', 'reality', 'shadowtls', 'obfs_type'].forEach(function (k) {
						f[k].addEventListener('change', toggle);
					});
					toggle();

					if (id) {
						var details = E('div');
						function showStatus(s) {
							if (!s) return;
							details.replaceChildren(
								E('p', {}, s.phase),
								E('dl', {}, [
									E('dt', {}, _('VPN destinations')),
									E('dd', {}, policyUI.destinations(s)),
									E('dt', {}, _('Local devices')),
									E('dd', {}, policyUI.sources(s))
								]),
								s.policy_status ? E('p', {}, s.policy_status) : '',
								E('h4', {}, _('Tunnel IPv4 address')),
								E('pre', {}, s.addresses || _('No tunnel address.')),
								E('h4', {}, _('Current tunnel routes')),
								E('pre', {}, s.routes || _('No tunnel routes.')),
								E('h4', {}, _('Recent session activity')),
								E('pre', {}, s.events || _('No session activity yet.'))
							);
						}
						showStatus(status);
						items.push(
							E('details', {}, [
								E('summary', {}, _('Connection details')),
								details,
								btn(
									_('Refresh status'),
									'cbi-button-neutral',
									async function () {
										var editor = self.editor;
										try {
											var reply = ok(await getClient(id));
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
						E('h2', {}, id ? _('Edit proxy client') : _('Add proxy client')),
						E('div', { class: 'cbi-section cbi-section-node' }, items),
						actionBar(
							[
								btn(_('Save & Apply'), 'cbi-button-apply', this.submit.bind(this, true), locked),
								' ',
								btn(_('Save'), 'cbi-button-save', this.submit.bind(this, false), locked),
								' ',
								btn(_('Reset'), 'cbi-button-reset', this.navigate.bind(this), locked)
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
							var data = {};
							Object.keys(this.inputs).forEach(function (k) {
								var el = this.inputs[k];
								if (el.type === 'checkbox') data[k] = el.checked;
								else data[k] = el.value;
							}, this);
							data.zone = (data.zone || '').trim() || 'auto';
							ok(await saveClient(this.editor.id, this.editor.revision, data, this.importedUri || '', apply));
							this.importedUri = '';
							this.clients = ok(await listClients()).clients;
							this.queued.delete(this.editor.id);
							this.editor = null;
							this.go('');
							notify(_('Proxy client saved.'));
						}.bind(this)
					);
				}
			}
		);
	}
);
