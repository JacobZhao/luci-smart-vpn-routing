'use strict';
'require baseclass';
'require ui';
'require poll';

function ok(r) {
	if (!r || r.ok !== true) throw Error((r && r.error) || _('Could not read the VPN settings.'));
	return r;
}
function btn(label, style, fn, disabled) {
	return E(
		'button',
		{ type: 'button', class: 'cbi-button ' + style, click: fn, disabled: disabled || null },
		label
	);
}
function field(label, id, control, hint) {
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title', for: id }, label),
		E('div', { class: 'cbi-value-field' }, [
			control,
			hint ? E('div', { class: 'cbi-value-description' }, hint) : ''
		])
	]);
}
function notify(message) {
	ui.addNotification(null, E('p', {}, message), 'info');
}
function readableState(row) {
	if (row.state === 'error') return _('Connection failed');
	if (row.state === 'active') return _('Tunnel active');
	if (row.state === 'stopping') return _('Stopping');
	if (row.state === 'starting') return _('Starting or reconnecting');
	return _('Disconnected');
}
function actionBar(controls, back) {
	if (back) {
		back.style.marginInlineEnd = 'auto';
		controls.unshift(back);
	}
	return E(
		'div',
		{ class: 'cbi-page-actions', style: back ? 'display:flex;align-items:center;gap:.4rem' : null },
		controls
	);
}
return baseclass.extend({
	button: btn,
	field: field,
	actionBar: actionBar,
	ok: ok,
	notify: notify,
	page: function (config) {
		return {
			load: function () {
				this.readonly = !L.hasViewPermission();
				this.pending = false;
				this.queued = new Map();
				this.epoch = 0;
				L.env.rpctimeout = Math.max(L.env.rpctimeout || 20, 60);
				return config
					.list()
					.then(ok)
					.catch(function (e) {
						return { clients: [], error: e.message };
					});
			},
			render: function (data) {
				this.clients = data.clients;
				this.host = E('div');
				this.info = E('div', { class: 'alert-message error', role: 'alert', style: 'display:none' });
				this.hashChanged = this.navigate.bind(this);
				window.addEventListener('hashchange', this.hashChanged);
				this.poller = this.refresh.bind(this);
				poll.add(this.poller, 5);
				window.addEventListener(
					'pagehide',
					function () {
						poll.remove(this.poller);
						window.removeEventListener('hashchange', this.hashChanged);
					}.bind(this),
					{ once: true }
				);
				this.navigate();
				if (data.error) this.error(data.error);
				return E('div', {}, [this.info, this.host]);
			},
			error: function (value) {
				this.info.textContent = value || '';
				this.info.style.display = value ? '' : 'none';
			},
			refresh: async function () {
				if (this.pending || this.editor || this.loadingList) return;
				this.loadingList = true;
				var epoch = this.epoch;
				try {
					var r = ok(await config.list());
					if (epoch === this.epoch && !this.editor && !this.pending) {
						if (JSON.stringify(this.clients) !== JSON.stringify(r.clients)) {
							this.clients = r.clients;
							this.drawList();
						}
					}
				} catch (e) {
					if (epoch === this.epoch) this.error(e.message);
				} finally {
					this.loadingList = false;
				}
			},
			navigate: async function () {
				var epoch = ++this.epoch;
				this.error('');
				this.editor = null;
				this.content = '';
				var fragment = window.location.hash.slice(1);
				try {
					if (fragment === 'add') {
						if (this.readonly) {
							this.go('');
							return;
						}
						this.edit('', config.fresh(), '');
						return;
					}
					if (fragment.startsWith('edit/') && config.idPattern.test(fragment.slice(5))) {
						var id = fragment.slice(5);
						this.host.replaceChildren(E('p', {}, _('Loading client…')));
						var reply = ok(await config.get(id));
						if (epoch === this.epoch) this.edit(id, reply.profile, reply.revision, reply.status);
						return;
					}
					this.drawList();
				} catch (e) {
					if (epoch === this.epoch) {
						this.drawList();
						this.error(e.message);
					}
				}
			},
			go: function (hash) {
				if (window.location.hash.slice(1) !== hash) window.location.hash = hash;
				else this.navigate();
			},
			work: async function (fn) {
				if (this.pending || this.readonly) return;
				this.pending = true;
				this.error('');
				this.host.setAttribute('aria-busy', 'true');
				var disabled = Array.from(this.host.querySelectorAll('button,input,select,textarea')).filter(
					function (e) {
						return !e.disabled;
					}
				);
				disabled.forEach(function (e) {
					e.disabled = true;
				});
				try {
					await fn();
				} catch (e) {
					this.error(e.message);
				} finally {
					this.pending = false;
					this.host.removeAttribute('aria-busy');
					disabled.forEach(function (e) {
						if (e.isConnected) e.disabled = false;
					});
					if (!this.editor) this.drawList();
				}
			},
			listSave: async function (apply) {
				await this.work(
					async function () {
						var edits = Array.from(this.queued.values());
						if (!edits.length) return;
						ok(await config.enable(edits, apply));
						this.queued.clear();
						this.clients = ok(await config.list()).clients;
						notify(_('Client settings saved.'));
					}.bind(this)
				);
			},
			rowAction: function (row, action) {
				if (action === 'remove') {
					var question = config.deleteQuestion.format(row.name);
					if (row.id === 'openvpn')
						question += ' ' + _('The router will keep a protected backup of the migrated profile.');
					if (!window.confirm(question)) return;
				}
				this.work(
					async function () {
						var result = ok(await config.action(row.id, action, row.revision));
						if (action === 'remove')
							notify(
								result.archive
									? _('Client deleted. Backup saved at %s.').format(result.archive)
									: _('Client deleted.')
							);
						this.clients = ok(await config.list()).clients;
						if (action === 'remove') this.queued.delete(row.id);
					}.bind(this)
				);
			},
			drawList: function () {
				if (this.editor) return;
				var self = this,
					locked = this.readonly || this.pending;
				var labels = [
					_('Enable'),
					_('Status'),
					_('Start / Stop'),
					_('Server IP / hostname'),
					_('Port'),
					_('Protocol'),
					''
				];
				var rows = this.clients.map(function (row) {
					var changed = self.queued.get(row.id),
						enabled = changed ? changed.enabled : row.enabled;
					var check = E('input', {
						type: 'checkbox',
						class: 'cbi-input-checkbox',
						'aria-label': _('Enable') + ' ' + row.name,
						disabled: locked || null
					});
					check.checked = enabled;
					check.addEventListener('change', function () {
						if (check.checked === row.enabled) self.queued.delete(row.id);
						else
							self.queued.set(row.id, {
								id: row.id,
								revision: changed ? changed.revision : row.revision,
								enabled: check.checked
							});
						self.drawList();
					});
					var actions = [
						btn(
							_('Edit'),
							'cbi-button-edit',
							function () {
								self.go('edit/' + row.id);
							},
							!row.editable || self.pending
						)
					];
					actions.push(
						' ',
						btn(
							_('Delete'),
							'cbi-button-remove',
							function () {
								self.rowAction(row, 'remove');
							},
							locked || row.active
						)
					);
					var values = [
						check,
						config.statusButton(row, readableState(row)),
						btn(
							row.active ? _('Stop') : _('Start'),
							row.active ? 'cbi-button-negative' : 'cbi-button-positive',
							function () {
								self.rowAction(row, row.active ? 'stop' : 'start');
							},
							locked || (!row.active && (!row.enabled || !!changed))
						),
						E('div', {}, [
							E('strong', {}, row.server || '—'),
							E('div', { class: 'cbi-value-description' }, row.name)
						]),
						String(row.port || '—'),
						row.proto_label || (row.proto === 'L2TP/IPsec' ? row.proto : String(row.proto).toUpperCase().replace('-CLIENT', '')),
						E('div', {}, actions)
					];
					return E(
						'tr',
						{ class: 'tr' },
						values.map(function (v, i) {
							return E('td', { class: i === 6 ? 'td cbi-section-actions' : 'td', 'data-title': labels[i] }, [
								v
							]);
						})
					);
				});
				if (!rows.length)
					rows.push(
						E('tr', { class: 'tr placeholder' }, [
							E('td', { class: 'td', colspan: 7 }, E('em', {}, _('There are no clients configured.')))
						])
					);
				this.host.replaceChildren(
					E('h2', {}, config.title),
					E('div', { class: 'cbi-section' }, [
						E('h3', {}, _('Client list')),
						E('table', { class: 'table', 'aria-label': _('Client list') }, [
							E(
								'thead',
								{},
								E(
									'tr',
									{ class: 'tr' },
									labels.map(function (l) {
										return E('th', { class: 'th', scope: 'col' }, l);
									})
								)
							),
							E('tbody', {}, rows)
						]),
						E('div', { class: 'cbi-section-create', style: 'display:flex;align-items:center;gap:.5rem' }, [
							btn(
								_('Add'),
								'cbi-button-add',
								function () {
									self.go('add');
								},
								locked
							),
							this.pickImport
								? btn(config.importLabel || _('Import .ovpn'), 'cbi-button-action', this.pickImport.bind(this), locked)
								: ''
						])
					]),
					actionBar([
						btn(
							_('Save & Apply'),
							'cbi-button-apply',
							this.listSave.bind(this, true),
							locked || !this.queued.size
						),
						' ',
						btn(_('Save'), 'cbi-button-save', this.listSave.bind(this, false), locked || !this.queued.size),
						' ',
						btn(
							_('Reset'),
							'cbi-button-reset',
							function () {
								self.queued.clear();
								self.refresh();
								self.drawList();
							},
							locked || !this.queued.size
						)
					]),
					config.footer ? config.footer(this.clients) : ''
				);
			},
			handleSave: null,
			handleSaveApply: null,
			handleReset: null
		};
	}
});
