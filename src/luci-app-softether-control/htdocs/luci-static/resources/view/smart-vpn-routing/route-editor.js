'use strict';
'require view';
'require rpc';
'require ui';

var readRoutes = rpc.declare({
	object: 'luci.softether-control',
	method: 'routing_get',
	expect: { '': {} },
	reject: true,
	nobatch: true
});
var writeRoutes = rpc.declare({
	object: 'luci.softether-control',
	method: 'routing_save',
	params: ['destinations', 'revision', 'sources', 'countries', 'all_destinations', 'via'],
	expect: { '': {} },
	reject: true,
	nobatch: true
});
var addressFields = ['sources', 'destinations'];

function text(tag, value, attrs) {
	var el = E(tag, attrs || {});
	el.textContent = value;
	return el;
}
function button(label, kind, click, attrs) {
	return E(
		'button',
		Object.assign({ type: 'button', class: 'cbi-button ' + kind, click: click }, attrs || {}),
		label
	);
}
function values(inputs) {
	return inputs.map(function (input) {
		return input.value.trim();
	});
}
function serviceOptions(isDevice, clients, initial) {
	var choices = [
		['auto', isDevice ? _('Automatic (active VPN)') : _('Automatic (inherit)')],
		['openvpn', 'OpenVPN']
	];
	function appendClients(protocol) {
		(clients || []).filter(function(c) { return c.protocol === protocol; }).forEach(function(c) {
			choices.push([c.id, protocol + ' · ' + c.name]);
		});
	}
	appendClients('OpenVPN');
	choices.push(['l2tp', 'L2TP/IPsec']);
	appendClients('L2TP/IPsec');
	choices.push(['proxy', _('Proxy / Tunnel')]);
	(clients || []).filter(function(c) { return c.protocol === 'Proxy'; }).forEach(function(c) {
		choices.push([c.id, (c.protocol_label || 'Proxy') + ' · ' + c.name]);
	});
	choices.push(['other', _('Other (configure later)')]);
	if (initial && !choices.some(function (choice) { return choice[0] === initial; }))
		choices.push([initial, initial]);
	return choices.map(function (choice) {
		return E('option', { value: choice[0], title: choice[1] }, choice[1]);
	});
}
function serviceSelect(label, initial, isDevice, change, clients) {
	var select = E('select', {
		'class': 'cbi-input-select',
		'aria-label': label,
		style: 'width:11.5rem;max-width:100%;min-width:0',
		change: change
	}, serviceOptions(isDevice, clients, initial));
	select.value = initial || 'auto';
	return select;
}
function selectedServices(selects) {
	return selects.map(function (select) { return select.value; });
}
function countryName(code, names) {
	return names ? names.of(code) || code : code;
}

return view.extend({
	load: function () {
		this.readonly = !L.hasViewPermission();
		return readRoutes().catch(function (e) {
			return { ok: false, error: e.message };
		});
	},
	draft: function () {
		return {
			destinations: values(this.inputs.destinations),
			sources: values(this.inputs.sources),
			countries: Array.from(this.selected).sort(),
			all_destinations: this.mode.value === 'all',
			via: {
				sources: selectedServices(this.services.sources),
				destinations: selectedServices(this.services.destinations),
				geoip: this.geoService.value
			}
		};
	},
	controls: function () {
		var locked = !!(this.readonly || this.busy || !this.saved);
		var hasDevices = this.inputs.sources.length > 0;
		if (!hasDevices) this.mode.value = 'selected';
		this.allOption.disabled = !hasDevices;
		this.mode.disabled = locked || !hasDevices;
		var all = this.mode.value === 'all';
		this.matchHint.textContent = all
			? _('Each listed device uses its VPN for all remote IPv4 traffic. A destination or country can override that choice.')
			: _('Matching addresses and countries inherit the device’s VPN unless you select a service. An explicit address choice takes priority over GeoIP.');
		addressFields.forEach(function (key) {
			this.inputs[key].concat(this.services[key], this.removers[key], this.add[key]).forEach(function (el) {
				el.disabled = locked;
			});
		}, this);
		this.checks.forEach(function (item) {
			item.input.disabled = locked;
		});
		this.geoService.disabled = locked;
		this.selection.textContent = this.selected.size
			? Array.from(this.selected).sort().join(', ')
			: _('No countries selected.');
		var draft = this.draft();
		this.saveButton.disabled =
			locked ||
			(['destinations', 'sources', 'countries', 'all_destinations'].every(function (k) {
				return JSON.stringify(draft[k]) === JSON.stringify(this.saved[k]);
			}, this) && ['sources', 'destinations', 'geoip'].every(function (k) {
				return JSON.stringify(draft.via[k]) === JSON.stringify(this.saved.via[k]);
			}, this));
		this.reloadButton.disabled = !!this.busy;
	},
	message: function (value) {
		this.error.textContent = value || '';
		this.error.style.display = value ? '' : 'none';
	},
	rows: function (key, list, services, focus) {
		var source = key === 'sources';
		this.bodies[key].replaceChildren();
		this.inputs[key] = [];
		this.removers[key] = [];
		this.services[key] = [];
		list.forEach(function (value, index) {
			var label = (source ? _('Local device %d') : _('Destination %d')).format(index + 1);
			var input = E('input', {
				type: 'text',
				class: 'cbi-input-text',
				maxlength: 96,
				autocomplete: 'off',
				spellcheck: 'false',
				'aria-label': label,
				style: 'width:100%;max-width:32em',
				placeholder: source ? '192.0.2.10-192.0.2.30' : '198.51.100.10-198.51.100.30',
				input: function () {
					input.removeAttribute('aria-invalid');
					this.message('');
					this.controls();
				}.bind(this)
			});
			input.value = value;
			var service = serviceSelect(
				(source ? _('VPN service for local device %d') : _('VPN service for destination %d')).format(index + 1),
				services[index], source, this.controls.bind(this), this.profileOptions);
			var remove = button(
				_('Remove'),
				'cbi-button-remove',
				function () {
					var entries = values(this.inputs[key]);
					var choices = selectedServices(this.services[key]);
					entries.splice(index, 1);
					choices.splice(index, 1);
					this.rows(key, entries, choices, Math.min(index, entries.length - 1));
					this.message('');
					this.controls();
				}.bind(this),
				{
					'aria-label': (source ? _('Remove local device %d') : _('Remove destination %d')).format(
						index + 1
					)
				}
			);
			this.inputs[key].push(input);
			this.services[key].push(service);
			this.removers[key].push(remove);
			this.bodies[key].appendChild(
				E('tr', { class: 'tr' }, [
					E('td', { class: 'td', 'data-title': source ? _('Source IPv4 address, range or CIDR') : _('Destination IPv4 address, range or CIDR') }, [input]),
					E('td', { class: 'td', 'data-title': _('VPN service') }, [service]),
					E('td', { class: 'td cbi-section-actions', 'data-title': _('Actions') }, [remove])
				])
			);
		}, this);
		if (!list.length)
			this.bodies[key].appendChild(
				E('tr', { class: 'tr' }, [
					text(
						'td',
						source
							? _('All eligible local devices and the router.')
							: _('No destination addresses.'),
						{ colspan: 3, class: 'td' }
					)
				])
			);
		if (this.inputs[key][focus]) this.inputs[key][focus].focus();
	},
	addressTable: function (key) {
		var source = key === 'sources';
		this.bodies[key] = E('tbody');
		this.add[key] = button(
			source ? _('Add local device') : _('Add destination'),
			'cbi-button-add',
			function () {
				var list = values(this.inputs[key]);
				var choices = selectedServices(this.services[key]);
				list.push('');
				choices.push('auto');
				this.rows(key, list, choices, list.length - 1);
				this.controls();
			}.bind(this)
		);
		return E('div', {}, [
			E(
				'table',
				{ class: 'table smart-vpn-addresses', 'aria-label': source ? _('Local devices') : _('Destination addresses') },
				[
					E('thead', {}, [
						E('tr', { class: 'tr' }, [
							text(
								'th',
								source
									? _('Source IPv4 address, range or CIDR')
									: _('Destination IPv4 address, range or CIDR'),
								{ class: 'th', scope: 'col' }
							),
							text('th', _('VPN service'), { class: 'th', scope: 'col' }),
							text('th', _('Actions'), { class: 'th', scope: 'col' })
						])
					]),
					this.bodies[key]
				]
			),
			E('p', {}, [this.add[key]])
		]);
	},
	filter: function () {
		var q = this.search.value.trim().toLocaleLowerCase(),
			found = 0;
		this.checks.forEach(function (item) {
			var show = item.label.includes(q);
			item.el.style.display = show ? 'flex' : 'none';
			if (show) found++;
		});
		this.noResults.style.display = found ? 'none' : '';
	},
	countries: function (codes) {
		var names;
		try {
			names = new Intl.DisplayNames([(document.documentElement.lang || 'en').replace(/_/g, '-')], {
				type: 'region'
			});
		} catch (e) {
			names = null;
		}
		this.grid.replaceChildren();
		this.checks = [];
		codes
			.map(function (code) {
				return { code: code, name: countryName(code, names) };
			})
			.sort(function (a, b) {
				return a.name.localeCompare(b.name);
			})
			.forEach(function (item) {
				var input = E('input', {
					type: 'checkbox',
					value: item.code,
					change: function () {
						if (input.checked) this.selected.add(item.code);
						else this.selected.delete(item.code);
						this.controls();
					}.bind(this)
				});
				input.checked = this.selected.has(item.code);
				var label = item.name === item.code ? item.code : item.name + ' (' + item.code + ')';
				var el = E(
					'label',
					{
						style: 'display:flex;align-items:center;gap:.5em;padding:.3em .5em;overflow-wrap:anywhere'
					},
					[input, text('span', label)]
				);
				this.checks.push({ input: input, el: el, label: label.toLocaleLowerCase() });
				this.grid.appendChild(el);
			}, this);
		this.filter();
	},
	accept: function (reply) {
		if (
			!reply ||
			reply.ok !== true ||
			!Array.isArray(reply.destinations) ||
			!Array.isArray(reply.sources) ||
			!Array.isArray(reply.countries) ||
			!Array.isArray(reply.country_options) ||
			typeof reply.revision !== 'string'
		)
			throw Error((reply && reply.error) || _('Could not read the routing table.'));
		if (!reply.via || !Array.isArray(reply.via.sources) || !Array.isArray(reply.via.destinations))
			throw Error(_('Reload the page to load the VPN service settings.'));
		this.profileOptions = (reply.openvpn_clients || []).map(function(c) { return Object.assign({protocol:'OpenVPN'}, c); })
			.concat((reply.l2tp_clients || []).map(function(c) { return Object.assign({protocol:'L2TP/IPsec'}, c); }))
			.concat((reply.proxy_clients || []).map(function(c) { return Object.assign({protocol:'Proxy'}, c); }));
		this.geoService.replaceChildren.apply(this.geoService, serviceOptions(false, this.profileOptions, reply.via.geoip));
		this.saved = reply;
		this.selected = new Set(reply.countries);
		this.mode.value = reply.all_destinations ? 'all' : 'selected';
		addressFields.forEach(function (k) {
			this.rows(k, reply[k], reply.via[k]);
		}, this);
		this.geoService.value = reply.via.geoip;
		this.countries(reply.country_options);
		this.suggestions.replaceChildren();
		this.profileOptions.forEach(function (client) {
			(client.routes || []).forEach(function (route) {
				var add = button(_('Add to routing table'), 'cbi-button-add', function () {
					var entries = values(this.inputs.destinations);
					if (entries.includes(route)) { this.message(_('This destination is already in the routing table.')); return; }
					this.rows('destinations', entries.concat(route), selectedServices(this.services.destinations).concat(client.id), entries.length);
					this.controls();
				}.bind(this));
				add.disabled = this.readonly;
				this.suggestions.appendChild(E('p', {}, [text('span', client.name + ' · ' + route), ' ', add]));
			}, this);
		}, this);
		this.suggestionBox.hidden = !this.suggestions.children.length;
		this.release.textContent = reply.geoip_error || reply.geoip_release;
		this.message('');
		this.controls();
	},
	submit: function (write) {
		if (this.busy || (write && this.saveButton.disabled)) return Promise.resolve();
		var draft = this.draft(),
			invalid;
		this.busy = true;
		this.controls();
		this.message('');
		return (
			write
				? writeRoutes(
						draft.destinations,
						this.saved.revision,
						draft.sources,
						draft.countries,
						draft.all_destinations,
						draft.via
					)
				: readRoutes()
		)
			.then(
				function (reply) {
					if (reply && !reply.ok && Number.isInteger(reply.row) && this.inputs[reply.field])
						invalid = this.inputs[reply.field][reply.row];
					this.accept(reply);
					if (write) ui.addNotification(null, text('p', _('Routing table saved.')), 'info');
				}.bind(this)
			)
			.catch(
				function (e) {
					this.message(e.message || _('Could not update the routing table.'));
				}.bind(this)
			)
			.finally(
				function () {
					this.busy = false;
					this.controls();
					if (invalid) {
						invalid.setAttribute('aria-invalid', 'true');
						invalid.focus();
					}
				}.bind(this)
			);
	},
	render: function (initial) {
		this.saved = null;
		this.busy = false;
		this.inputs = { sources: [], destinations: [] };
		this.removers = { sources: [], destinations: [] };
		this.services = { sources: [], destinations: [] };
		this.bodies = {};
		this.add = {};
		this.selected = new Set();
		this.checks = [];
		this.error = text('p', '', { class: 'alert-message error', role: 'alert' });
		this.allOption = E('option', { value: 'all' }, _('All remote IPv4 destinations for listed devices'));
		this.mode = E('select', { id: 'smart-vpn-destination-mode', change: this.controls.bind(this) }, [
			E('option', { value: 'selected' }, _('Listed addresses and selected countries')),
			this.allOption
		]);
		this.search = E('input', {
			type: 'search',
			class: 'cbi-input-text',
			'aria-label': _('Find a country'),
			placeholder: _('Country name or code'),
			input: this.filter.bind(this)
		});
		this.suggestions = E('div', {});
		this.suggestionBox = E('details', {}, [text('summary', _('Suggested OpenVPN routes')), this.suggestions]);
		this.geoService = serviceSelect(_('VPN service for GeoIP countries'), 'auto', false, this.controls.bind(this));
		this.geoService.id = 'smart-vpn-geoip-service';
		this.matchHint = text('p', '');
		this.selection = text('span', '');
		this.release = text('span', '');
		this.grid = E('div', {
			role: 'group',
			'aria-label': _('GeoIP countries'),
			style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(13em,1fr));max-height:12em;overflow:auto;margin:.5em 0'
		});
		this.noResults = text('p', _('No matching countries.'));
		this.saveButton = button(_('Save routes'), 'cbi-button-save', this.submit.bind(this, true));
		this.reloadButton = button(_('Reload saved routes'), '', this.submit.bind(this, false));
		var root = E('div', {}, [
			E('style', {}, '@media (min-width: 768px) {' +
				'.smart-vpn-addresses { table-layout: fixed }' +
				'.smart-vpn-addresses th:first-child { width: 43% }' +
				'.smart-vpn-addresses th:nth-child(2) { width: 36% }' +
			'}'),
			text('h2', _('Routing')),
			E('div', { class: 'cbi-section' }, [
				text('h3', _('Local devices')),
				text(
					'p',
					_(
						'List device IPs or inclusive ranges to restrict the VPN to those devices. Other devices stay direct. Choose all remote destinations below to send all remote traffic from the listed devices. An empty list applies destination rules to the router and eligible LAN devices.'
					)
				),
				this.addressTable('sources')
			]),
			E('div', { class: 'cbi-section' }, [
				text('h3', _('VPN destinations')),
				E('p', {}, [
					text('label', _('Route through VPN'), { for: 'smart-vpn-destination-mode' }),
					' ',
					this.mode
				]),
				text(
					'p',
					_('Enter single IPv4 addresses, CIDRs, or inclusive ranges such as 198.51.100.10-198.51.100.30.')
				),
				this.addressTable('destinations'), this.suggestionBox
			]),
			E('div', { class: 'cbi-section' }, [
				text('h3', _('GeoIP countries')),
				E('p', {}, [text('label', _('VPN service'), { for: 'smart-vpn-geoip-service' }), ' ', this.geoService]),
				this.matchHint,
				this.search,
				this.grid,
				this.noResults,
				E('p', {}, [text('strong', _('Selected countries')), ' · ', this.selection]),
				E('small', {}, [
					E(
						'a',
						{ href: 'https://db-ip.com/', target: '_blank', rel: 'noopener noreferrer' },
						'IP Geolocation by DB-IP'
					),
					' · ',
					this.release
				])
			]),
			this.error,
			E('p', {}, [this.saveButton, ' ', this.reloadButton]),
			text(
				'p',
				_(
					'Automatic prefers OpenVPN when multiple services are connected. Rules assigned to a disconnected service or Other use the ordinary route. Reconnect the active VPNs to apply saved changes.'
				)
			)
		]);
		try {
			this.accept(initial);
		} catch (e) {
			addressFields.forEach(function (k) {
				this.rows(k, [], []);
			}, this);
			this.controls();
			this.message(e.message);
		}
		return root;
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
