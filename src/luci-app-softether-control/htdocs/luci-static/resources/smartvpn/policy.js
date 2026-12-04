'use strict';
'require baseclass';

function assignment(value, service, state) {
	var labels = { openvpn: 'OpenVPN', l2tp: 'L2TP/IPsec', proxy: _('Proxy / Tunnel'), other: _('Other (configure later)') };
	var profile = (state.openvpn_clients || []).find(function(c) { return c.id === service; });
	if (profile) return value + ' → OpenVPN · ' + profile.name;
	var l2tp = (state.l2tp_clients || []).find(function(c) { return c.id === service; });
	if (l2tp) return value + ' → L2TP/IPsec · ' + l2tp.name;
	var proxy = (state.proxy_clients || []).find(function(c) { return c.id === service; });
	if (proxy) return value + ' → ' + (proxy.protocol_label || _('Proxy / Tunnel')) + ' · ' + proxy.name;
	return labels[service] ? value + ' → ' + labels[service] : value;
}

return baseclass.extend({
	destinations: function (state) {
		if (state.routing_error) return state.routing_error;
		var via = state.via || {}, parts = [];
		if (state.all_destinations) parts.push(_('All remote IPv4 destinations'));
		(state.destinations || []).forEach(function (address, index) {
			var service = (via.destinations || [])[index];
			if (!state.all_destinations || (service && service !== 'auto')) parts.push(assignment(address, service, state));
		});
		if ((state.countries || []).length && (!state.all_destinations || (via.geoip && via.geoip !== 'auto')))
			parts.push(assignment('GeoIP (' + state.countries.join(', ') + ')', via.geoip, state));
		return parts.join(', ') || _('No VPN destinations configured.');
	},
	sources: function (state) {
		var choices = (state.via || {}).sources || [];
		return (state.sources || []).map(function (address, index) {
			return assignment(address, choices[index], state);
		}).join(', ') || _('All eligible local devices and the router');
	}
});
