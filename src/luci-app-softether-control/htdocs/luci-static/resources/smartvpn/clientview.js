'use strict';
'require baseclass';
'require view';

// LuCI's menu version applies to the view entry, while static require directives use
// the firmware's version. Load the plugin's own UI modules with their content versions.
return baseclass.extend({
	create: function (dependencies, build) {
		return view.extend({
			load: async function () {
				var modules = await Promise.all(
					Object.entries(dependencies).map(function (entry) {
						return L.require(entry[0], undefined, entry[1]);
					})
				);
				this.clientPage = build.apply(null, modules);
				return this.clientPage.load();
			},
			render: function (initial) {
				return this.clientPage.render(initial);
			},
			handleSave: null,
			handleSaveApply: null,
			handleReset: null
		});
	}
});
