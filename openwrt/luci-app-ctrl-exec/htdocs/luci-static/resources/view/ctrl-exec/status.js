'use strict';
'require view';
'require rpc';

/*
 * luci-app-ctrl-exec, phase 1 (T-140): the ctrl-exec agent's status and its
 * configuration files, read-only. Everything shown comes from the rpcd plugin
 * luci.ctrl-exec (status, files, file), which the ACL
 * luci-app-ctrl-exec grants read access to. Nothing on this page changes
 * anything.
 */

var callStatus = rpc.declare({
	object: 'luci.ctrl-exec',
	method: 'status',
	expect: { '': {} }
});

var callFiles = rpc.declare({
	object: 'luci.ctrl-exec',
	method: 'files',
	expect: { '': {} }
});

var callFile = rpc.declare({
	object: 'luci.ctrl-exec',
	method: 'file',
	params: [ 'name' ],
	expect: { '': {} }
});

function yesNo(v) {
	return v ? _('Yes') : _('No');
}

function bytes(n) {
	n = +n || 0;

	if (n < 1024)
		return n + ' ' + _('B');

	return (n / 1024).toFixed(1) + ' ' + _('KiB');
}

function when(t) {
	t = +t || 0;

	return t ? new Date(t * 1000).toLocaleString() : '-';
}

function service(s) {
	if (!s || !s.installed)
		return _('Not installed');

	return (s.running ? _('Running') : _('Not running')) + ', ' +
		(s.enabled ? _('enabled at boot') : _('not enabled at boot'));
}

function pairingWords(p) {
	switch (p && p.state) {
	case 'paired':
		return _('Paired');
	case 'not-paired':
		return _('Not paired');
	case 'no-trusted-dispatcher':
		return _('Certificates present, but no trusted dispatcher');
	default:
		return _('Unknown');
	}
}

function firewallWords(f) {
	if (!f || !f.present)
		return _('No rule named %s exists').format(f ? f.rule_name : 'Allow-ctrl-exec-agent');

	var words = (f.enabled ? _('Rule present and enabled') : _('Rule present, disabled')) +
		' (' + [ f.proto, f.dest_port ? _('port %s').format(f.dest_port) : null,
			f.src ? _('from zone %s').format(f.src) : null,
			f.src_ip ? _('limited to %s').format(f.src_ip) : null,
			f.target ].filter(function(x) { return x; }).join(', ') + ')';

	return words;
}

function row(label, value) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'width': '33%' }, E('strong', {}, label)),
		E('td', { 'class': 'td left' }, value)
	]);
}

function listOrNone(items, none) {
	if (!items || !items.length)
		return none;

	return E('ul', {}, items.map(function(i) { return E('li', {}, i); }));
}

function findingText(f) {
	var t = f.what || '';

	if (f.fix)
		t += ' ' + _('Fix:') + ' ' + f.fix;

	return t;
}

function renderDispatchers(list) {
	if (!list || !list.length)
		return _('None. The agent refuses every caller until it is paired with a dispatcher.');

	return E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Dispatcher')),
			E('th', { 'class': 'th' }, _('CA fingerprint (SHA-256)')),
			E('th', { 'class': 'th' }, _('Certificate serials'))
		])
	].concat(list.map(function(d) {
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, d.id),
			E('td', { 'class': 'td' }, E('code', {}, d.ca_fingerprint)),
			E('td', { 'class': 'td' }, E('code', {}, (d.serials || []).join(', ')))
		]);
	})));
}

function renderDoctor(d) {
	if (!d)
		return _('The agent\'s doctor gave no result.');

	var problems = (d.findings || []).filter(function(f) { return f.severity == 'problem' && !f.fixed; });
	var notes = (d.findings || []).filter(function(f) { return f.severity == 'note' && !f.fixed; });
	var out = [];

	out.push(E('p', {}, problems.length
		? _('%d problem(s) found').format(problems.length)
		: _('No problems')));

	if (problems.length)
		out.push(E('ul', {}, problems.map(function(f) { return E('li', {}, findingText(f)); })));

	if (notes.length)
		out.push(E('details', {}, [
			E('summary', {}, _('%d note(s)').format(notes.length)),
			E('ul', {}, notes.map(function(f) { return E('li', {}, findingText(f)); }))
		]));

	return E('div', {}, out);
}

function renderStatus(s) {
	var p = s.pairing || {};
	var l = s.listen || {};

	return E('table', { 'class': 'table' }, [
		row(_('Agent version'), s.version || _('Unknown')),
		row(_('Agent service'), service(s.agent)),
		row(_('Executor service'), service(s.executor)),
		row(_('Pairing'), E('div', {}, [
			E('strong', {}, pairingWords(p)),
			E('div', {}, p.message || '')
		])),
		row(_('Trusted dispatchers'), renderDispatchers(s.dispatchers)),
		row(_('Listening on'), _('port %s, %s').format(l.port || '?', l.bind_text || _('every address'))),
		row(_('Firewall rule'), firewallWords(s.firewall)),
		row(_('Doctor'), renderDoctor(s.doctor))
	]);
}

function defines(f) {
	var parts = [];

	if (f.scripts && f.scripts.length)
		parts.push(_('Scripts: %s').format(f.scripts.join(', ')));

	if (f.profiles && f.profiles.length)
		parts.push(_('Profiles: %s').format(f.profiles.join(', ')));

	return parts.length ? parts.join('; ') : '-';
}

return view.extend({
	load: function() {
		return Promise.all([ callStatus(), callFiles() ]);
	},

	showFile: function(name, target) {
		target.innerHTML = '';
		target.appendChild(E('p', { 'class': 'spinning' }, _('Loading')));

		return callFile(name).then(function(r) {
			target.innerHTML = '';

			if (r.error) {
				target.appendChild(E('p', { 'class': 'alert-message warning' }, r.error));
				return;
			}

			var note = [ r.name ];

			if (r.redacted)
				note.push(_('%d value(s) hidden (secret, token, password, passphrase or psk keys)').format(r.redacted));

			if (r.truncated)
				note.push(_('shown truncated'));

			target.appendChild(E('h4', {}, note.join(' - ')));
			target.appendChild(E('pre', { 'class': 'cbi-section-descr', 'style': 'overflow:auto' }, r.content || ''));
		}).catch(function(e) {
			target.innerHTML = '';
			target.appendChild(E('p', { 'class': 'alert-message warning' }, e.message || String(e)));
		});
	},

	renderFiles: function(f, target) {
		var self = this;
		var list = f.files || [];

		if (!list.length)
			return E('p', {}, _('No configuration files found.'));

		return E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('File')),
				E('th', { 'class': 'th' }, _('Size')),
				E('th', { 'class': 'th' }, _('Modified')),
				E('th', { 'class': 'th' }, _('Defines')),
				E('th', { 'class': 'th' }, '')
			])
		].concat(list.map(function(file) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, E('code', {}, file.name)),
				E('td', { 'class': 'td' }, bytes(file.size)),
				E('td', { 'class': 'td' }, when(file.mtime)),
				E('td', { 'class': 'td' }, defines(file)),
				E('td', { 'class': 'td' }, E('button', {
					'class': 'cbi-button cbi-button-neutral',
					'click': function() { self.showFile(file.name, target); }
				}, _('Show')))
			]);
		})));
	},

	render: function(data) {
		var self = this;
		var status = data[0] || {};
		var files = data[1] || {};
		var viewer = E('div', { 'class': 'ctrl-exec-file' });
		var body = E('div', {});

		var fill = function(st, fl) {
			body.innerHTML = '';
			viewer.innerHTML = '';
			body.appendChild(E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Status')),
				renderStatus(st)
			]));
			body.appendChild(E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Configuration files')),
				E('p', { 'class': 'cbi-section-descr' },
					_('Read-only. The directory is %s. Values of keys that look like secrets are hidden.')
						.format(fl.directory || '/etc/ctrl-exec-agent')),
				self.renderFiles(fl, viewer),
				viewer
			]));
		};

		fill(status, files);

		return E('div', {}, [
			E('h2', {}, _('ctrl-exec')),
			E('p', { 'class': 'cbi-section-descr' },
				_('The ctrl-exec agent on this router. This page only shows information; it changes nothing.')),
			E('div', { 'class': 'cbi-page-actions' }, E('button', {
				'class': 'cbi-button cbi-button-neutral',
				'click': function() {
					return self.load().then(function(d) { fill(d[0] || {}, d[1] || {}); });
				}
			}, _('Refresh'))),
			body
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
