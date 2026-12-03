'use strict';
/*
 * t/luci-view-check.js - run by t/luci-app-view.t (T-140). Loads the LuCI view
 * openwrt/luci-app-ctrl-exec/htdocs/luci-static/resources/view/ctrl-exec/status.js
 * the way LuCI does (as the body of a function with view, rpc, E and _ in
 * scope), with a minimal stand-in for LuCI's element builder, renders it with
 * the data the backend gives, and prints "ok - ..." / "not ok - ..." lines.
 * It proves that the file parses and that the page shows what it should and
 * calls nothing but the three read-only methods; it does not prove how LuCI
 * and a browser draw it.
 */
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
let n = 0, bad = 0;
function t(ok, name) { n++; if (!ok) bad++; console.log((ok ? 'ok' : 'not ok') + ' - ' + name); }

// LuCI's String.prototype.format: %s and %d.
String.prototype.format = function() {
	const a = Array.prototype.slice.call(arguments);
	return this.replace(/%[sd]/g, () => String(a.shift()));
};

class El {
	constructor(tag, attrs, kids) {
		this.tag = tag; this.attrs = attrs || {}; this.children = []; this._text = '';
		this.add(kids);
	}
	add(k) {
		if (k == null) return;
		if (Array.isArray(k)) { k.forEach(x => this.add(x)); return; }
		this.children.push(k);
	}
	appendChild(c) { this.add(c); }
	set innerHTML(v) { this.children = []; }
	get text() { return this.children.map(c => typeof c === 'object' ? c.text : String(c)).join(' '); }
	find(pred, out) {
		out = out || [];
		if (pred(this)) out.push(this);
		this.children.forEach(c => { if (typeof c === 'object') c.find(pred, out); });
		return out;
	}
}
const E = (tag, attrs, kids) => new El(tag, attrs, kids);

const calls = [];
const rpc = { declare: (o) => (arg) => { calls.push(o.object + '.' + o.method); return Promise.resolve(canned[o.method](arg)); } };
const view = { extend: (o) => o };

const status = {
	version: '0.14.21',
	agent: { installed: true, running: true, enabled: true },
	executor: { installed: true, running: false, enabled: true },
	pairing: { state: 'no-trusted-dispatcher', exit_status: 2, message: 'certificates present but no trusted dispatcher' },
	dispatchers: [ { id: 'disp-a', ca_fingerprint: 'abc123', serials: [ '3ea', '3eb' ], issued_agent_certificate: true } ],
	listen: { port: '7444', port_is_default: false, bind: '10.0.0.1', bind_text: '10.0.0.1' },
	firewall: { rule_name: 'Allow-ctrl-exec-agent', present: true, enabled: false, section: 'ctrl_exec_agent',
		src: 'wan', src_ip: '192.0.2.0/24', proto: 'tcp', dest_port: '7443', target: 'ACCEPT' },
	doctor: { ok: false, problems: 1, notes: 1, findings: [
		{ severity: 'problem', check: 'c1', what: 'a.sh is not owned by root.', fix: 'sudo chown root /opt/a.sh', fixed: false },
		{ severity: 'note', check: 'c2', what: 'scripts.d/x.conf adds 2 scripts.', fix: '', fixed: false } ] }
};
const files = { directory: '/etc/ctrl-exec-agent', files: [
	{ name: 'agent.conf', group: 'agent', size: 2048, mtime: 1760000000, scripts: [], profiles: [ 'default', 'netadmin' ] },
	{ name: 'scripts.d/10-apps.conf', group: 'scripts', size: 120, mtime: 1760000001, scripts: [ 'alpha', 'beta' ], profiles: [] } ] };
const canned = {
	status: () => status,
	files: () => files,
	file: (name) => name === 'agent.conf'
		? { name: name, size: 2048, mtime: 1, redacted: 2, truncated: false, content: 'port = 7444\nauth_token = [redacted]\n' }
		: { error: 'Not a configuration file of the agent' }
};

let page;
try {
	const body = new Function('view', 'rpc', 'E', '_', src);
	page = body(view, rpc, E, (s) => s);
	t(true, 'the view file parses and runs as a LuCI view');
} catch (e) {
	t(false, 'the view file parses and runs as a LuCI view: ' + e.message);
	process.exit(1);
}
t(typeof page.load === 'function' && typeof page.render === 'function', 'the view has load and render');
t(page.handleSave === null && page.handleSaveApply === null && page.handleReset === null,
	'no Save, Apply or Reset: the page has nothing to save');

(async () => {
	const data = await page.load();
	t(calls.join(',') === 'luci.ctrl-exec.status,luci.ctrl-exec.files', 'load calls status and files only');
	const root = page.render(data);
	const text = root.text;
	t(/0\.14\.21/.test(text), 'shows the version');
	t(/Certificates present, but no trusted dispatcher/.test(text), 'shows the pairing state in words');
	t(/certificates present but no trusted dispatcher/.test(text), 'shows the agent\'s pairing message');
	t(/disp-a/.test(text) && /abc123/.test(text) && /3ea, 3eb/.test(text), 'lists the trusted dispatcher with CA fingerprint and serials');
	t(/port 7444, 10\.0\.0\.1/.test(text), 'shows the port and bind');
	t(/Rule present, disabled/.test(text) && /192\.0\.2\.0\/24/.test(text), 'shows the firewall rule state');
	t(/Running, enabled at boot/.test(text) && /Not running, enabled at boot/.test(text), 'shows both services');
	t(/1 problem\(s\) found/.test(text) && /a\.sh is not owned by root/.test(text) && /Fix: sudo chown/.test(text), 'lists the doctor problem with its fix');
	t(/1 note\(s\)/.test(text), 'counts the doctor notes');
	t(/Profiles: default, netadmin/.test(text) && /Scripts: alpha, beta/.test(text), 'shows what each file defines');
	t(/Read-only/.test(text), 'says the files are read-only');

	const clean = Object.assign({}, status, { pairing: { state: 'paired', message: 'ok' }, doctor: { ok: true, findings: [] }, dispatchers: [] });
	const text2 = page.render([ clean, files ]).text;
	t(/No problems/.test(text2), 'a clean doctor shows "No problems"');
	t(/None\. The agent refuses every caller/.test(text2), 'no dispatchers is said in words');

	const buttons = root.find(e => e.tag === 'button');
	const labels = buttons.map(b => b.text);
	t(labels.filter(l => l === 'Show').length === 2 && labels.includes('Refresh') && buttons.length === 3,
		'the only buttons are Refresh and one Show per file');
	const show = buttons.find(b => b.text === 'Show');
	await show.attrs.click();
	const viewer = root.find(e => e.attrs && e.attrs['class'] === 'ctrl-exec-file')[0];
	const pre = viewer.find(e => e.tag === 'pre')[0];
	t(pre && /auth_token = \[redacted\]/.test(pre.text), 'Show puts the redacted content in a <pre>');
	t(/2 value\(s\) hidden/.test(viewer.text), 'and says how many values are hidden');
	t(calls[calls.length - 1] === 'luci.ctrl-exec.file', 'Show calls the file method');
	t(calls.every(c => /^luci\.ctrl-exec\.(status|files|file)$/.test(c)), 'only the three read-only methods were called');
	t(!/\b(innerHTML\s*=\s*[^'"]|document\.write|eval\()/.test(src.replace(/innerHTML = ''/g, '')), 'no HTML from data is injected (innerHTML only cleared)');
	t(!/https?:\/\//.test(src), 'no external URL');
	console.log('# ' + n + ' checks, ' + bad + ' failed');
	process.exit(bad ? 1 : 0);
})().catch(e => { console.log('not ok - ' + e.stack); process.exit(1); });
