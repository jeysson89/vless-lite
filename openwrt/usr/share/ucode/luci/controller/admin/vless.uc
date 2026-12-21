'use strict';

import { mkdir, writefile, readfile, unlink, rmdir, popen } from 'fs';
import { rand } from 'math';

// Parse the LuCI request and forward it to the local vlessclient HTTP API,
// keeping the browser on the LuCI origin (same port, scheme, host and login
// session). The API itself still enforces its optional password and Origin
// checks; this endpoint uses uclient-fetch from the default OpenWrt packages.
// The only API paths the LuCI proxy forwards to vlessclient.
const API_ROUTES = [
	'status', 'tunnels', 'tunnels/add', 'tunnels/update', 'tunnels/delete',
	'tunnels/delete-bulk', 'tunnels/select', 'tunnels/auto', 'tunnels/toggle',
	'tunnels/probe', 'subscriptions', 'subscriptions/add',
	'subscriptions/refresh', 'subscriptions/delete', 'subscriptions/interval',
	'settings', 'lists', 'log', 'save', 'listsave', 'update', 'update/status',
	'custom', 'devices', 'monitor', 'test'
];

function jsonReply(code, message, payload) {
	http.status(code, message);
	http.prepare_content('application/json; charset=UTF-8');
	http.write_json(payload);
}

function jsonError(code, message, text) {
	jsonReply(code, message, { ok: false, error: text });
}

// apiTargets mirrors the address the daemon listens on: an explicit host is
// used as is, a wildcard/empty host resolves to the LAN address (and
// loopback as a fallback), just like bindWebAddr() in web.go.
function apiTargets(web) {
	web = trim('' + (web || ':8080'));
	if (match(web, /^[0-9]+$/))
		web = ':' + web;

	let m = match(web, /^(\[[^\]]*\]|[^:]*):([0-9]+)$/);
	if (!m)
		return [];
	let host = m[1], port = m[2], targets = [];
	let portNum = +port;
	if (portNum < 1 || portNum > 65535)
		return [];

	if (host != '' && host != '0.0.0.0' && host != '::' && host != '[::]') {
		// An explicit host may be an IPv6 literal, IPv4 or a hostname; reject
		// anything else so it can never alter the uclient-fetch command line.
		if (substr(host, 0, 1) == '[') {
			if (!match(host, /^\[[0-9a-fA-F:.]+\]$/))
				return [];
		} else if (!match(host, /^[A-Za-z0-9.-]+$/)) {
			return [];
		}
		push(targets, host + ':' + port);
		return targets;
	}

	let lan = '';
	try {
		lan = uci.get('network', 'lan', 'ipaddr') || '';
	} catch (e) {}
	lan = split(lan, '/')[0];

	if (match(lan, /^[0-9.]+$/)) {
		push(targets, lan + ':' + port);
	} else if (index(lan, ':') >= 0 && match(lan, /^[0-9a-fA-F:]+$/)) {
		push(targets, '[' + lan + ']:' + port);
	}
	for (let t in [ '127.0.0.1:' + port, '[::1]:' + port ])
		if (index(targets, t) < 0)
			push(targets, t);

	return targets;
}

function makeTmpDir() {
	for (let i = 0; i < 16; i++) {
		let dir = sprintf('/tmp/vless-api-%d-%d-%d', time(), rand(), rand());
		if (mkdir(dir, 0700))
			return dir;
	}
	return null;
}

function cleanupDir(dir) {
	for (let f in [ 'out', 'err', 'post' ])
		unlink(dir + '/' + f);
	rmdir(dir);
}

function vlessLogTail() {
	let proc = popen("logread -e vless 2>/dev/null | tail -n 3", 'r');
	if (!proc)
		return '';
	let out = proc.read('all') ?? '';
	proc.close();
	out = replace(trim(out), /\r?\n/g, ' | ');
	if (length(out) > 400)
		out = substr(out, length(out) - 400);
	return out;
}

function forwardApi(route, method, body, query, auth, web) {
	let dir = makeTmpDir();
	if (!dir)
		return { code: 500, error: 'не удалось создать временный каталог' };

	let outPath = dir + '/out';
	let errPath = dir + '/err';
	let postPath = dir + '/post';
	let targets = [];
	let lastErr = '';
	let status = null, respBody = null, result = null;

	try {
		if (method == 'POST' && writefile(postPath, body) == null) {
			result = { code: 500, error: 'не удалось сохранить тело запроса' };
		}
		else {
			targets = apiTargets(web);
			if (!length(targets)) {
				result = { code: 502, error: 'некорректный адрес API в vless.main.web: ' + (web || '') };
			}
			else {
				for (let target in targets) {
					writefile(outPath, '');
					writefile(errPath, '');

					// All paths and the temp directory are generated locally and
					// safe, the Authorization value is validated by the caller.
					let cmd = "/bin/uclient-fetch -T 55 --no-proxy -O '" + outPath + "'";
					if (auth != '')
						cmd += " --header='Authorization: " + auth + "'";
					if (method == 'POST')
						cmd += " --header='Content-Type: application/x-www-form-urlencoded' --post-file='" + postPath + "'";
					cmd += " 'http://" + target + "/api/" + route + (query != '' ? '?' + query : '') + "'";
					cmd += " >/dev/null 2>'" + errPath + "'";

					let started = time();
					let proc = popen(cmd, 'r');
					if (!proc) {
						lastErr = target + ': не удалось запустить /bin/uclient-fetch';
						break;
					}
					proc.read('all');
					let rc = proc.close();
					let errText = readfile(errPath) ?? '';

					let hm = match(errText, /HTTP error ([0-9]+)/);
					if (hm) {
						status = +hm[1];
						respBody = readfile(outPath) ?? '';
						break;
					}
					if (rc == 0) {
						status = 200;
						respBody = readfile(outPath) ?? '';
						break;
					}

					let msg = '';
					for (let line in split(trim(errText), /\r?\n/)) {
						line = trim(line);
						if (line != '' && substr(line, 0, 10) != 'Downloading' && substr(line, 0, 10) != 'Connecting')
							msg = line;
					}
					lastErr = target + ': ' + (msg != '' ? msg : ('uclient-fetch exit ' + rc));

					// Fast failures (refused connection on the first candidate)
					// may be followed by the next address; a real timeout is not
					// retried.
					if (rc != 4 || (time() - started) > 4)
						break;
				}
			}
		}
	}
	catch (e) {
		lastErr = e.message;
	}

	cleanupDir(dir);

	if (result)
		return result;

	if (status == null) {
		let emsg = 'API vlessclient недоступен (' + join(', ', targets) + '): ' + lastErr;
		let tail = vlessLogTail();
		if (tail != '')
			emsg += '. Лог: ' + tail;
		else
			emsg += '. Проверьте: /etc/init.d/vless status; logread -e vless';
		return { code: 502, error: emsg };
	}
	return { code: status, body: respBody };
}

function actionApi(a, b) {
	let method = http.getenv('REQUEST_METHOD') || 'GET';
	if (method != 'GET' && method != 'POST') {
		jsonError(405, 'Method Not Allowed', 'метод не поддерживается');
		return;
	}

	let seg1 = '' + (a ?? ''), seg2 = '' + (b ?? '');
	if (!match(seg1, /^[a-z0-9-]+$/) || (seg2 != '' && !match(seg2, /^[a-z0-9-]+$/))) {
		jsonError(404, 'Not Found', 'неизвестный метод API');
		return;
	}
	let route = seg2 != '' ? (seg1 + '/' + seg2) : seg1;
	let known = false;
	for (let r in API_ROUTES)
		if (r == route)
			known = true;
	if (!known) {
		jsonError(404, 'Not Found', 'неизвестный метод API');
		return;
	}

	// POST is state-changing: require a same-host Origin header. The browser
	// sends it on same-origin POSTs, cross-site forms cannot forge it, and
	// LuCI's session cookie is SameSite=strict. (uhttpd only forwards a fixed
	// set of request headers to CGI, so a custom X-* marker would not arrive.)
	if (method == 'POST') {
		let origin = http.getenv('HTTP_ORIGIN') ?? '';
		let host = replace(http.getenv('HTTP_HOST') ?? '', /:\d+$/, '');
		let om = match(origin, /^https?:\/\/([^\/]+)/);
		let oh = om ? replace(om[1], /:\d+$/, '') : '';
		if (oh == '' || lc(oh) != lc(host)) {
			jsonError(403, 'Forbidden', 'запрос отклонён (чужой Origin)');
			return;
		}
	}

	let body = method == 'POST' ? (http.content() ?? '') : '';
	let query = http.getenv('QUERY_STRING') ?? '';
	if (query != '' && !match(query, /^[A-Za-z0-9_.~=&%+-]+$/)) {
		jsonError(400, 'Bad Request', 'некорректный query string');
		return;
	}

	let auth = http.getenv('HTTP_AUTHORIZATION') ?? http.getenv('REDIRECT_HTTP_AUTHORIZATION') ?? '';
	if (!match(auth, /^Basic [A-Za-z0-9+\/=]+$/))
		auth = '';

	let web = ':8080';
	try { web = uci.get('vless', 'main', 'web') || ':8080'; } catch (e) {}

	let res = forwardApi(route, method, body, query, auth, web);

	if (res.error) {
		let code = res.code || 502;
		jsonError(code, code == 502 ? 'Bad Gateway' : (code == 500 ? 'Internal Server Error' : 'Bad Request'), res.error);
		return;
	}

	if (res.code == 401) {
		http.status(401, 'Unauthorized');
		http.prepare_content('text/plain; charset=UTF-8');
		http.write('auth');
		return;
	}

	if (res.code >= 200 && res.code < 300) {
		http.status(res.code, 'OK');
		http.prepare_content('application/json; charset=UTF-8');
		http.write(res.body ?? '');
		return;
	}

	let msg = 'API vlessclient ответил HTTP ' + res.code;
	if (res.code == 403)
		msg += ' (запрос отклонён проверкой Origin в API)';
	jsonReply(res.code, res.code == 404 ? 'Not Found' : (res.code == 403 ? 'Forbidden' : 'Error'),
		{ ok: false, error: msg });
}

return {
	action_link: function() {
		let host = http.getenv('HTTP_HOST') || '192.168.1.1';
		host = replace(host, /:\d+$/, '');

		http.status(302, 'Found');
		http.header('Location', 'http://' + host + ':8080/');
	},

	action_api: actionApi
};
