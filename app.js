// Free World lite v1.6 web UI
(function () {
	"use strict";

	var API = window.VLESS_API_BASE || "/api";
	var tunItems = [];
	var subItems = [];
	var routingLoaded = false;

	function $(id) { return document.getElementById(id); }
	function el(tag, cls, txt) {
		var e = document.createElement(tag);
		if (cls) e.className = cls;
		if (txt != null) e.textContent = txt;
		return e;
	}
	function msg(id, text) { var e = $(id); if (e) e.textContent = text || ""; }
	// esc escapes data interpolated into innerHTML. Tunnel names and links come
	// from remote subscriptions, so they must never be treated as markup.
	function esc(v) {
		return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
			return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
		});
	}

	function basicAuth(user, pass) {
		var s = user + ":" + pass;
		if (typeof TextEncoder === "undefined") return "Basic " + btoa(s);
		var bytes = new TextEncoder().encode(s), bin = "";
		for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
		return "Basic " + btoa(bin);
	}

	function api(path, opts, retried) {
		return apiRequest(API, path, opts || {}, false, retried);
	}

	// apiRequest talks to the LuCI same-origin proxy by default, so the
	// browser only ever connects to the LuCI port (works over HTTPS, through
	// port forwards or when the API port is not reachable from the client).
	// If the proxy route is missing (old LuCI cache) or a GET cannot reach it,
	// fall back to the direct API port once.
	function apiRequest(base, path, opts, direct, retried) {
		var headers = {};
		if (opts.method === "POST") {
			// text/plain keeps the body verbatim in LuCI; the proxy forwards it
			// to vlessclient as application/x-www-form-urlencoded.
			headers["Content-Type"] = direct ? "application/x-www-form-urlencoded" : "text/plain;charset=UTF-8";
		}
		var extra = opts.headers || {};
		for (var k in extra) if (Object.prototype.hasOwnProperty.call(extra, k)) headers[k] = extra[k];
		// Injected by the LuCI template when a password is configured, so the
		// normal flow never asks the user for it.
		var pass = window.VLESS_WEBPASS || sessionStorage.getItem("vless_webpass") || "";
		if (pass) headers["Authorization"] = basicAuth("admin", pass);
		var url = base + path;
		var ctrl = null, timer = null;
		if (typeof AbortController !== "undefined") {
			ctrl = new AbortController();
			// Subscription add/refresh may download and import dozens of
			// tunnels (many uci calls), so those callers pass a longer limit.
			timer = setTimeout(function () { ctrl.abort(); }, opts.timeout || 12000);
		}
		function stopTimer() {
			if (timer) { clearTimeout(timer); timer = null; }
		}
		var init = {
			method: opts.method,
			body: opts.body,
			headers: headers,
			credentials: "same-origin",
			cache: "no-store"
		};
		if (ctrl) init.signal = ctrl.signal;
		return fetch(url, init).then(function (r) {
			if (r.status === 401 && !retried) {
				stopTimer();
				var p = window.prompt("Пароль API (опция vless.main.webpass)");
				if (p) {
					window.VLESS_WEBPASS = "";
					sessionStorage.setItem("vless_webpass", p);
					return apiRequest(base, path, opts, direct, true);
				}
				throw new Error("требуется пароль API (vless.main.webpass)");
			}
			// LuCI itself returns HTML for a missing controller action (old menu
			// cache); only then retry the direct API port, never for JSON errors
			// returned by vlessclient.
			var ct = (r.headers.get("content-type") || "").toLowerCase();
			if (!direct && window.VLESS_API_DIRECT &&
				(r.status === 405 || r.status === 501 || (r.status === 404 && ct.indexOf("json") < 0))) {
				stopTimer();
				return apiRequest(window.VLESS_API_DIRECT, path, opts, true, retried);
			}
			if (!r.ok) {
				return r.text().then(function (t) {
					var m = "";
					try {
						var j = JSON.parse(t);
						if (j && j.error) m = j.error;
					} catch (err) {}
					if (!m) {
						if (r.status === 401) m = "неверный пароль API (vless.main.webpass)";
						else if (r.status === 403) m = "нет доступа (возможно, сессия LuCI истекла — обновите страницу)";
						else m = "HTTP " + r.status;
					}
					throw new Error(m);
				});
			}
			return r.json().catch(function () { throw new Error("HTTP " + r.status); });
		}).then(function (v) {
			stopTimer();
			return v;
		}, function (e) {
			stopTimer();
			if (e && e.name === "AbortError")
				throw new Error("таймаут запроса к " + url);
			// A fetch rejection means the browser could not reach the URL.
			// GETs may retry the direct API port; POSTs are never retried so a
			// state change cannot be applied twice.
			if (!direct && window.VLESS_API_DIRECT && (!opts.method || opts.method === "GET") &&
				e && e.name === "TypeError")
				return apiRequest(window.VLESS_API_DIRECT, path, opts, true, retried);
			if (e && e.name === "TypeError")
				throw new Error("нет связи с " + url + " (" + e.message + ")");
			throw e;
		});
	}

	function post(path, data, timeout) {
		var opts = { method: "POST", body: new URLSearchParams(data || {}).toString() };
		if (timeout) opts.timeout = timeout;
		return api(path, opts);
	}

	// ---- tabs -------------------------------------------------------------
	function switchTab(name, btn) {
		var panes = document.querySelectorAll("[data-pane]");
		for (var i = 0; i < panes.length; i++)
			panes[i].style.display = panes[i].getAttribute("data-pane") === name ? "block" : "none";
		var tabs = document.querySelectorAll("[data-tab]");
		for (var j = 0; j < tabs.length; j++) {
			var on = tabs[j].getAttribute("data-tab") === name;
			tabs[j].classList.toggle("active", on);
			tabs[j].classList.toggle("cbi-tab-disabled", !on);
		}
		if (btn) btn.blur();
		if (name === "tunnels") { loadSettings(); loadTunnels(); loadSubscriptions(); }
		if (name === "log") loadLog();
		if (name === "routing") { loadLists(); loadCustom(); loadDevices(); api("/status").then(fillRouting).catch(function () {}); }
		if (name === "monitor") { monData = null; loadSettings(); loadMonitor(); }
	}

	// ---- status -----------------------------------------------------------
	function renderStatus(s) {
		autoOn = !!s.auto;
		paintAuto();
		var sub = $("sub");
		if (sub) sub.textContent = "uptime " + s.uptime + "s · mem " +
			s.mem_free_kb + "K · flash " + s.overlay_free_kb + "K";

		var box = $("st");
		if (!box) return;
		var mode = s.mode === "split" ? "по спискам" : s.mode === "global" ? "глобальный" : "выкл";
		var dnsMode = s.dns_mode || "doh-all";
		var dnsText = s.mode !== "split" ? "системный DNS OpenWrt" :
			(dnsMode === "doh-all" ? "DoH для всех DNS-запросов" :
			(dnsMode === "doh-listed" ? "DoH только для доменов из списков; остальные DNS напрямую" : "системный DNS OpenWrt, локальный DNS отключён"));
		var h = "";
		h += "<div><b>Версия приложения:</b> " + esc(s.version) + "</div>";
		h += "<div class='row'><div><b>Туннель:</b> " + esc(s.active_tunnel || "—") + "</div><div><b>Режим:</b> " + mode + "</div></div>";
		h += "<div><b>Туннелей:</b> " + esc(s.tunnels_total) + " (рабочих: " + esc(s.tunnels_ok) + ")" + (s.auto ? " · <b>авто-выбор включён</b>" : "");
		h += "<div><b>Адрес сервера:</b> " + esc(s.link || "—") + (s.active_tunnel_ok ? " <span class='on'>● работает, " + esc(s.active_tunnel_latency_ms) + " мс</span>" : " <span class='off'>● не проверен/недоступен</span>") + "</div>";
		h += "<div><b>SOCKS:</b> " + esc(s.socks) + " · <b>REDIRECT:</b> " + esc(s.redirect || "—") + "</div>";
		h += "<div><b>DNS:</b> " + dnsText + "</div>";
		if (s.mode === "split") {
			h += "<div><b>Списки:</b> " + (s.lists_loaded && s.lists_loaded.length ? esc(s.lists_loaded.join(", ")) : "—") +
				" <span class='on'>(" + esc(s.total_domains) + " дом.)</span></div>";
		} else {
			h += "<div><b>Списки:</b> не используются в режиме «" + (s.mode === "global" ? "глобальный" : "выключен") + "»</div>";
		}
		box.className = "kv";
		box.innerHTML = h;

		var t = $("ttest");
		if (t && s.last_test) t.textContent = s.last_test.ok ? "тест: ✓ " + s.last_test.latency : "тест: ✗ " + (s.last_test.error || "ошибка");
	}

	function refreshStatus() {
		return api("/status").then(renderStatus).catch(function (e) {
			var sub = $("sub");
			if (sub) sub.textContent = "нет связи с демоном: " + e.message;
			var box = $("st");
			if (box) {
				box.className = "kv off";
				box.textContent = "Сервис vlessclient не отвечает: " + e.message;
			}
		});
	}

	function testTunnel() {
		msg("ttest", "проверяю…");
		post("/test").then(function (r) {
			msg("ttest", r.ok ? "✓ " + r.latency : "✗ " + r.error);
		}).catch(function (e) { msg("ttest", "ошибка: " + e.message); });
	}

	// ---- tunnels ----------------------------------------------------------
	var tunSelected = {};
	var tunSort = "lat-asc";

	function tunLatency(t) {
		return (t.ok && t.latency_ms > 0) ? t.latency_ms : null;
	}

	function sortTunnels(items) {
		var rows = items.slice();
		if (tunSort !== "lat-asc" && tunSort !== "lat-desc") return rows;
		rows.sort(function (a, b) {
			var av = tunLatency(a), bv = tunLatency(b);
			if (av === null && bv === null) return (a.name || a.id).localeCompare(b.name || b.id);
			if (av === null) return 1;
			if (bv === null) return -1;
			return tunSort === "lat-asc" ? av - bv : bv - av;
		});
		return rows;
	}

	function updateTunSelection() {
		var n = 0;
		tunItems.forEach(function (t) { if (tunSelected[t.id]) n++; });
		msg("tun-selected", n ? "выбрано: " + n : "");
		var all = $("tun-all");
		if (all) {
			all.checked = n > 0 && n === tunItems.length;
			all.indeterminate = n > 0 && n < tunItems.length;
		}
		var btn = $("tun-del-selected");
		if (btn) btn.disabled = n === 0;
	}

	function tunRow(t) {
		var tr = el("tr");

		var tdCheck = el("td");
		var cb = document.createElement("input");
		cb.type = "checkbox";
		cb.className = "tun-check";
		cb.checked = !!tunSelected[t.id];
		cb.title = "Выбрать для удаления";
		cb.addEventListener("change", function () {
			if (cb.checked) tunSelected[t.id] = true;
			else delete tunSelected[t.id];
			updateTunSelection();
		});
		tdCheck.appendChild(cb);
		tr.appendChild(tdCheck);

		var tdSel = el("td");
		var radio = document.createElement("input");
		radio.type = "radio";
		radio.name = "tun-active";
		radio.checked = !!t.active;
		radio.title = "Выбрать этот туннель";
		radio.addEventListener("change", function () { selectTunnel(t.id); });
		tdSel.appendChild(radio);
		tr.appendChild(tdSel);

		var tdName = el("td");
		tdName.appendChild(document.createTextNode(t.name || t.id));
		var idSpan = el("span", "sub", "  [" + t.id + "]");
		tdName.appendChild(idSpan);
		if (!t.enabled) tdName.appendChild(el("span", "sub", " · выключен"));
		tr.appendChild(tdName);

		tr.appendChild(el("td", "sub", t.kind || "—"));

		tr.appendChild(el("td", "sub", (t.scheme === "ss" ? "ss://" : "") + (t.server || "—")));

		tr.appendChild(el("td", "sub", t.ok && t.latency_ms > 0 ? t.latency_ms + " мс" : "—"));

		var tdState = el("td");
		if (t.ok) {
			tdState.appendChild(el("span", "tag ok", "ok"));
		} else if (t.error) {
			var b = el("span", "tag bad", "ошибка");
			b.title = t.error;
			tdState.appendChild(b);
		} else {
			tdState.appendChild(el("span", "tag disabled", "не проверен"));
		}
		tr.appendChild(tdState);

		var tdAct = el("td", "act");
		var bSel = el("button", "sec", "Выбрать");
		bSel.style.margin = "0 4px 0 0";
		bSel.addEventListener("click", function () { selectTunnel(t.id); });
		var bEx = el("button", "sec", t.enabled ? "Исключить" : "Вернуть");
		bEx.style.margin = "0 4px 0 0";
		bEx.title = t.enabled
			? "Не использовать этот туннель в авто-выборе"
			: "Снова разрешить авто-выбор этого туннеля";
		bEx.addEventListener("click", function () { toggleTunnel(t); });
		var bDel = el("button", "sec", "Удалить");
		bDel.style.margin = "0";
		bDel.addEventListener("click", function () { deleteTunnel(t.id, t.name); });
		tdAct.appendChild(bSel);
		tdAct.appendChild(bEx);
		tdAct.appendChild(bDel);
		tr.appendChild(tdAct);

		return tr;
	}

	function renderTunnels(items) {
		tunItems = items || [];
		var present = {};
		tunItems.forEach(function (t) { present[t.id] = true; });
		Object.keys(tunSelected).forEach(function (id) {
			if (!present[id]) delete tunSelected[id];
		});

		var box = $("tun-list");
		if (!box) return;
		box.textContent = "";
		if (!tunItems.length) {
			box.appendChild(el("div", "sub", "Туннелей нет. Добавьте ссылку ниже."));
			updateTunSelection();
			return;
		}
		var table = el("table");
		var head = el("tr");

		var thAll = el("th");
		var all = document.createElement("input");
		all.type = "checkbox";
		all.id = "tun-all";
		all.title = "Выбрать все";
		all.addEventListener("change", function () {
			tunItems.forEach(function (t) {
				if (all.checked) tunSelected[t.id] = true;
				else delete tunSelected[t.id];
			});
			renderTunnels(tunItems);
		});
		thAll.appendChild(all);
		head.appendChild(thAll);

		["", "Название", "Тип", "Сервер", "Задержка", "Состояние", "Действия"].forEach(function (h) {
			head.appendChild(el("th", "", h));
		});
		table.appendChild(head);
		sortTunnels(tunItems).forEach(function (t) { table.appendChild(tunRow(t)); });
		box.appendChild(table);
		updateTunSelection();
	}

	function loadTunnels() {
		return api("/tunnels").then(renderTunnels).catch(function (e) {
			msg("tunnels-msg", "ошибка: " + e.message);
		});
	}

	function setTunnelSort(v) {
		tunSort = v;
		renderTunnels(tunItems);
	}

	function selectTunnel(id) {
		msg("tunnels-msg", "переключаю…");
		post("/tunnels/select", { id: id }).then(function (r) {
			msg("tunnels-msg", r.ok ? "активный туннель переключён" : "ошибка: " + r.error);
			return loadTunnels();
		}).catch(function (e) { msg("tunnels-msg", "ошибка: " + e.message); });
	}

	function deleteTunnel(id, name) {
		if (!confirm("Удалить туннель «" + (name || id) + "»?")) return;
		post("/tunnels/delete", { id: id }).then(function (r) {
			delete tunSelected[id];
			msg("tunnels-msg", r.ok ? "удалён" : "ошибка: " + r.error);
			return loadTunnels();
		}).catch(function (e) { msg("tunnels-msg", "ошибка: " + e.message); });
	}

	function deleteSelectedTunnels() {
		var ids = tunItems.map(function (t) { return t.id; }).filter(function (id) { return tunSelected[id]; });
		if (!ids.length) { msg("tunnels-msg", "ничего не выбрано"); return; }
		if (!confirm("Удалить выбранные туннели (" + ids.length + ")?")) return;
		msg("tunnels-msg", "удаляю…");
		post("/tunnels/delete-bulk", { ids: ids.join(",") }).then(function (r) {
			if (r.ok) {
				ids.forEach(function (id) { delete tunSelected[id]; });
				msg("tunnels-msg", "удалено: " + (r.count || ids.length));
			} else {
				msg("tunnels-msg", "ошибка: " + r.error);
			}
			return loadTunnels();
		}).catch(function (e) { msg("tunnels-msg", "ошибка: " + e.message); });
	}

	function toggleTunnel(t) {
		var enable = !t.enabled;
		msg("tunnels-msg", enable ? "включаю…" : "исключаю…");
		post("/tunnels/toggle", { id: t.id, enabled: enable ? "1" : "0" }).then(function (r) {
			msg("tunnels-msg", r.ok
				? (enable ? "туннель снова участвует в авто-выборе" : "туннель исключён из авто-выбора")
				: "ошибка: " + r.error);
			return loadTunnels();
		}).catch(function (e) { msg("tunnels-msg", "ошибка: " + e.message); });
	}

	// ---- subscriptions ----------------------------------------------------
	function subTime(ts) {
		if (!ts) return "ещё не обновлялась";
		try { return new Date(ts * 1000).toLocaleString(); } catch (e) { return "—"; }
	}

	function subSource(url) {
		return String(url || "").replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
	}

	function renderSubscriptions(items) {
		subItems = items || [];
		var box = $("sub-list");
		if (!box) return;
		box.textContent = "";
		if (!items || !items.length) {
			box.appendChild(el("div", "sub", "Подписок нет. Добавьте ссылку ниже."));
			return;
		}
		var table = el("table");
		var head = el("tr");
		["Название", "Источник", "Туннелей", "Обновление", "Обновлено", ""].forEach(function (h) {
			head.appendChild(el("th", "", h));
		});
		table.appendChild(head);
		items.forEach(function (s) {
			var tr = el("tr");
			var tdName = el("td");
			tdName.appendChild(document.createTextNode(s.name || s.id));
			if (s.error) tdName.appendChild(el("div", "off", s.error));
			tr.appendChild(tdName);

			var tdSrc = el("td", "sub", subSource(s.url));
			tdSrc.title = s.url || "";
			tr.appendChild(tdSrc);

			tr.appendChild(el("td", "sub", String(s.count || 0)));

			var tdInt = el("td");
			var sel = document.createElement("select");
			sel.style.maxWidth = "120px";
			sel.title = "Периодичность автообновления подписки";
			var cur = parseInt(s.interval, 10);
			if (isNaN(cur) || cur < 0 || cur > 48) cur = 0;
			var opts = [0, 1, 3, 6, 12, 24, 48];
			if (opts.indexOf(cur) < 0) opts.push(cur);
			opts.sort(function (a, b) { return a - b; });
			opts.forEach(function (h) {
				var o = document.createElement("option");
				o.value = String(h);
				o.textContent = h > 0 ? (h + " ч") : "выкл";
				sel.appendChild(o);
			});
			sel.value = String(cur);
			sel.addEventListener("change", function () {
				setSubscriptionInterval(s.id, parseInt(sel.value, 10) || 0);
			});
			tdInt.appendChild(sel);
			tr.appendChild(tdInt);

			tr.appendChild(el("td", "sub", subTime(s.updated)));

			var tdAct = el("td");
			var bRef = el("button", "sec", "Обновить");
			bRef.style.margin = "0 4px 0 0";
			bRef.addEventListener("click", function () { refreshSubscription(s.id, s.name); });
			var bDel = el("button", "sec", "Удалить");
			bDel.style.margin = "0";
			bDel.addEventListener("click", function () { deleteSubscription(s.id, s.name); });
			tdAct.appendChild(bRef);
			tdAct.appendChild(bDel);
			tr.appendChild(tdAct);
			table.appendChild(tr);
		});
		box.appendChild(table);
	}

	function loadSubscriptions() {
		return api("/subscriptions").then(renderSubscriptions).catch(function (e) {
			msg("sub-msg", "ошибка: " + e.message);
		});
	}

	function addSubscription() {
		var url = $("sub-url");
		var name = $("sub-name");
		if (!url || !url.value.trim()) { msg("sub-msg", "вставьте ссылку подписки"); return; }
		msg("sub-msg", "загружаю подписку…");
		post("/subscriptions/add", { url: url.value.trim(), name: name ? name.value.trim() : "" }, 90000)
			.then(function (r) {
				if (!r.ok) { msg("sub-msg", "ошибка: " + r.error); return; }
				if (url) url.value = "";
				if (name) name.value = "";
				msg("sub-msg", r.error ? ("подписка сохранена, но обновление не удалось: " + r.error)
					: ("подписка добавлена: туннелей " + (r.count || 0)));
				return Promise.all([loadSubscriptions(), loadTunnels()]);
			}).catch(function (e) { msg("sub-msg", "ошибка: " + e.message); });
	}

	function refreshSubscription(id, name) {
		msg("sub-msg", "обновляю подписку…");
		post("/subscriptions/refresh", { id: id }, 90000).then(function (r) {
			if (!r.ok) { msg("sub-msg", "ошибка: " + r.error); return; }
			msg("sub-msg", "обновлено: туннелей " + (r.count || 0));
			return Promise.all([loadSubscriptions(), loadTunnels()]);
		}).catch(function (e) { msg("sub-msg", "ошибка: " + e.message); });
	}

	function setSubscriptionInterval(id, hours) {
		msg("sub-msg", "сохраняю интервал…");
		post("/subscriptions/interval", { id: id, interval: String(hours) }).then(function (r) {
			if (!r.ok) {
				msg("sub-msg", "ошибка: " + r.error);
			} else {
				msg("sub-msg", hours > 0 ? ("автообновление: каждые " + hours + " ч") : "автообновление выключено");
			}
			return loadSubscriptions();
		}).catch(function (e) { msg("sub-msg", "ошибка: " + e.message); });
	}

	function deleteSubscription(id, name) {
		if (!confirm("Удалить подписку «" + (name || id) + "» и все импортированные ею туннели?")) return;
		msg("sub-msg", "удаляю…");
		post("/subscriptions/delete", { id: id }).then(function (r) {
			msg("sub-msg", r.ok ? "подписка удалена" : "ошибка: " + r.error);
			return Promise.all([loadSubscriptions(), loadTunnels()]);
		}).catch(function (e) { msg("sub-msg", "ошибка: " + e.message); });
	}

	function addTunnel() {
		var link = $("tun-link");
		if (!link || !link.value.trim()) { msg("tunnels-msg", "вставьте ссылку"); return; }
		msg("tunnels-msg", "добавляю…");
		post("/tunnels/add", { link: link.value.trim() }).then(function (r) {
			if (!r.ok) { msg("tunnels-msg", "ошибка: " + r.error); return; }
			link.value = "";
			msg("tunnels-msg", "туннель добавлен");
			return loadTunnels();
		}).catch(function (e) { msg("tunnels-msg", "ошибка: " + e.message); });
	}

	function probeTunnels() {
		msg("tunnels-msg", "проверяю все туннели… (может занять до 15 с)");
		post("/tunnels/probe").then(function (items) {
			renderTunnels(items);
			msg("tunnels-msg", "проверка завершена");
		}).catch(function (e) { msg("tunnels-msg", "ошибка: " + e.message); });
	}

	var autoOn = false;

	function setAuto(on) {
		post("/tunnels/auto", { on: on ? "1" : "0" }).then(function (r) {
			if (r.ok) { autoOn = !!on; paintAuto(); }
			msg("tunnels-msg", r.ok ? ("авто-выбор " + (on ? "включён" : "выключен")) : "ошибка: " + r.error);
			setTimeout(loadTunnels, 1500);
		}).catch(function (e) { msg("tunnels-msg", "ошибка: " + e.message); });
	}

	function toggleAuto() { setAuto(!autoOn); }

	function paintAuto() {
		var btn = $("auto-btn");
		if (!btn) return;
		btn.textContent = "АВТО: " + (autoOn ? "ВКЛ" : "ВЫКЛ");
		btn.classList.toggle("important", autoOn);
	}

	// ---- runtime settings (probe interval + monitor toggles) --------------
	var monGraphOn = true, monFlowsOn = true;

	function applyMonVisibility(graph, flows) {
		var cw = $("mon-chart-wrap");
		if (cw) cw.style.display = graph ? "block" : "none";
		var fc = $("mon-flows-card");
		if (fc) fc.style.display = flows ? "block" : "none";
	}

	function loadSettings() {
		return api("/settings").then(function (s) {
			if ($("f_probe_interval") && document.activeElement !== $("f_probe_interval"))
				$("f_probe_interval").value = s.probe_interval;
			monGraphOn = s.mon_graph !== false;
			monFlowsOn = s.mon_flows !== false;
			if ($("mon-graph-on")) $("mon-graph-on").checked = monGraphOn;
			if ($("mon-flows-on")) $("mon-flows-on").checked = monFlowsOn;
			applyMonVisibility(monGraphOn, monFlowsOn);
		}).catch(function () {});
	}

	function saveProbeInterval() {
		var input = $("f_probe_interval");
		if (!input) return;
		var v = parseInt(input.value, 10);
		if (!isFinite(v) || v < 30) { msg("probe-msg", "минимум 30 секунд"); return; }
		if (v > 86400) { msg("probe-msg", "максимум 86400 секунд"); return; }
		msg("probe-msg", "сохраняю…");
		post("/settings", { probe_interval: v }).then(function (s) {
			if (!s.ok) { msg("probe-msg", "ошибка: " + (s.error || "?")); return; }
			input.value = s.probe_interval;
			msg("probe-msg", "интервал: " + s.probe_interval + " с");
		}).catch(function (e) { msg("probe-msg", "ошибка: " + e.message); });
	}

	function saveMonSettings() {
		var data = {};
		if ($("mon-graph-on")) data.mon_graph = $("mon-graph-on").checked ? "1" : "0";
		if ($("mon-flows-on")) data.mon_flows = $("mon-flows-on").checked ? "1" : "0";
		msg("mon-settings-msg", "сохраняю…");
		post("/settings", data).then(function (s) {
			if (!s.ok) { msg("mon-settings-msg", "ошибка: " + (s.error || "?")); return; }
			monGraphOn = s.mon_graph !== false;
			monFlowsOn = s.mon_flows !== false;
			applyMonVisibility(monGraphOn, monFlowsOn);
			msg("mon-settings-msg", "сохранено");
			if (monData) renderMonitor();
		}).catch(function (e) { msg("mon-settings-msg", "ошибка: " + e.message); });
	}

	// ---- routing ----------------------------------------------------------
	function dnsHosts(list) {
		if (!list) return "";
		return list.split(",")
			.map(function (u) { return u.trim().replace(/^https?:\/\//, "").replace(/\/dns-query$/, ""); })
			.filter(function (u) { return u; })
			.join(", ");
	}

	function fillRouting(s) {
		if ($("f_mode")) $("f_mode").value = (s.dns_mode === "router" && s.mode === "split") ? "off" : s.mode;
		var dnsSelect = $("f_dns_mode");
		if (dnsSelect) dnsSelect.value = s.dns_mode || "doh-listed";
		routingLoaded = true;
		var box = $("dns-info");
		if (!box) return;
		var rdns = (s.router_dns && s.router_dns.length) ? s.router_dns.join(", ") : "роутера";
		var h = "";
		var dnsMode = s.dns_mode || "doh-listed";
		if (dnsMode === "doh-all") {
			h += "<div><b>Политика:</b> DoH для всех DNS-запросов (" + esc(dnsHosts(s.doh)) + "). При сбое DoH запрос идёт по TCP через туннель, без UDP-fallback.</div>";
			h += "<div><b>Списочные домены:</b> A-ответы DoH маркируются в proxyset и идут через туннель.</div>";
		} else if (dnsMode === "doh-listed") {
			h += "<div><b>Политика:</b> DoH только для совпавших доменов; остальные идут напрямую по UDP к " + esc(s.upstream || "резолверу роутера") + ".</div>";
			h += "<div><b>Списочные домены:</b> A-ответы DoH маркируются в proxyset и идут через туннель.</div>";
		} else {
			h += "<div><b>Политика:</b> системный DNS OpenWrt (" + esc(rdns) + "); локальный DNS и DoH отключены.</div>";
			h += "<div class='sub'>Маршрутизация по спискам отключена; можно выбрать «Глобальный» или «Выключен».</div>";
		}
		if (s.mode !== "split" && dnsMode !== "router") {
			h += "<div class='sub'>Выбранная политика DNS применяется в режиме «По спискам»; сейчас DNS идёт через роутер.</div>";
		}
		if (s.mode === "split" && dnsMode !== "router") {
			h += "<div><b>Локальный DNS-прокси:</b> " + esc(s.dns || "—") + " <span class='on'>включён</span></div>";
			if (s.drop6) h += "<div class='sub'>IPv6 не проксируется: AAAA-запросы для списочных доменов отбрасываются.</div>";
		} else if (s.mode === "global") {
			h += "<div class='sub'>Режим «Глобальный»: весь TCP-трафик маршрутизируется через туннель.</div>";
		} else if (s.mode === "off") {
			h += "<div class='sub'>Маршрутизация через туннель выключена.</div>";
		}
		box.innerHTML = h;
	}

	function saveRouting() {
		var mode = $("f_mode").value;
		var dnsMode = $("f_dns_mode").value;
		if (dnsMode === "router" && mode === "split") {
			// The server enforces this invariant too: system DNS has no local
			// proxy to answer list-based routing.
			mode = "off";
			$("f_mode").value = "off";
			msg("route-info", "системный DNS отключил маршрутизацию по спискам");
		}
		if (!routingLoaded) {
			// The select still shows its default value until /api/status arrives;
			// saving it would silently switch the mode.
			msg("route-info", "загружаю настройки…");
			api("/status").then(fillRouting).catch(function () {});
			return;
		}
		var finished = false;
		function finish(text) {
			if (finished) return;
			finished = true;
			msg("route-info", text);
		}
		// The daemon restarts itself right after saving, so the HTTP response may
		// never arrive and the API stays down for a while. Wait for it instead of
		// showing "Failed to fetch".
		function waitBack(tries, elapsed) {
			api("/status").then(function (s) {
				if (s.mode !== mode) throw new Error("restarting");
				finish("применено, обновляю страницу…");
				setTimeout(function () { location.reload(); }, 400);
			}).catch(function () {
				if (tries <= 0) { finish("демон не отвечает — откройте вкладку «Лог»"); return; }
				msg("route-info", "применяю, ждём перезапуск… " + elapsed + " с");
				setTimeout(function () { waitBack(tries - 1, elapsed + 1); }, 1000);
			});
		}
		msg("route-info", "сохраняю…");
		post("/save", { mode: mode, dns_mode: dnsMode }).then(function (r) {
			if (!r.ok) { finish("ошибка: " + (r.error || "?")); return false; }
			msg("route-info", "применяю, ждём перезапуск…");
			return true;
		}).catch(function () {
			// Connection reset by the restart: expected, keep waiting.
			msg("route-info", "применяю, ждём перезапуск…");
			return true;
		}).then(function (ok) {
			if (ok !== false) waitBack(150, 1);
		});
	}

	// Save only the DNS mode; the route mode stays as selected. The backend
	// re-applies the whole config, so the daemon restarts and the page reloads.
	function saveDNS() {
		var dnsMode = $("f_dns_mode").value;
		var mode = $("f_mode").value;
		if (!routingLoaded) {
			msg("dns-msg", "загружаю настройки…");
			api("/status").then(fillRouting).catch(function () {});
			return;
		}
		// With system DNS (router) there is no local resolver for list routing,
		// so the backend forces the mode to "off" — mirror that in the button.
		var sendMode = (dnsMode === "router" && mode === "split") ? "off" : mode;
		var finished = false;
		function finish(text) {
			if (finished) return;
			finished = true;
			msg("dns-msg", text);
		}
		function waitBack(tries, elapsed) {
			api("/status").then(function (s) {
				if (s.dns_mode !== dnsMode) throw new Error("restarting");
				finish("применено, обновляю страницу…");
				setTimeout(function () { location.reload(); }, 400);
			}).catch(function () {
				if (tries <= 0) { finish("демон не отвечает — откройте вкладку «Лог»"); return; }
				msg("dns-msg", "применяю, ждём перезапуск… " + elapsed + " с");
				setTimeout(function () { waitBack(tries - 1, elapsed + 1); }, 1000);
			});
		}
		msg("dns-msg", "сохраняю…");
		post("/save", { mode: sendMode, dns_mode: dnsMode }).then(function (r) {
			if (!r.ok) { finish("ошибка: " + (r.error || "?")); return false; }
			msg("dns-msg", "применяю, ждём перезапуск…");
			return true;
		}).catch(function () {
			msg("dns-msg", "применяю, ждём перезапуск…");
			return true;
		}).then(function (ok) {
			if (ok !== false) waitBack(150, 1);
		});
	}

	function renderLists(L) {
		var box = $("lists");
		if (!box) return;
		box.textContent = "";
		var table = el("table");
		var head = el("tr");
		["", "Список", "Статус", "CIDR"].forEach(function (h) { head.appendChild(el("th", "", h)); });
		table.appendChild(head);
		(L || []).forEach(function (l) {
			var tr = el("tr");
			var td = el("td");
			var cb = document.createElement("input");
			cb.type = "checkbox";
			cb.checked = !!l.enabled;
			cb.setAttribute("data-name", l.name);
			td.appendChild(cb);
			tr.appendChild(td);
			var tdName = el("td");
			tdName.appendChild(document.createTextNode(l.title || l.name));
			tdName.appendChild(el("span", "sub", "  " + l.name));
			tr.appendChild(tdName);
			var tdSt = el("td");
			if (l.loaded) tdSt.appendChild(el("span", "tag ok", "активен " + l.count));
			else if (l.updated) tdSt.appendChild(el("span", "tag disabled", "не загружен"));
			else tdSt.appendChild(el("span", "sub", "—"));
			tr.appendChild(tdSt);
			tr.appendChild(el("td", "sub", l.cidrs ? String(l.cidrs) : "—"));
			table.appendChild(tr);
		});
		box.appendChild(table);
		var on = 0;
		(L || []).forEach(function (l) { if (l.enabled) on++; });
		msg("lists-summary", (L && L.length) ? ("включено " + on + " из " + L.length) : "");
	}

	function loadLists() {
		return api("/lists").then(renderLists).catch(function (e) {
			msg("lists-msg", "ошибка: " + e.message);
		});
	}

	function saveLists() {
		var picked = [];
		var cbs = document.querySelectorAll("#lists input[type=checkbox]");
		for (var i = 0; i < cbs.length; i++)
			if (cbs[i].checked) picked.push(cbs[i].getAttribute("data-name"));
		msg("lists-msg", "сохраняю…");
		post("/listsave", { enabled: picked.join(",") }).then(function (r) {
			var extra = r.fetched ? " · скачано: " + JSON.stringify(r.fetched) : "";
			msg("lists-msg", r.ok ? "готово" + extra : "ошибка: " + r.error);
			refreshStatus();
		}).catch(function (e) { msg("lists-msg", "ошибка: " + e.message); });
	}

	function updateLists() {
		msg("lists-msg", "обновляю из GitHub…");
		var wrap = $("upd-wrap"), bar = $("upd-bar"), txt = $("upd-text");
		if (wrap) wrap.style.display = "block";
		function draw(st) {
			if (!wrap) return;
			var total = st.total || 1;
			var pct = Math.round(100 * (st.done || 0) / total);
			if (!st.running) pct = 100;
			if (bar) bar.style.width = pct + "%";
			if (txt) {
				if (st.running) txt.textContent = "скачиваю: " + (st.current || "…") + " (" + (st.done || 0) + "/" + (st.total || 0) + ")";
				else txt.textContent = st.error ? st.error : "готово";
			}
		}
		post("/update").then(function (r) {
			if (!r.ok) { msg("lists-msg", "ошибка: " + (r.error || "?")); return; }
			var poll = setInterval(function () {
				api("/update/status").then(function (st) {
					draw(st);
					if (!st.running) {
						clearInterval(poll);
						msg("lists-msg", st.error ? st.error : "списки обновлены");
						loadLists();
						refreshStatus();
						setTimeout(function () { if (wrap) wrap.style.display = "none"; }, 2500);
					}
				}).catch(function (e) {
					clearInterval(poll);
					msg("lists-msg", "ошибка: " + e.message);
				});
			}, 700);
		}).catch(function (e) { msg("lists-msg", "ошибка: " + e.message); });
	}

	// ---- custom domains / IPs ---------------------------------------------
	function loadCustom() {
		return api("/custom").then(function (r) {
			if ($("f_custom_dom")) $("f_custom_dom").value = r.domains || "";
			if ($("f_custom_ips")) $("f_custom_ips").value = r.ips || "";
		}).catch(function (e) { msg("custom-msg", "ошибка: " + e.message); });
	}

	function saveCustom() {
		msg("custom-msg", "сохраняю…");
		post("/custom", {
			domains: $("f_custom_dom").value,
			ips: $("f_custom_ips").value,
		}).then(function (r) {
			msg("custom-msg", r.ok ? ("сохранено: " + r.domains + " дом., " + r.cidrs + " IP/CIDR · применяется") : "ошибка: " + r.error);
		}).catch(function (e) { msg("custom-msg", "ошибка: " + e.message); });
	}

	// ---- collapsible cards ------------------------------------------------
	function toggleFold(id, force) {
		var box = $("fold-" + id), ico = $("fold-" + id + "-ico");
		if (!box) return;
		var open = (force != null) ? force : (box.style.display === "none");
		box.style.display = open ? "block" : "none";
		if (ico) ico.textContent = open ? "▾" : "▸";
		try { localStorage.setItem("vless.fold." + id, open ? "1" : "0"); } catch (e) {}
	}

	function restoreFolds() {
		["lists", "devices"].forEach(function (id) {
			var want = null;
			try { want = localStorage.getItem("vless.fold." + id); } catch (e) {}
			if (want === "1") toggleFold(id, true);
			else if (want === "0") toggleFold(id, false);
		});
	}

	// ---- per-device routing ----------------------------------------------
	var MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;

	function splitMACs(text) {
		var out = [];
		(text || "").split(/[\s,;]+/).forEach(function (s) {
			s = s.trim().toLowerCase().replace(/-/g, ":");
			if (MAC_RE.test(s) && out.indexOf(s) < 0) out.push(s);
		});
		return out;
	}

	function devRule(mac) {
		if (splitMACs($("f_dev_direct").value).indexOf(mac) >= 0) return "direct";
		if (splitMACs($("f_dev_proxy").value).indexOf(mac) >= 0) return "proxy";
		return "";
	}

	function renderDevices(r) {
		var dEl = $("f_dev_direct"), pEl = $("f_dev_proxy");
		if (dEl && document.activeElement !== dEl) dEl.value = r.direct || "";
		if (pEl && document.activeElement !== pEl) pEl.value = r.proxy || "";

		var nd = splitMACs($("f_dev_direct").value).length;
		var np = splitMACs($("f_dev_proxy").value).length;
		var summary = nd + " напрямую, " + np + " через туннель";
		if (r.mode === "off") summary = "туннель выключен";
		msg("dev-summary", "(" + summary + ")");

		var box = $("dev-list");
		if (!box) return;
		box.textContent = "";
		var devs = r.devices || [];
		if (!devs.length) {
			box.textContent = "Пока нет DHCP-аренд и ARP-записей — список появится, когда устройства выйдут в сеть.";
			return;
		}
		var table = el("table");
		var head = el("tr");
		["Устройство", "IP", "MAC", "Маршрут"].forEach(function (h) { head.appendChild(el("th", "", h)); });
		table.appendChild(head);
		devs.forEach(function (d) {
			var rule = devRule(d.mac);
			var tr = el("tr");
			tr.appendChild(el("td", "", d.host || "без имени"));
			tr.appendChild(el("td", "sub", d.ip || "—"));
			tr.appendChild(el("td", "sub", d.mac));

			var tdSel = el("td", "");
			var sel = document.createElement("select");
			sel.style.width = "auto";
			sel.style.minWidth = "140px";
			[["", "по спискам"], ["direct", "напрямую"], ["proxy", "через туннель"]].forEach(function (o) {
				var op = document.createElement("option");
				op.value = o[0];
				op.textContent = o[1];
				if (o[0] === rule) op.selected = true;
				sel.appendChild(op);
			});
			sel.addEventListener("change", function () { setDevice(d.mac, sel.value); });
			tdSel.appendChild(sel);
			tr.appendChild(tdSel);
			table.appendChild(tr);
		});
		box.appendChild(table);
	}

	function loadDevices() {
		return api("/devices").then(renderDevices).catch(function (e) {
			msg("dev-msg", "ошибка: " + e.message);
		});
	}

	function saveDevices() {
		msg("dev-msg", "сохраняю…");
		post("/devices", {
			direct: $("f_dev_direct").value,
			proxy: $("f_dev_proxy").value,
		}).then(function (r) {
			if (!r.ok) { msg("dev-msg", "ошибка: " + (r.error || "?")); return; }
			var t = "сохранено: напрямую " + r.direct + ", через туннель " + r.proxy;
			t += (r.mode === "off") ? " · применится при включении туннеля" : " · правила применены";
			msg("dev-msg", t);
			loadDevices();
		}).catch(function (e) { msg("dev-msg", "ошибка: " + e.message); });
	}

	function setDevice(mac, rule) {
		var d = splitMACs($("f_dev_direct").value);
		var p = splitMACs($("f_dev_proxy").value);
		d = d.filter(function (m) { return m !== mac; });
		p = p.filter(function (m) { return m !== mac; });
		if (rule === "direct") d.push(mac);
		if (rule === "proxy") p.push(mac);
		$("f_dev_direct").value = d.join("\n");
		$("f_dev_proxy").value = p.join("\n");
		saveDevices();
	}

	// ---- monitor ----------------------------------------------------------
	var monData = null;

	function fmtBytes(n) {
		n = Number(n) || 0;
		if (n < 1024) return n + " Б";
		var u = ["КБ", "МБ", "ГБ", "ТБ"], i = -1;
		do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
		return (n >= 100 ? n.toFixed(0) : n >= 10 ? n.toFixed(1) : n.toFixed(2)) + " " + u[i];
	}
	function fmtRate(n) { return fmtBytes(n) + "/с"; }
	function fmtAge(s) {
		s = Number(s) || 0;
		if (s < 60) return s + " с";
		if (s < 3600) return Math.floor(s / 60) + " мин";
		return Math.floor(s / 3600) + " ч " + (Math.floor(s / 60) % 60) + " мин";
	}

	function cssVar(name, fallback) {
		var v = getComputedStyle(document.documentElement).getPropertyValue(name);
		return (v && v.trim()) || fallback;
	}

	// renderChart draws the last 5 minutes: download above the axis, upload below.
	function renderChart(series) {
		var cv = $("mon-chart");
		if (!cv || !cv.getContext) return;
		var dpr = window.devicePixelRatio || 1;
		var w = cv.clientWidth || 860, h = 170;
		if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
			cv.width = Math.round(w * dpr);
			cv.height = Math.round(h * dpr);
		}
		var g = cv.getContext("2d");
		g.setTransform(dpr, 0, 0, dpr, 0, 0);
		g.clearRect(0, 0, w, h);

		var pad = 6, mid = h / 2;
		var max = 1;
		(series || []).forEach(function (p) { max = Math.max(max, p.up || 0, p.down || 0); });

		g.strokeStyle = cssVar("--border-color-low", "#444");
		g.lineWidth = 1;
		g.beginPath();
		g.moveTo(0, mid + 0.5);
		g.lineTo(w, mid + 0.5);
		g.stroke();

		if (!series || series.length < 2) return;
		var n = series.length;
		var step = (w - pad * 2) / Math.max(1, n - 1);
		function trace(key, sign, color, fill) {
			g.beginPath();
			g.moveTo(pad, mid);
			series.forEach(function (p, i) {
				var y = mid - sign * ((p[key] || 0) / max) * (mid - pad);
				g.lineTo(pad + i * step, y);
			});
			g.lineTo(pad + (n - 1) * step, mid);
			g.closePath();
			if (fill) {
				g.globalAlpha = 0.18;
				g.fillStyle = color;
				g.fill();
				g.globalAlpha = 1;
			}
			g.strokeStyle = color;
			g.lineWidth = 1.6;
			g.stroke();
		}
		trace("down", 1, cssVar("--success-color-high", "#2ecc71"), true);
		trace("up", -1, cssVar("--primary-color-high", "#4b8bf5"), true);
	}

	function renderMonitor() {
		var d = monData;
		if (!d) return;
		if (typeof d.mon_graph === "boolean") monGraphOn = d.mon_graph;
		if (typeof d.mon_flows === "boolean") monFlowsOn = d.mon_flows;
		if ($("mon-graph-on")) $("mon-graph-on").checked = monGraphOn;
		if ($("mon-flows-on")) $("mon-flows-on").checked = monFlowsOn;
		applyMonVisibility(monGraphOn, monFlowsOn);
		var total = d.total || {}, rate = d.rate || {};
		msg("mon-summary", d.mode === "off" ? "(туннель выключен)" : "");
		var tot = $("mon-total");
		if (tot) {
			tot.innerHTML = "<b>Всего:</b> " + fmtBytes(total.down) + " ↓ / " + fmtBytes(total.up) + " ↑" +
				" · <b>сейчас:</b> " + fmtRate(rate.down) + " ↓ / " + fmtRate(rate.up) + " ↑" +
				" · <b>активных соединений:</b> " + (d.conns || 0);
		}
		var lg = $("mon-legend");
		if (lg && monGraphOn) {
			var peak = 0;
			(d.series || []).forEach(function (p) { peak = Math.max(peak, p.down || 0, p.up || 0); });
			lg.innerHTML = "<span style='color:var(--success-color-high)'>■</span> скачивание &nbsp; " +
				"<span style='color:var(--primary-color-high)'>■</span> отдача &nbsp; " +
				"<span class='sub'>за последние " + Math.round((d.series || []).length * 2 / 60 * 10) / 10 + " мин" +
				(peak ? " · пик " + fmtRate(peak) : "") + "</span>";
		}

		if (monGraphOn) renderChart(d.series);

		// devices
		var dv = $("mon-devs");
		if (dv) {
			dv.textContent = "";
			var devs = d.devices || [];
			if (!devs.length) {
				dv.textContent = "Пока нет трафика через туннель.";
			} else {
				var t = el("table");
				var head = el("tr");
				["Устройство", "IP", "MAC", "Скачано", "Отдано", "Сейчас", "Соединений"].forEach(function (x) {
					head.appendChild(el("th", "", x));
				});
				t.appendChild(head);
				var maxD = 1;
				devs.forEach(function (x) { maxD = Math.max(maxD, (x.down || 0) + (x.up || 0)); });
				devs.forEach(function (x) {
					var tr = el("tr");
					tr.appendChild(el("td", "", x.host || (x.mac ? "без имени" : "роутер")));
					tr.appendChild(el("td", "sub", x.ip || "—"));
					tr.appendChild(el("td", "sub", x.mac || "—"));
					var tdD = el("td", "", fmtBytes(x.down));
					var bar = el("div");
					bar.style.cssText = "height:3px;margin-top:3px;border-radius:2px;background:var(--success-color-high);width:" +
						Math.max(2, Math.round(((x.down || 0) + (x.up || 0)) / maxD * 100)) + "%";
					tdD.appendChild(bar);
					tr.appendChild(tdD);
					tr.appendChild(el("td", "", fmtBytes(x.up)));
					tr.appendChild(el("td", "sub", (x.rate_down || x.rate_up)
						? ((x.rate_down ? fmtRate(x.rate_down) + " ↓ " : "") + (x.rate_up ? fmtRate(x.rate_up) + " ↑" : "")).trim()
						: "—"));
					tr.appendChild(el("td", "sub", String(x.conns || 0)));
					t.appendChild(tr);
				});
				dv.appendChild(t);
			}
			msg("mon-dev-summary", "(" + devs.length + ")");
		}

		// flows
		var fv = monFlowsOn ? $("mon-flows") : null;
		if (fv) {
			var q = ($("mon-filter") && $("mon-filter").value || "").trim().toLowerCase();
			var openOnly = $("mon-open-only") && $("mon-open-only").checked;
			var rows = (d.flows || []).filter(function (f) {
				if (openOnly && !f.open) return false;
				if (!q) return true;
				var hay = (f.host || "") + " " + (f.device || "") + " " + (f.mac || "") + " " +
					(f.name || "") + " " + (f.target || "");
				return hay.toLowerCase().indexOf(q) >= 0;
			});
			fv.textContent = "";
			if (!rows.length) {
				fv.textContent = q || openOnly ? "Ничего не найдено." : "Пока нет соединений через туннель.";
			} else {
				var ft = el("table");
				var fh = el("tr");
				["Устройство", "Назначение", "Скачано", "Отдано", "Длительность"].forEach(function (x) {
					fh.appendChild(el("th", "", x));
				});
				ft.appendChild(fh);
				rows.slice(0, 200).forEach(function (f) {
					var tr = el("tr");
					var tdDev = el("td", "");
					tdDev.appendChild(document.createTextNode(f.host || (f.mac ? "без имени" : "роутер")));
					tdDev.appendChild(el("span", "sub", "  " + (f.device || "")));
					tr.appendChild(tdDev);
					var tdT = el("td", "");
					var name = f.name || "";
					if (name) {
						tdT.appendChild(document.createTextNode(name + " "));
						tdT.appendChild(el("span", "sub", f.target || ""));
					} else {
						tdT.appendChild(document.createTextNode(f.target || "—"));
					}
					if (f.open) tdT.appendChild(el("span", "tag ok", " актив"));
					tr.appendChild(tdT);
					tr.appendChild(el("td", "", fmtBytes(f.down)));
					tr.appendChild(el("td", "", fmtBytes(f.up)));
					tr.appendChild(el("td", "sub", fmtAge(f.age)));
					ft.appendChild(tr);
				});
				fv.appendChild(ft);
			}
			msg("mon-flow-summary", "(" + rows.length + " из " + (d.flows || []).length + ")");
		}
	}

	function loadMonitor() {
		return api("/monitor").then(function (d) {
			monData = d;
			renderMonitor();
		}).catch(function (e) {
			var fv = $("mon-flows");
			if (fv) fv.textContent = "ошибка: " + e.message;
		});
	}

	// ---- log --------------------------------------------------------------
	function loadLog() {
		return api("/log?n=120").then(function (r) {
			var box = $("log-box");
			if (box) box.textContent = r.lines && r.lines.length ? r.lines.join("\n") : "(пусто)";
		}).catch(function (e) {
			var box = $("log-box");
			if (box) box.textContent = "ошибка: " + e.message;
		});
	}

	// ---- boot -------------------------------------------------------------
	// LuCI runs each API request as a separate ucode process. Run the initial
	// and periodic requests one after another so a small router never has to
	// handle six controller processes at once.
	function chain(tasks) {
		return tasks.reduce(function (p, fn) {
			return p.then(function () { return Promise.resolve().then(fn); });
		}, Promise.resolve());
	}

	function boot() {
		restoreFolds();
		chain([
			refreshStatus,
			function () { return api("/status").then(fillRouting).catch(function () {}); },
			loadTunnels,
			loadSubscriptions,
			loadSettings,
			loadLog,
			loadCustom,
			loadDevices
		]);
		setInterval(function () {
			// don't hammer the router when the tab is hidden
			if (document.hidden) return;
			chain([
				refreshStatus,
				function () {
					var tun = document.querySelector('[data-pane="tunnels"]');
					if (tun && tun.style.display !== "none") return loadTunnels();
				},
				function () {
					var mon = document.querySelector('[data-pane="monitor"]');
					if (mon && mon.style.display !== "none") return loadMonitor();
				}
			]);
		}, 4000);
	}

	window.switchTab = switchTab;
	window.testT = testTunnel;
	window.addTunnel = addTunnel;
	window.addSubscription = addSubscription;
	window.refreshSubscription = refreshSubscription;
	window.setSubscriptionInterval = setSubscriptionInterval;
	window.deleteSubscription = deleteSubscription;
	window.deleteTunnel = deleteTunnel;
	window.deleteSelectedTunnels = deleteSelectedTunnels;
	window.setTunnelSort = setTunnelSort;
	window.selectTunnel = selectTunnel;
	window.probeTunnels = probeTunnels;
	window.setAuto = setAuto;
	window.toggleAuto = toggleAuto;
	window.saveRouting = saveRouting;
	window.saveLists = saveLists;
	window.updateLists = updateLists;
	window.saveCustom = saveCustom;
	window.toggleFold = toggleFold;
	window.saveDevices = saveDevices;
	window.loadMonitor = loadMonitor;
	window.renderMonitor = renderMonitor;
	window.saveProbeInterval = saveProbeInterval;
	window.saveMonSettings = saveMonSettings;
	window.loadLog = loadLog;

	if (document.readyState === "loading")
		document.addEventListener("DOMContentLoaded", boot);
	else
		boot();
})();
