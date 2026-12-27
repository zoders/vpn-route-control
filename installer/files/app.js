const $ = (id) => document.getElementById(id);

const login = $("login");
const dash = $("dash");
const cards = $("cards");
let cardSig = "";
let libraryPath = "/api/configs";
let selectedXray = "";
let routeRevision = "";
let deleteRevision = "";
const clientNames = { vpn: "AmneziaWG", xray: "Xray" };

function otherClientActive() {
  const tabMode = libraryPath === "/api/xray" ? "xray" : "vpn";
  return splitTunnelMode !== "direct" && splitTunnelMode !== tabMode;
}

function showSwitching() {
  routeRevision = "";
  cardSig = "";
  $("pill-text").textContent = "Переключение…";
  $("pill").classList.add("wait");
  $("tunnel-toggle").disabled = true;
  $("ping").disabled = true;
  cards.querySelectorAll("button").forEach(el => { el.disabled = true; });
}

async function changeRoute(path, id, message, method = "POST", revision = routeRevision) {
  if (applyingId || !revision) return;
  applyingId = id;
  ++pollSequence;
  showSwitching();
  try {
    const result = await api(path, { method, revision });
    toast(result.unchanged ? "Маршрут уже выбран" : message);
  } catch (error) {
    toast(error.message, true);
  } finally {
    applyingId = "";
    await tick();
  }
}
let pollSequence = 0;

function renderProfile(info) {
  const box = document.createElement("section");
  box.className = "preview profile";
  function row(label, value) {
    const line = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = label;
    const detail = document.createElement("span");
    detail.textContent = value;
    line.append(title, detail);
    box.append(line);
  }
  info.nodes.forEach(node => row(node.tag || "VLESS", [node.endpoint, node.network, node.security].join(" · ")));
  row("Входы файла", info.inputs.join(", ") || "Нет");
  row("Выходы", info.outputs.map(o => [o.tag, o.protocol].filter(Boolean).join(" → ")).join(", "));
  row("DNS", "Серверов в профиле · " + info.dns);
  row("Маршрутизация", info.strategy);
  info.rules.slice(0, 100).forEach((rule, index) => {
    const labels = { network: "Сеть", protocol: "Протокол", domain: "Домены", ip: "IP", port: "Порт", source: "Источник", inboundTag: "Вход" };
    const conditions = rule.conditions.map(c => labels[c.field] + " · " + c.value);
    row("Правило " + (index + 1), (conditions.join(" / ") || "Другие условия") + " → " + rule.target);
  });
  if (info.rules.length > 100) row("Ещё правил", info.rules.length - 100);
  return box;
}
let applyingId = "";
let renameId = "";
let deleteId = "";
let pollTimer = 0;
let splitState = null;
let splitBusy = false;
let splitTunnelMode = "vpn";

function toast(text, bad) {
  const el = $("toast");
  el.textContent = text;
  el.classList.toggle("bad", !!bad);
  el.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => el.classList.remove("show"), 4600);
}

async function api(path, options) {
  const opts = options || {};
  const headers = {};
  if (opts.revision) headers["X-Route-Revision"] = opts.revision;
  const hasBody = opts.body && Object.keys(opts.body).length > 0;
  if (hasBody) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method: opts.method || "GET",
    headers,
    body: hasBody ? JSON.stringify(opts.body) : undefined,
    credentials: "same-origin",
  });
  let data = {};
  try { data = await res.json(); } catch (_err) { data = {}; }
  if (!res.ok) {
    const error = new Error(data.error || "Не получилось");
    error.status = res.status;
    throw error;
  }
  return data;
}

function showLogin() {
  clearInterval(pollTimer);
  $("password-form").reset();
  $("password-error").textContent = "";
  dash.classList.add("hidden");
  login.classList.remove("hidden");
  $("password").focus();
}

function showDash() {
  login.classList.add("hidden");
  dash.classList.remove("hidden");
}

function fmtBytes(value) {
  if (value == null) return "—";
  const units = ["Б", "КБ", "МБ", "ГБ"];
  let size = value;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  const digits = index === 0 || size >= 10 ? 0 : 1;
  return size.toFixed(digits) + " " + units[index];
}

function devicesLabel(count) {
  const n10 = count % 10;
  const n100 = count % 100;
  let word = "устройств";
  if (n10 === 1 && n100 !== 11) word = "устройство";
  else if (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) word = "устройства";
  return count + " " + word;
}

function fmtDuration(seconds) {
  const whole = Math.max(0, Math.floor(seconds));
  if (whole < 60) return "меньше минуты";
  const minutes = Math.floor(whole / 60);
  if (minutes < 60) return minutes + " мин";
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  if (hours < 48) return rest ? hours + " ч " + rest + " мин" : hours + " ч";
  const days = Math.floor(hours / 24);
  const left = hours % 24;
  return left ? days + " дн " + left + " ч" : days + " дн";
}

function stationLines(station) {
  const where = [];
  if (station.ip) where.push(station.ip);
  if (station.connected_s != null) where.push("в сети " + fmtDuration(station.connected_s));
  const traffic = [];
  if (station.rx != null) traffic.push("приняла " + fmtBytes(station.rx));
  if (station.tx != null) traffic.push("отдала " + fmtBytes(station.tx));
  return [where.join(" · "), traffic.join(", ")].filter(Boolean);
}

function paintClients(wifi) {
  const count = Number.isFinite(wifi.clients) ? wifi.clients : 0;
  const stations = Array.isArray(wifi.stations) ? wifi.stations : [];
  let summary = "—";
  if (!wifi.up) summary = "Точка не раздаёт";
  else if (!count) summary = "Никого нет";
  else summary = devicesLabel(count);
  setText("st-clients", summary);
  const note = $("st-clients-note");
  const noteText = wifi.up && count > 0 && stations.length === 0
    ? "Число подключений есть, а имена и адреса сейчас не прочитались."
    : "";
  note.hidden = !noteText;
  if (note.textContent !== noteText) note.textContent = noteText;
  const list = $("st-clients-list");
  list.replaceChildren();
  stations.forEach((station) => {
    const item = document.createElement("li");
    const who = document.createElement("div");
    who.className = "who";
    who.textContent = station.name || "Без имени";
    item.append(who);
    stationLines(station).forEach((line) => {
      const meta = document.createElement("p");
      meta.className = "meta";
      meta.textContent = line;
      item.append(meta);
    });
    list.append(item);
  });
}

function fmtAge(seconds) {
  if (seconds == null) return "нет";
  if (seconds < 10) return "только что";
  if (seconds < 60) return Math.floor(seconds / 10) * 10 + "+ с назад";
  if (seconds < 3600) return Math.round(seconds / 60) + " мин назад";
  return Math.round(seconds / 3600) + " ч назад";
}

function setText(id, value, tone) {
  const el = $(id);
  const next = value == null || value === "" ? "—" : String(value);
  if (el.textContent !== next) {
    el.textContent = next;
  }
  el.classList.toggle("ok", tone === "ok");
  el.classList.toggle("bad", tone === "bad");
}

function paintStatus(status) {
  splitTunnelMode = status.mode || "vpn";
  if (splitState && !splitBusy) paintSplit(splitState);
  const direct = status.mode === "direct";
  const xray = status.mode === "xray";
  const xrayTab = libraryPath === "/api/xray";
  const selected = xrayTab ? selectedXray : status.selected_id;
  document.querySelectorAll(".vpn-only").forEach(el => { el.hidden = xray; });
  const pill = $("pill");
  pill.classList.toggle("ok", !direct && !!status.online);
  pill.classList.toggle("bad", !direct && !status.online);
  pill.classList.toggle("direct", direct);
  pill.classList.remove("wait");
  document.querySelector(".live").classList.toggle("is-online", !direct && !!status.online);
  document.querySelector(".live").classList.toggle("is-direct", direct);
  if (direct) {
    $("pill-text").textContent = "Без VPN";
  } else if (xray) {
    $("pill-text").textContent = status.online ? "Xray запущен" : "Xray недоступен";
  } else if (status.online) {
    $("pill-text").textContent = "AmneziaWG · связь есть";
  } else {
    $("pill-text").textContent = "Нет связи";
  }
  setText("live-name", direct ? "Прямое подключение" : (status.active_name || "Конфиг не выбран"));
  setText("live-endpoint", direct ? "Устройства выходят в интернет через роутер" : (status.endpoint || "сервер не виден"));
  $("ping").hidden = direct;
  $("ping").disabled = false;
  $("tunnel-toggle").hidden = otherClientActive();
  $("client-note").hidden = !otherClientActive();
  $("client-note").textContent = otherClientActive()
    ? "Сейчас работает " + clientNames[status.mode] + ". При переключении он отключится. Если соединение не установится, шлюз попробует вернуть прежний маршрут."
    : "";
  $("tunnel-toggle").textContent = direct ? (selected ? (xrayTab ? "Включить Xray" : "Включить AmneziaWG") : "Добавьте и включите конфиг") : "Выключить " + clientNames[status.mode];
  $("tunnel-toggle").disabled = !!applyingId || (direct && !selected);
  setText("st-hs", fmtAge(status.handshake_age), status.online ? "ok" : "bad");
  setText("st-temp", status.temp_c == null ? "—" : status.temp_c + "°");
  setText("st-rx", fmtBytes(status.rx));
  setText("st-tx", fmtBytes(status.tx));
  setText("st-lan", status.lan_ip || "—");
  const wifi = status.wifi || {};
  const wifiState = wifi.label ? wifi.label.split("·")[0].trim() : (wifi.up ? "Работает" : "Недоступна");
  setText("st-ssid", wifi.ssid || "—");
  setText("st-wifi", wifiState || "—", wifi.up ? "ok" : "bad");
  paintClients(wifi);
}

function button(label, act, className) {
  const el = document.createElement("button");
  el.type = "button";
  el.dataset.act = act;
  el.className = className;
  const iconNames = { activate: "activate", preview: "eye", rename: "pencil", delete: "trash" };
  const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  icon.classList.add("icon");
  icon.setAttribute("aria-hidden", "true");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", "#icon-" + iconNames[act]);
  icon.appendChild(use);
  const text = document.createElement("span");
  text.className = "button-label";
  text.textContent = label;
  el.append(icon, text);
  return el;
}

function paintCards(payload) {
  if (payload.subscriptions) paintSubscriptions(payload);
  const signature = JSON.stringify({
    mode: splitTunnelMode,
    drift: payload.drift,
    selected_id: payload.selected_id,
    items: (payload.items || []).map((item) => [
      item.id, item.name, item.endpoint, item.address, item.active, item.last_result, item.broken,
    ]),
  });
  $("drift").hidden = !payload.drift;
  if (signature === cardSig) return;
  cardSig = signature;
  cards.replaceChildren();
  if (!payload.items || !payload.items.length) {
    const empty = document.createElement("p");
    empty.className = "lede";
    empty.textContent = "Пока пусто. Добавьте файл.";
    cards.appendChild(empty);
    return;
  }
  payload.items.forEach((item) => {
    const card = document.createElement("article");
    card.className = "card";
    card.dataset.id = item.id;
    if (item.active) card.classList.add("is-active");
    if (applyingId === item.id) card.classList.add("is-applying");
    const sheen = document.createElement("i");
    sheen.className = "sheen";
    sheen.setAttribute("aria-hidden", "true");
    const top = document.createElement("div");
    top.className = "card-top";
    const title = document.createElement("h3");
    title.textContent = item.name;
    top.appendChild(title);
    if (item.active) {
      const tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = "Включён";
      top.appendChild(tag);
    } else if (item.id === payload.selected_id) {
      const tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = "На паузе";
      top.appendChild(tag);
    }
    const endpoint = document.createElement("p");
    endpoint.className = "endpoint";
    endpoint.textContent = item.endpoint || "без адреса";
    const address = document.createElement("p");
    address.className = "addr";
    address.textContent = item.address || "";
    if (item.counts) {
      const [nodes, outputs, rules, dns] = item.counts;
      const metrics = document.createElement("div");
      metrics.className = "profile-counts";
      for (const [label, count] of [["Серверы", nodes], ["Выходы", outputs], ["Правила", rules], ["DNS", dns]]) {
        const cell = document.createElement("span");
        const number = document.createElement("b");
        number.textContent = count;
        cell.append(number, label);
        metrics.append(cell);
      }
      address.append(metrics);
    }
    const actions = document.createElement("div");
    actions.className = "card-actions";
    if (!item.active) actions.appendChild(button(otherClientActive() ? "Переключиться" : "Включить", "activate", "pill solid"));
    actions.appendChild(button("Показать", "preview", "pill ghost"));
    actions.appendChild(button("Имя", "rename", "textbtn"));
    actions.appendChild(button("Удалить", "delete", "textbtn"));
    card.append(sheen, top, endpoint, address);
    if (item.last_result && !item.active) {
      const result = document.createElement("p");
      result.className = "result";
      result.textContent = item.last_result;
      card.appendChild(result);
    }
    card.appendChild(actions);
    cards.appendChild(card);
  });
  cards.querySelectorAll("button").forEach((el) => {
    el.disabled = !!applyingId;
  });
}

async function tick() {
  try {
    if (applyingId) return;
    const sequence = ++pollSequence;
    const status = await api("/api/status");
    if (sequence !== pollSequence) return;
    if (status.switching) {
      showSwitching();
      return;
    }
    const configs = await api(libraryPath);
    if (sequence !== pollSequence) return;
    if (libraryPath === "/api/xray") selectedXray = configs.selected_id;
    routeRevision = status.revision;
    paintStatus(status);
    paintCards(configs);
  } catch (error) {
    if (error.status === 401) showLogin();
  }
}

function paintSplit(state) {
  splitState = state;
  const count = state.prefix_count || 0;
  const active = state.enabled && splitTunnelMode === "vpn";
  const label = state.enabled ? (active ? "Включено" : "Ожидает VPN") : "Выключено";
  setText("split-status", label);
  $("split-status").classList.toggle("is-active", active);
  setText("split-info", state.route_mode === "bypass"
    ? "Адреса из списка идут напрямую через роутер. Остальные — через VPN."
    : "Адреса из списка идут через VPN. Остальные — напрямую через роутер.");
  if (!splitBusy) $("split-mode").value = state.route_mode || "vpn_only";
  $("split-toggle").textContent = state.enabled ? "Выключить" : "Включить";
  $("split-toggle").disabled = splitBusy || !count;
  $("split-refresh").disabled = splitBusy;
  $("split-mode").disabled = splitBusy;
  $("split-card")?.classList.toggle("is-busy", splitBusy);
  const source = state.source === "iplist.opencck.org" ? "iplist.opencck.org" : state.source === "file" ? "импортированный JSON" : "";
  const date = state.updated_at ? new Date(state.updated_at).toLocaleDateString("ru-RU") : "";
  setText("split-meta", count
    ? [count.toLocaleString("ru-RU") + " подсетей", source, date].filter(Boolean).join(" · ")
    : "Список пока не загружен");
}

async function loadSplit() {
  try {
    paintSplit(await api("/api/split"));
  } catch (error) {
    if (error.status === 401) showLogin();
    else { $("split-error").hidden = false; setText("split-error", error.message); }
  }
}

async function splitAction(path, body, busyLabel) {
  splitBusy = true;
  $("split-card")?.classList.add("is-busy");
  $("split-toggle").disabled = true;
  $("split-refresh").disabled = true;
  $("split-mode").disabled = true;
  $("split-error").hidden = true;
  if (busyLabel) setText("split-status", busyLabel);
  try {
    const result = await api(path, { method: "POST", body: body || {} });
    splitState = result;
    return result;
  } catch (error) {
    $("split-error").hidden = false;
    setText("split-error", error.message);
    await loadSplit();
    return null;
  } finally {
    splitBusy = false;
    if (splitState) paintSplit(splitState);
  }
}

function startPoll() {
  clearInterval(pollTimer);
  tick();
  pollTimer = setInterval(tick, 3000);
}

function openDialog(id) {
  const dialog = $(id);
  if (!dialog.open) dialog.showModal();
}

function closeDialog(id) {
  const dialog = $(id);
  if (dialog.open) dialog.close();
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("login-error").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: { password: $("password").value } });
    $("password").value = "";
    showDash();
    if (location.hash === "#xray") selectTab("xray");
    cardSig = "";
    startPoll();
    loadSplit();
  } catch (error) {
    $("login-error").textContent = error.message;
    $("login-form").classList.remove("shake");
    void $("login-form").offsetWidth;
    $("login-form").classList.add("shake");
  }
});

$("logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST", body: {} });
  showLogin();
});

$("import-file").addEventListener("change", async () => {
  const file = $("import-file").files[0];
  if (!file) return;
  $("add-text").value = "";
  if (file.size > 3500000) {
    $("add-error").textContent = "Файл больше 3,5 МБ";
    return;
  }
  $("add-error").textContent = "";
  $("add-text").value = await file.text();
});

$("add-dialog").addEventListener("close", () => $("add-form").reset());
$("add-open").addEventListener("click", () => {
  const xray = libraryPath === "/api/xray";
  $("import-file-field").hidden = !xray;
  $("import-note").textContent = xray
    ? "Загрузите JSON Xray или вставьте ссылку VLESS. Шлюз заменит локальные входы профиля на входы для Wi-Fi."
    : "Вставьте файл целиком, как его отдала Amnezia. Ключи останутся только здесь.";
  $("add-text").placeholder = xray ? "vless://… или JSON" : "[Interface]";
  $("add-error").textContent = "";
  openDialog("add-dialog");
  $("add-name").focus();
});
$("add-cancel").addEventListener("click", () => closeDialog("add-dialog"));
$("add-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("add-error").textContent = "";
  try {
    await api(libraryPath, {
      method: "POST",
      body: { name: $("add-name").value, text: $("add-text").value },
    });
    $("add-name").value = "";
    $("add-text").value = "";
    closeDialog("add-dialog");
    cardSig = "";
    toast("Конфиг сохранён");
    tick();
  } catch (error) {
    $("add-error").textContent = error.message;
  }
});

$("ping").addEventListener("click", async () => {
  $("ping").disabled = true;
  try {
    const result = await api("/api/ping", { method: "POST", body: {} });
    toast(result.ok ? "Ответ за " + result.ms + " мс" : "Через туннель нет ответа", !result.ok);
  } catch (error) {
    toast(error.message, true);
  } finally {
    $("ping").disabled = false;
  }
});

$("tunnel-toggle").addEventListener("click", async () => {
  if (!routeRevision || applyingId || otherClientActive()) return;
  const direct = splitTunnelMode === "direct";
  if (!direct && !window.confirm("Выключить " + clientNames[splitTunnelMode] + "? Устройства перейдут на прямое подключение.")) return;
  const enable = libraryPath === "/api/xray" ? libraryPath + "/" + selectedXray + "/activate" : "/api/tunnel/enable";
  await changeRoute(direct ? enable : "/api/tunnel/disable", "toggle", direct ? "VPN включён" : "VPN выключен");
  await loadSplit();
});

$("split-toggle").addEventListener("click", async () => {
  if (!splitState || splitBusy) return;
  const next = !splitState.enabled;
  const result = await splitAction("/api/split/settings", { enabled: next }, "Применяю маршруты…");
  if (result) toast(next ? "Раздельное туннелирование включено" : "Раздельное туннелирование выключено");
});

$("split-mode").addEventListener("change", async (event) => {
  const result = await splitAction("/api/split/settings", { route_mode: event.target.value }, "Меняю маршрут…");
  if (result) toast("Маршрут обновлён");
});

$("split-refresh").addEventListener("click", async () => {
  const result = await splitAction("/api/split/refresh", {}, "Загружаю список…");
  if (result) toast("Список адресов обновлён");
});

$("split-file").addEventListener("change", async (event) => {
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  try {
    if (file.size > 2_000_000) throw new Error("JSON-файл слишком большой");
    const result = await splitAction("/api/split/import", { content: await file.text() }, "Импортирую список…");
    if (result) toast("Список адресов импортирован");
  } catch (error) {
    $("split-error").hidden = false;
    setText("split-error", error.message);
  } finally {
    event.target.value = "";
  }
});

cards.addEventListener("click", async (event) => {
  const target = event.target.closest("button");
  if (!target || applyingId) return;
  const card = target.closest(".card");
  const id = card.dataset.id;
  const act = target.dataset.act;
  if (act === "preview") {
    const existing = card.querySelector(".preview");
    if (existing) {
      existing.remove();
      target.querySelector(".button-label").textContent = "Показать";
      return;
    }
    target.disabled = true;
    try {
      const detail = await api(libraryPath + "/" + id);
      const pre = detail.details ? renderProfile(detail.details) : document.createElement("pre");
      if (!detail.details) {
        pre.className = "preview";
        pre.textContent = detail.preview || "";
      }
      card.insertBefore(pre, card.querySelector(".card-actions"));
      target.querySelector(".button-label").textContent = "Скрыть";
    } catch (error) {
      toast(error.message, true);
    } finally {
      target.disabled = false;
    }
    return;
  }
  if (act === "rename") {
    renameId = id;
    $("name-error").textContent = "";
    $("name-input").value = card.querySelector("h3").textContent;
    openDialog("name-dialog");
    $("name-input").focus();
    return;
  }
  if (act === "delete") {
    deleteId = id;
    deleteRevision = routeRevision;
    $("ask-title").textContent = "Удалить конфиг?";
    $("ask-text").textContent = "«" + card.querySelector("h3").textContent + "» пропадёт из списка." + (card.classList.contains("is-active") ? " VPN выключится, устройства перейдут на прямой интернет через роутер." : "");
    openDialog("ask-dialog");
    return;
  }
  if (act === "activate") {
    if (!routeRevision) return;
    if (otherClientActive()) {
      const current = clientNames[splitTunnelMode];
      const next = libraryPath === "/api/xray" ? "Xray" : "AmneziaWG";
      const name = card.querySelector("h3").textContent;
      if (!window.confirm("Отключить " + current + " и включить " + next + " «" + name + "» для всех устройств Wi-Fi?")) return;
    }
    card.classList.add("is-applying");
    target.querySelector(".button-label").textContent = "Включаю…";
    await changeRoute(libraryPath + "/" + id + "/activate", id, "Туннель переключён");
  }
});

$("name-cancel").addEventListener("click", () => closeDialog("name-dialog"));
$("name-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api(libraryPath + "/" + renameId, { method: "PATCH", body: { name: $("name-input").value } });
    closeDialog("name-dialog");
    cardSig = "";
    tick();
  } catch (error) {
    $("name-error").textContent = error.message;
  }
});

$("ask-cancel").addEventListener("click", () => closeDialog("ask-dialog"));
$("ask-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  closeDialog("ask-dialog");
  await changeRoute(libraryPath + "/" + deleteId, deleteId, "Конфиг удалён", "DELETE", deleteRevision);
});

let wifiDirty = false;

function selectTab(name) {
  document.querySelectorAll("[data-tab]").forEach((el) => {
    el.setAttribute("aria-selected", el.dataset.tab === name ? "true" : "false");
  });
  const xray = name === "xray";
  if (xray || name === "home") {
    routeRevision = "";
    $("tunnel-toggle").disabled = true;
    libraryPath = xray ? "/api/xray" : "/api/configs";
    $("library-title").textContent = xray ? "Xray · VLESS" : "Библиотека";
    $("sub-tools").hidden = !xray;
    $("add-open").lastChild.textContent = xray ? "Добавить конфиг" : "Добавить";
    $("library-title").nextElementSibling.textContent = xray ? "Подписки" : "Конфиги";
    $("awg-menu").hidden = xray;
    $("split-card").hidden = xray;
    $("drift").hidden = true;
    cards.replaceChildren();
    cardSig = "";
    tick();
  }
  $("view-home").classList.toggle("hidden", name !== "home" && !xray);
  $("view-net").classList.toggle("hidden", name !== "net");
  $("view-access").classList.toggle("hidden", name !== "access");
  if (name === "net") loadWifi();
  if (name !== "access") {
    $("password-form").reset();
    $("password-error").textContent = "";
  }
  const hash = name === "home" ? "" : "#" + name;
  if (location.hash !== hash) {
    history.replaceState(null, "", hash || location.pathname);
  }
}

async function loadWifi() {
  try {
    const data = await api("/api/wifi");
    if (document.activeElement !== $("ssid")) $("ssid").value = data.ssid || "";
    if (!wifiDirty && document.activeElement !== $("wifi-pass")) {
      $("wifi-pass").value = data.password || "";
    }
  } catch (error) {
    if (error.status === 401) showLogin();
    else $("wifi-error").textContent = error.message;
  }
}

document.querySelectorAll("[data-tab]").forEach((el) => {
  el.addEventListener("click", () => selectTab(el.dataset.tab));
});

$("ssid").addEventListener("input", () => { wifiDirty = true; });
$("wifi-pass").addEventListener("input", () => { wifiDirty = true; });
$("wifi-show").addEventListener("click", () => {
  const input = $("wifi-pass");
  const shown = input.type === "text";
  input.type = shown ? "password" : "text";
  $("wifi-show").textContent = shown ? "Показать" : "Скрыть";
});
$("wifi-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("wifi-error").textContent = "";
  const button = $("wifi-save");
  button.disabled = true;
  button.querySelector(".button-label").textContent = "Перезапускаю Wi-Fi…";
  try {
    const result = await api("/api/wifi", {
      method: "POST",
      body: { ssid: $("ssid").value, password: $("wifi-pass").value },
    });
    wifiDirty = false;
    toast(result.unchanged ? "Имя и пароль уже такие" : "Сеть обновлена. Телефоны зайдут заново");
  } catch (error) {
    $("wifi-error").textContent = error.message;
  } finally {
    button.disabled = false;
    button.querySelector(".button-label").textContent = "Сохранить";
  }
});

$("password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const error = $("password-error");
  error.textContent = "";
  const current = $("current-password").value;
  const next = $("new-password").value;
  const confirmation = $("confirm-password").value;
  if (next !== confirmation) {
    error.textContent = "Новые пароли не совпадают";
    return;
  }
  const button = $("password-save");
  button.disabled = true;
  button.querySelector(".button-label").textContent = "Сохраняю…";
  try {
    await api("/api/password", {
      method: "POST",
      body: {
        current_password: current,
        new_password: next,
        confirm_password: confirmation,
      },
    });
    $("password-form").reset();
    showLogin();
    toast("Пароль изменён. Войдите заново");
  } catch (failure) {
    error.textContent = failure.message;
  } finally {
    button.disabled = false;
    button.querySelector(".button-label").textContent = "Сменить пароль";
  }
});

function shortTrouble(message) {
  const text = String(message || "").replace(/\s+/g, " ").trim();
  if (!text || text.length > 90 || /apt-get|Unpacking|Setting up|Get:|Hit:|Upgrade:/.test(text)) {
    return "Не выполнилось";
  }
  return text;
}

function packageBuild(version) {
  if (!version || version === "(none)") return "—";
  const build = version.match(/~(20\d{2})(\d{2})(\d{2})\d{0,4}(?:\+|~|$)/);
  return build ? `${build[1]}.${build[2]}.${build[3]}` : version.split("~")[0];
}

function paintAmnezia(info) {
  const packages = info.packages || [];
  const updates = packages.filter((item) => item.update);
  const selected = updates.find((item) => item.name === "amneziawg") || updates[0]
    || packages.find((item) => item.name === "amneziawg") || packages[0];
  const names = {
    amneziawg: "Пакет AmneziaWG",
    "amneziawg-tools": "Инструменты AmneziaWG",
    "amneziawg-dkms": "Модуль AmneziaWG",
  };
  const component = selected ? (names[selected.name] || selected.name) : "Пакеты AmneziaWG";
  const report = info.report || null;
  const hasUpdate = updates.length > 0;
  const failed = Boolean(report && report.ok === false);
  $("awg-badge").hidden = !hasUpdate;
  $("awg-menu").classList.toggle("has-update", hasUpdate);
  let caption = "Версии не проверены";
  let sub = component;
  let action = "Проверить";
  if (hasUpdate) {
    caption = "Доступно обновление";
    if (updates.length > 1) sub += ` и ещё ${updates.length - 1}`;
    action = "Обновить";
  } else if (failed) {
    caption = "Обновление не удалось";
    action = "Повторить";
  } else if (info.checked) {
    caption = "Обновлений нет";
  }
  $("awg-state").textContent = caption;
  $("awg-note").textContent = sub;
  for (const [id, version] of [
    ["awg-installed", selected && selected.installed],
    ["awg-available", selected && selected.candidate],
  ]) {
    const el = $(id);
    el.textContent = packageBuild(version);
    el.title = version && version !== "(none)" ? version : "";
  }
  $("awg-act").textContent = action;
  $("awg-act").setAttribute("aria-label", action + " AmneziaWG");
}

function setAmneziaBusy(on) {
  $("awg-act").disabled = on;
  $("awg-glyph").classList.toggle("is-busy", on);
  if (on) $("awg-act").textContent = "Подождите";
}

async function loadAmnezia() {
  try {
    paintAmnezia(await api("/api/amnezia"));
  } catch (error) {
    $("awg-state").textContent = "Не удалось проверить AmneziaWG";
    $("awg-note").textContent = "Попробуйте ещё раз";
    $("awg-act").textContent = "Повторить";
    $("awg-error").hidden = false;
    $("awg-error").textContent = shortTrouble(error.message);
  }
}

$("awg-act").addEventListener("click", async () => {
  const hasUpdate = !$("awg-badge").hidden;
  if (hasUpdate) {
    const agreed = window.confirm("Поставить новую сборку AmneziaWG? Файл туннеля не изменится. Если обновится модуль ядра, связь ненадолго пропадёт.");
    if (!agreed) return;
  }
  setAmneziaBusy(true);
  $("awg-error").hidden = true;
  $("awg-error").textContent = "";
  try {
    if (hasUpdate) {
      const result = await api("/api/amnezia/upgrade", { method: "POST", body: {} });
      paintAmnezia(result);
      toast(result.unchanged ? "Уже стоит последняя сборка" : "AmneziaWG обновлён");
      tick();
    } else {
      paintAmnezia(await api("/api/amnezia/check", { method: "POST", body: {} }));
      toast("Список пакетов Amnezia сверен");
    }
  } catch (error) {
    $("awg-state").textContent = "Не удалось выполнить действие";
    $("awg-note").textContent = "Попробуйте ещё раз";
    $("awg-act").textContent = "Повторить";
    $("awg-error").hidden = false;
    $("awg-error").textContent = shortTrouble(error.message);
  } finally {
    setAmneziaBusy(false);
  }
});

async function boot() {
  document.body.classList.remove("booting");
  try {
    await api("/api/session");
    showDash();
    if (location.hash === "#xray") selectTab("xray");
    startPoll();
    loadAmnezia();
    loadSplit();
    if (location.hash === "#net") selectTab("net");
    if (location.hash === "#access") selectTab("access");
  } catch (_error) {
    showLogin();
  }
}

boot();

// Subscription controls share the existing revision-guarded route switch.
let subPayload, subSignature, editingSub;
function element(tag, cls, text) {
  const el = document.createElement(tag);
  el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}
function action(label, click, cls = "pill ghost") {
  const el = element("button", cls, label);
  el.type = "button";
  el.onclick = click;
  return el;
}
async function subRequest(path, body = {}) {
  const result = await api("/api/xray/subscriptions/" + path, {method:"POST", body});
  await tick();
  return result;
}
function runSub(path, body) {
  return subRequest(path, body).catch(e => toast(e.message, true));
}
function editSub(s) {
  editingSub = s?.id;
  $("sub-title").textContent = s ? "Настройки подписки" : "Добавить подписку";
  $("sub-url").value = "";
  $("sub-url").required = !s;
  $("sub-url").placeholder = s ? "Не менять ссылку" : "https://… или happ://add/…";
  $("sub-alias").value = s?.alias || "";
  $("sub-hours").value = s?.interval || "";
  $("sub-agent").value = s?.agent || "Happ/3.0.0";
  $("sub-auto").checked = s?.auto ?? true;
  $("sub-doh").checked = s?.doh ?? false;
  $("sub-error").textContent = "";
  openDialog("sub-dialog");
}
$("sub-add").onclick = () => editSub();
$("sub-close").onclick = () => closeDialog("sub-dialog");
$("sub-dialog").onclose = () => { $("sub-url").value = ""; };
$("sub-form").onsubmit = async event => {
  event.preventDefault();
  const save = $("sub-save");
  save.disabled = true;
  save.textContent = "Загрузка…";
  try {
    await subRequest("save", {sid:editingSub, url:$("sub-url").value.trim(), alias:$("sub-alias").value,
      interval:Number($("sub-hours").value), agent:$("sub-agent").value, auto:$("sub-auto").checked, doh:$("sub-doh").checked});
    closeDialog("sub-dialog");
    toast("Подписка сохранена");
  } catch (error) {
    $("sub-error").textContent = error.message;
  } finally {
    save.disabled = false;
    save.textContent = "Сохранить";
  }
};
const probeMode = () => $("sub-mode").value;
$("sub-refresh").onclick = () => runSub("refresh");
$("sub-check").onclick = () => runSub("check", {mode:probeMode()});
$("sub-cancel").onclick = () => runSub("cancel");
for (const id of ["sub-search","sub-group","sub-mode","sub-sort","sub-star"]) {
  $(id).oninput = () => paintSubscriptions(subPayload, true);
}
function disclosure(key, open, title) {
  const box = element("details", "sub-box");
  const pref = "xray-open-" + key;
  box.open = localStorage.getItem(pref) === null ? open : localStorage.getItem(pref) === "1";
  const summary = element("summary", "", title);
  box.append(summary);
  box.ontoggle = () => { if (box.isConnected) localStorage.setItem(pref, Number(box.open)); };
  return box;
}
const stamp = sec => new Date(sec*1000).toLocaleString("ru", {dateStyle:"short", timeStyle:"short"});
function usage(head, data) {
  if (!data) return;
  const used = (data.upload || 0) + (data.download || 0);
  const gb = n => (n/1073741824).toLocaleString("ru", {maximumFractionDigits:2}) + " ГиБ";
  if ("upload" in data || "download" in data) {
    head.append(element("p","sub-meta",gb(used) + (data.total ? " из " + gb(data.total) + " · осталось " + gb(Math.max(0,data.total-used)) : " использовано")));
    if (data.total) {
      const bar = element("progress","");
      bar.max = data.total;
      bar.value = used;
      head.append(bar);
    }
  } else if (data.total) head.append(element("p","sub-meta","Лимит " + gb(data.total)));
  if (data.expire && data.expire < 8640000000000) {
    const days = Math.ceil((data.expire*1000-Date.now())/86400000);
    head.append(element("p", days <= 3 ? "result" : "sub-meta", (days>0 ? "До " : "Истекла ") + stamp(data.expire) + (days>0 ? " · " + days + " дн." : "")));
  }
}
function country(name) {
  const flag = name.match(/\p{Regional_Indicator}{2}/u)?.[0];
  if (flag) {
    const code = Array.from(flag, c => String.fromCharCode(c.codePointAt(0)-127397)).join("");
    return flag + " " + new Intl.DisplayNames(["ru"], {type:"region"}).of(code);
  }
  return name.match(/Германия|Россия|Франция|США|Япония|Нидерланды|Финляндия|Польша|Турция|Germany|Netherlands|France|USA|Japan|Russia|Finland|Poland|Turkey/i)?.[0] || "Другие";
}
function serverRow(r, stars) {
  const row = element("article","sub-server" + (r.active ? " selected" : ""));
  const star = stars.includes(r.id);
  const info = element("div","server-title");
  const title = (r.active ? "● " : "") + (/\p{Extended_Pictographic}|\p{Regional_Indicator}/u.test(r.name) ? "" : "◎ ") + r.name;
  info.append(element("b","",title), element("small","",["VLESS", r.network, r.security].join(" · ").toUpperCase()));
  const fav = action(star ? "★" : "☆", () => runSub("star",{id:r.id}), "fav");
  fav.setAttribute("aria-label", star ? "Убрать из избранного" : "В избранное");
  const result = r.checks[probeMode()];
  const method = probeMode() === "tcp" ? "TCP" : "Xray";
  const check = action(method + " " + (!result ? "↻" : result.ms === null ? "×" : result.ms + " мс"),
    () => runSub("check",{mode:probeMode(),id:r.id}), "measure " + (result ? result.ms === null ? "failed" : "passed" : ""));
  check.title = result ? stamp(result.at) + (result.ms === null ? " · Недоступен" : " · Доступен") : "Проверить сервер";
  const connect = action(r.active ? "Активен" : "Включить", () => {
    if (otherClientActive() && !confirm("Переключить Wi-Fi с AmneziaWG на Xray?")) return;
    changeRoute("/api/xray/"+r.id+"/activate",r.id,"Туннель переключён");
  }, "pill ghost");
  connect.disabled = r.active || !!applyingId;
  const detail = element("details","technical");
  detail.append(element("summary","", "Подробности"));
  detail.ontoggle = async () => {
    if (!detail.open || detail.childElementCount > 1) return;
    try {
      detail.append(renderProfile((await api("/api/xray/"+r.id)).details));
      for (const [key,v] of Object.entries(r.checks)) detail.append(element("p","sub-meta",key.toUpperCase()+" · "+stamp(v.at)+" · "+(v.ms===null?"Недоступен":v.ms+" мс")));
    } catch (e) { toast(e.message,true); }
  };
  row.append(fav,info,check,connect,detail);
  return row;
}
function paintSubscriptions(payload, force=false) {
  if (!payload) return;
  subPayload = payload;
  const {subscriptions, stars, probe, held} = payload;
  $("sub-progress").hidden = !probe.running;
  $("sub-progress").firstElementChild.textContent = (probe.mode==="tcp"?"TCP":"Xray")+" · "+probe.done+" / "+probe.total;
  const signature = JSON.stringify([subscriptions,stars,held,applyingId]);
  if (!force && signature === subSignature) return;
  subSignature = signature;
  const root = $("subscriptions");
  root.replaceChildren();
  if (held) root.append(element("p","banner","● "+held+" отсутствует в подписке. Подключение сохранено до переключения."));
  const query = $("sub-search").value.toLowerCase().trim();
  for (const s of subscriptions) {
    const meta = s.meta;
    const active = s.rows.find(r => r.active);
    const box = disclosure(s.id,!meta.collapsed,"");
    if (query || $("sub-star").checked) { box.open = true; box.ontoggle = null; }
    const head = box.firstElementChild;
    head.append(element("strong","", "◈ " + s.title + " · " + s.rows.length));
    if (active) head.append(element("p","passed","● "+active.name));
    usage(head,meta.traffic);
    head.append(element("p","sub-meta", (s.busy ? "Обновляется…" : "Обновлено "+stamp(s.updated)) + (s.auto ? " · каждые "+(s.interval || meta.interval || 12)+" ч" : " · вручную")));
    if (s.error || s.skipped) head.append(element("p","result",s.error || "Пропущено записей · "+s.skipped));
    const menu = element("details","sub-menu");
    menu.append(element("summary","","•••"));
    const options = element("div","sub-actions");
    options.append(action("Настройки",()=>editSub(s)),action("Обновить",()=>runSub("refresh",{sid:s.id})),
      action("Проверить",()=>runSub("check",{mode:probeMode(),sid:s.id})),
      action("Удалить",()=>{if(confirm("Удалить подписку «"+s.title+"»?")) runSub("remove",{sid:s.id});},"pill danger"));
    menu.append(options);
    const wrap = element("section","sub-wrap");
    wrap.append(menu,box);
    root.append(wrap);
    if (meta.announce) box.append(element("p","sub-note",meta.announce));
    const links = element("div","sub-actions");
    for (const [key,label] of [["profile-web-page-url","Кабинет"],["support-url","Поддержка"],["announce-url","Подробнее"]]) {
      if (!meta[key] || !meta[key].startsWith("/api/xray/links/")) continue;
      const link = element("a","",label);
      link.href = meta[key];
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      links.append(link);
    }
    if (links.childElementCount) box.append(links);
    const rows = s.rows.filter(r => (r.name+" "+r.group).toLowerCase().includes(query) && (!$("sub-star").checked || stars.includes(r.id)));
    const latency = r => r.checks[probeMode()]?.ms ?? Infinity;
    if ($("sub-sort").value) rows.sort((a,b)=>latency(a)-latency(b));
    const groups = new Map();
    for (const r of rows) {
      const key = $("sub-group").checked ? country(r.name) : r.group;
      if (!groups.has(key)) {
        const group = key ? disclosure(s.id+"-"+key,true,key) : box;
        if (key) box.append(group);
        groups.set(key,group);
      }
      groups.get(key).append(serverRow(r,stars));
    }
    if (!rows.length) box.append(element("p","sub-meta","Нет совпадений"));
  }
  root.append(element("h3","sub-own","Свои конфигурации"));
}
