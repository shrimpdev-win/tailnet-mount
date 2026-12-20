"use strict";

const $ = id => document.getElementById(id);
const invoke = (command, args) => window.__TAURI__.core.invoke(command, args);
const peers = new Map();
const openPeers = new Set();
const authBusy = new Set();
const pendingListAfterAuth = new Set();
const SHARE_TIMEOUT_MS = 15000;
let state = null;
let serial = 0;
let refreshing = false;
let subscribed = false;
let hiddenSubscribed = false;
let lockSubscribed = false;
let cleanupBusy = false;
let securityBusy = false;
let savingStart = false;
let picking = false;
let highlightedErrors = false;
let hiddenOpen = false;
let listBusy = false;

function node(tag, className = "", text = "") {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text) el.textContent = text;
  return el;
}

function label(el, value) {
  if (el.textContent !== value) el.textContent = value;
}

function titled(el, value) {
  label(el, value);
  el.title = value;
}

function button(text, className = "", click) {
  const el = node("button", className, text);
  el.type = "button";
  if (click) el.onclick = click;
  return el;
}

const paths = {
  auto: "M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18M12 3v18M15 7v10m3-7v4",
  light: "M12 7a5 5 0 1 0 0 10 5 5 0 1 0 0-10M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
  dark: "M20.5 14A9 9 0 0 1 10 3.5 9 9 0 1 0 20.5 14Z",
  hide: "M6 6l12 12M6 18 18 6",
  settings: "M10 2h4l.6 2.6 2 .9 2.3-1.2 2.3 3.5-1.9 1.9.3 2.3 2.4 1.4-1.2 4-2.8-.2-1.6 1.6.1 2.5-4.1.7-1.3-2.2-2.2-.6-2.2 1.3-2.8-3 1-2.4-.7-2-2.3-1.1.6-4 2.7-.4 1.5-1.8-.1-2.1ZM15.5 12a3.5 3.5 0 1 0-7 0 3.5 3.5 0 1 0 7 0",
  pin: "M8 3h8l-1 7 4 4v1H5v-1l4-4Z M12 15v7",
  refresh: "M21 4v6h-6M3 20v-6h6M4 9a8.5 8.5 0 0 1 16-1l1 2M3 14l1 2a8.5 8.5 0 0 0 16-1",
  search: "M10 3a7 7 0 1 0 0 14 7 7 0 1 0 0-14M15 15l6 6",
  pc: "M4 4h16q2 0 2 2v10H2V6q0-2 2-2ZM8 20h8m-4-4v4",
  server: "M4 3h16v7H4ZM4 14h16v7H4ZM7 6.5h1M7 17.5h1",
  arrow: "m9 6 6 6-6 6",
  folder: "M2 6q0-2 2-2h5l3 3h8q2 0 2 2v9q0 2-2 2H4q-2 0-2-2ZM2 10h20",
  open: "M14 4h6v6m0-6-10 10M9 5H5v14h14v-4",
  edit: "M4 20h4L19 9l-4-4L4 16ZM13 7l4 4",
  copy: "M9 9h11v11H9ZM5 15H4V4h11v1",
  ban: "M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18M5.7 5.7l12.6 12.6",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6ZM8.5 12l2.5 2.5 4.5-5",
  eye: "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12ZM12 9a3 3 0 1 0 0 6 3 3 0 1 0 0-6",
  eyeOff: "M4 4l16 16M9.5 5.3A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3 3.8M6 7c-2.6 1.8-4 5-4 5s3.5 7 10 7a10 10 0 0 0 4-.8",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  check: "m5 12.5 4.5 4.5L19 7.5",
};

function icon(name, size = 18) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const path = document.createElementNS(ns, "path");
  for (const [key, value] of Object.entries({
    viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", width: size,
    height: size, "stroke-width": 1.8, "stroke-linecap": "round",
    "stroke-linejoin": "round", "aria-hidden": "true",
  })) svg.setAttribute(key, value);
  path.setAttribute("d", paths[name]);
  svg.append(path);
  return svg;
}

// Move keyed nodes without replacing forms or inputs.
function sync(container, items, keyOf, create, update) {
  const old = new Map(Array.from(container.children, el => [el.dataset.key, el]));
  let cursor = container.firstElementChild;
  for (const item of items) {
    const key = keyOf(item);
    const el = old.get(key) || create(item);
    el.dataset.key = key;
    old.delete(key);
    update(el, item);
    if (cursor !== el) {
      if (el.parentNode === container && container.moveBefore) container.moveBefore(el, cursor);
      else container.insertBefore(el, cursor);
    }
    cursor = el.nextElementSibling;
  }
  for (const el of old.values()) el.remove();
}

function preserveView(update) {
  const focus = document.activeElement;
  const panels = document.querySelectorAll(".peer-scroll, .local-scroll, .settings-body");
  const offsets = Array.from(panels, el => el.scrollTop);
  update();
  if (focus && focus !== document.body && focus.isConnected && document.activeElement !== focus) {
    focus.focus({ preventScroll: true });
  }
  panels.forEach((el, i) => { el.scrollTop = offsets[i]; });
}

function message(raw, fallback = t("failed")) {
  const text = typeof raw === "string" ? raw.trim() : "";
  return text && !/powershell|\.ps1\b|[a-z]:[\\/]|\\\\|exception|stack\s*trace|encodedcommand|hresult|appdata|system32|panicked at|os error|\/\/[^\s/]+\//i.test(text)
    ? text.slice(0, 600) : fallback;
}

function returnPoint(trigger = document.activeElement) {
  return [trigger, trigger?.closest(".peer")?.querySelector(".peer-head")];
}

function restoreFocus(targets) {
  const target = [...targets, document.querySelector('nav [aria-selected="true"]')]
    .find(el => el && el !== document.body && el.isConnected && !el.matches(":disabled") &&
      !el.closest("[hidden], [inert]") && el.getClientRects().length);
  target?.focus({ preventScroll: true });
  target?.scrollIntoView({ block: "nearest" });
}

let toastReturn = [];
let timer;
let toastTime;
let toastStart;
// A modal dialog makes the rest of the page inert, so the toast moves into the open one.
// A submitting sheet is about to close, so its result stays on the page.
function toastHost() {
  return sheet.open && !submitting ? sheet : preferences.open ? preferences : document.body;
}
function placeToast() {
  const box = $("toast");
  const host = toastHost();
  if (box.parentNode === host) return;
  if (host === document.body) document.querySelector("footer").before(box);
  else host.append(box);
}
function pauseToast() {
  if (!timer) return;
  clearTimeout(timer);
  timer = null;
  toastTime = Math.max(0, toastTime - (performance.now() - toastStart));
}
function resumeToast() {
  clearTimeout(timer);
  timer = null;
  if ($("toast").hidden || $("toast").parentNode !== toastHost() || $("toast").matches(":hover, :focus-within")) return;
  toastStart = performance.now();
  timer = setTimeout(() => { $("toast").hidden = true; }, toastTime);
}
function toast(text, kind = "info", copyText = text, action = null) {
  const canCopy = copyText !== null;
  const box = $("toast");
  const focus = document.activeElement;
  if (!box.contains(focus)) toastReturn = activeSheet?.targets || returnPoint(focus);
  placeToast();
  const alert = kind === "error" || kind === "warning";
  box.className = kind;
  $("toast-message").setAttribute("role", alert ? "alert" : "status");
  label($("toast-message"), text);
  $("copy-toast").hidden = !alert || !canCopy;
  label($("copy-toast"), canCopy && text !== copyText ? t("copyPath") : t("copyError"));
  $("copy-toast").onclick = canCopy ? () => copy(copyText) : null;
  $("toast-action").hidden = !action;
  label($("toast-action"), action?.label || "");
  $("toast-action").onclick = action ? () => {
    $("close-toast").click();
    action.run();
  } : null;
  box.hidden = false;
  $("toast-message").scrollTop = 0;
  toastTime = alert ? 15000 : action ? 8000 : 4500;
  resumeToast();
}
$("toast").onmouseenter = $("toast").onfocusin = pauseToast;
$("toast").onmouseleave = resumeToast;
$("toast").onfocusout = () => setTimeout(resumeToast, 0);
$("close-toast").onclick = () => {
  pauseToast();
  $("toast").hidden = true;
  restoreFocus(toastReturn);
};

async function copy(text, done = t("copied")) {
  try {
    await navigator.clipboard.writeText(text);
    toast(done, "success");
  } catch {
    toast(t("copyFailed") + "\n" + text, "error");
  }
}

const sheet = $("sheet");
let activeSheet = null;
let submitting = false;
function showSheet(title, description, action, run, danger = false, trigger = document.activeElement) {
  if (sheet.open || preferences.open || submitting) return null;
  const view = {
    sheetToken: Symbol("sheet"), run, targets: returnPoint(trigger),
    fields: $("sheet-fields"), confirm: $("confirm"),
  };
  sheet.setAttribute("role", danger ? "alertdialog" : "dialog");
  label($("sheet-title"), title);
  label($("sheet-description"), description);
  view.fields.replaceChildren();
  $("sheet-error").hidden = true;
  view.confirm.hidden = !action;
  view.confirm.disabled = false;
  view.confirm.classList.toggle("danger", danger);
  label(view.confirm, action || t("confirm"));
  label($("cancel"), run ? t("cancel") : t("close"));
  sheet.showModal();
  activeSheet = view;
  pauseToast();
  return view;
}
function ownsSheet(view) {
  return sheet.open && activeSheet?.sheetToken === view.sheetToken;
}
function sheetOccupied() {
  toast(t("occupied"), "warning");
}
sheet.onclose = () => {
  if (sheet.open || !activeSheet) return;
  const { targets } = activeSheet;
  activeSheet = null;
  restoreFocus(targets);
  placeToast();
  resumeToast();
};
function sheetError(text) {
  label($("sheet-error"), text);
  $("sheet-error").hidden = false;
  $("sheet-error").scrollIntoView({ block: "nearest" });
}
function clearPicked() {
  invoke("clear_picked_share").catch(err => toast(message(err), "error"));
}
function cancelSheet() {
  if (activeSheet?.picked) {
    activeSheet.picked = false;
    clearPicked();
  }
  sheet.close();
}
$("cancel").onclick = () => { if (!submitting) cancelSheet(); };
sheet.oncancel = ev => ev.preventDefault();
$("sheet-form").onsubmit = async ev => {
  ev.preventDefault();
  if (submitting || !sheet.open || !activeSheet?.run || $("confirm").disabled) return;
  submitting = true;
  const view = activeSheet;
  let caption = $("confirm").textContent;
  $("sheet-fields").inert = $("cancel").disabled = $("confirm").disabled = true;
  $("sheet-form").setAttribute("aria-busy", "true");
  label($("confirm"), t("working"));
  try {
    const next = await view.run();
    if (!ownsSheet(view)) return;
    if (typeof next === "function") {
      next();
      caption = $("confirm").textContent;
    } else {
      sheet.close();
    }
  } catch (err) {
    if (ownsSheet(view)) sheetError(message(err));
    else toast(message(err), "error");
  } finally {
    submitting = false;
    $("sheet-fields").inert = $("cancel").disabled = $("confirm").disabled = false;
    $("sheet-form").setAttribute("aria-busy", "false");
    label($("confirm"), caption);
  }
};

const preferences = $("preferences");
function savePreference(key, value) {
  try { localStorage.setItem(key, value); } catch { toast(t("saveFailed"), "warning"); }
}
function setTheme(name) {
  if (!["auto", "light", "dark"].includes(name)) name = "auto";
  document.documentElement.dataset.theme = name;
  for (const el of $("themes").children) el.setAttribute("aria-pressed", String(el.dataset.theme === name));
}
function setLocale(next) {
  locale = next;
  invoke("set_locale", { locale }).catch(() => {});
  translatePage();
  for (const el of $("languages").children) el.setAttribute("aria-pressed", String(el.lang === locale));
  paint();
}
for (const [key, text] of Object.entries(languages)) {
  const el = button(text, "", () => {
    setLocale(key);
    savePreference("locale", key);
  });
  el.lang = key;
  $("languages").append(el);
}
for (const key of ["auto", "light", "dark"]) {
  const el = button("", "", () => {
    setTheme(key);
    savePreference("theme", key);
  });
  const caption = node("span");
  caption.dataset.i18n = key;
  el.dataset.theme = key;
  el.append(icon(key, 15), caption);
  $("themes").append(el);
}
try { setTheme(localStorage.getItem("theme")); } catch { setTheme("auto"); }
for (const key of ["pin", "refresh", "settings", "hide"]) $(key).append(icon(key));
$("local-security-bar").prepend(icon("shield", 20));
$("hidden-empty").prepend(icon("eyeOff", 24));
$("close-settings").append(icon("hide"));
document.querySelector(".search").prepend(icon("search", 16));
const prefTabs = Array.from(document.querySelectorAll(".pref-tabs button"));
function selectPrefTab(tab) {
  for (const item of prefTabs) {
    item.tabIndex = item === tab ? 0 : -1;
    item.setAttribute("aria-selected", String(item === tab));
    $(item.getAttribute("aria-controls")).hidden = item !== tab;
  }
  document.querySelector(".settings-body").scrollTop = 0;
  tab.focus();
}
function openPreferences() {
  if (preferences.open || sheet.open) return;
  pauseToast();
  preferences.showModal();
  selectPrefTab($("pref-tab-security"));
}
$("settings").onclick = $("open-security-settings").onclick = openPreferences;
$("close-settings").onclick = () => preferences.close();
preferences.onclose = () => {
  placeToast();
  resumeToast();
};
function external(target) {
  invoke("open_external_url", { target }).catch(err => {
    if (preferences.open) preferences.close();
    toast(message(err), "error");
  });
}
$("website").onclick = () => external("website_" + locale);
$("github").onclick = () => external("github");
$("license").onclick = () => external("license");
$("download").onclick = () => external("tailscale_download");
let hideRequested = false;
let authDesired = false;
let authConfirmed = null;
let authInFlight = false;
async function syncAuthWindow() {
  authDesired = !hideRequested && !document.hidden &&
    Array.from(peers.values()).some(v => v.auth && !v.form.closest("[hidden]"));
  if (authInFlight) return;
  authInFlight = true;
  try {
    // Coalesce changes during a request and only cache acknowledged state.
    while (authDesired !== authConfirmed) {
      const active = authDesired;
      try {
        await invoke("set_auth_keep_open", { active });
        authConfirmed = active;
      } catch (err) {
        authConfirmed = null;
        toast(message(err), "error");
        if (active === authDesired) break;
      }
    }
  } finally {
    authInFlight = false;
  }
}
function clearPasswords() {
  for (const v of peers.values()) clearPass(v);
}
function releaseLoginWindow() {
  clearPasswords();
  if (activeSheet?.picked) cancelSheet();
  else if (picking) clearPicked();
  syncAuthWindow();
}
async function hideWindow() {
  // Block background repaints in the gap before visibilitychange.
  hideRequested = true;
  authConfirmed = null;
  releaseLoginWindow();
  try {
    await invoke("hide_window");
  } catch (err) {
    hideRequested = false;
    syncAuthWindow();
    toast(message(err), "error");
  }
}
$("hide").onclick = hideWindow;

const tabs = Array.from(document.querySelectorAll('nav [role="tab"]'));
function selectTab(tab) {
  if (tab.getAttribute("aria-selected") !== "true") clearPasswords();
  for (const item of tabs) {
    item.tabIndex = item === tab ? 0 : -1;
    item.setAttribute("aria-selected", String(item === tab));
    $(item.getAttribute("aria-controls")).hidden = item !== tab;
  }
  syncAuthWindow();
  tab.focus();
}
for (const [list, select] of [[tabs, selectTab], [prefTabs, selectPrefTab]]) {
  list.forEach((tab, i) => {
    tab.onclick = () => select(tab);
    tab.onkeydown = ev => {
      const last = list.length - 1;
      const next = { ArrowLeft: i ? i - 1 : last, ArrowRight: i < last ? i + 1 : 0, Home: 0, End: last };
      if (!Object.hasOwn(next, ev.key)) return;
      ev.preventDefault();
      select(list[next[ev.key]]);
    };
  });
}

function size(bytes) {
  const unit = bytes >= 2 ** 40 ? 40 : bytes >= 2 ** 30 ? 30 : 20;
  const quantity = bytes / 2 ** unit;
  const format = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
  const number = quantity > 0 && quantity < .1 ? "<" + format.format(.1) : format.format(quantity);
  return number + " " + ({ 20: "MB", 30: "GB", 40: "TB" })[unit];
}

function aliasOf(p) {
  const aliases = state?.peerAliases;
  return aliases && p.id && Object.hasOwn(aliases, p.id) ? aliases[p.id] : "";
}
function nameOf(p) { return aliasOf(p) || p.name || p.ip; }
// A mounted drive keeps its PC in the list, even if the PC was hidden earlier.
function inUse(p) { return p.mounts.some(m => m.mounted); }
function isHidden(p) { return !!p.id && state.hiddenPeers.includes(p.id) && !inUse(p); }

async function openDrive(p, mount) {
  try {
    await invoke("open_drive", { letter: mount.letter, expectedIp: p.ip, expectedShare: mount.share });
  } catch (err) {
    if (err?.canCopyPath !== true) {
      toast(t("verifyDrive"), "warning", null);
      return;
    }
    const unc = "\\\\" + p.ip + "\\" + mount.share;
    toast(message(err.message, t("openFailed")) + "\n" + t("openTip") + "\n" + unc, "error", unc);
  }
}

function quickDrives(items) {
  label($("drives-count"), String(items.length));
  $("drives").hidden = !items.length;
  $("quick").hidden = !items.length;
  sync($("drives"), items, ({ p, m }) => p.ip + "/" + m.share, () => {
    const el = button("", "drive");
    const info = node("span", "drive-info");
    info.append(node("span", "truncate"), node("span", "meta"));
    const open = node("span", "drive-open");
    open.append(node("span", "", t("open")), icon("open", 15));
    el.append(node("strong"), info, open);
    return el;
  }, (el, { p, m }) => {
    const info = el.children[1];
    const hasSpace = Number.isFinite(m.total) && Number.isFinite(m.free) && m.total > 0;
    const free = hasSpace ? Math.max(0, Math.min(m.free, m.total)) : 0;
    const sub = nameOf(p) + " · " + (hasSpace ? t("capacity", size(free), size(m.total)) : t("noSize"));
    label(el.querySelector(".drive-open span"), t("open"));
    label(el.children[0], m.letter + ":");
    titled(info.children[0], m.share);
    titled(info.children[1], sub);
    el.setAttribute("aria-label", m.letter + ": " + m.share + " · " + sub + " " + t("open"));
    el.onclick = () => openDrive(p, m);
  });
}
function failed(m) {
  return !!m.error || m.errorCode != null || ["auth_paused", "busy_open_files", "letter_conflict", "blocked", "error"].includes(m.status);
}
function available(p) {
  return canManage(p) && p.online && p.smb;
}
function canManage(p) {
  return state.tailscale === "ok" && !state.securityStoreBlocked && p.inTailnet && !p.ipv6Only && !p.blocked;
}
function current(v) { return peers.get(v.key) === v; }
function locked(v) { return v.busy || authBusy.has(v.p.ip); }
function slot(v, name) { return v.p.mounts.find(m => m.share.toLowerCase() === name.toLowerCase()); }

async function changeMount(v, name, action, value) {
  if (!current(v) || locked(v)) throw t("peerChanged");
  if (action !== "forget" && (!canManage(v.p) || v.cleanup)) throw t("checkPeer");
  const { ip, name: peer } = v.p;
  const m = slot(v, name);
  const share = m?.share || name;
  v.busy = true;
  paintPeer(v);
  try {
    let snapshot;
    if (action === "forget") {
      snapshot = await invoke("forget_mount", { ip, share, force: false });
    } else if (action === "unmount") {
      snapshot = await invoke("unmount_mount", { ip, share, force: true });
    } else if (action === "letter" && m) {
      snapshot = await invoke("set_mount_letter", { ip, share, letter: value });
    } else {
      const enabled = action === "letter" || value;
      snapshot = await invoke("set_mount", { ip, peer, share, enabled, letter: action === "letter" ? value : null });
    }
    accept(snapshot);
    if (action === "forget") toast(t("forgot"), "success");
  } finally {
    v.busy = false;
    if (current(v)) {
      paintPeer(v);
      requestIdleList(v);
    }
  }
}

async function chooseLetter(v, name) {
  const m = slot(v, name);
  const title = m ? t("changeLetter") : t("mapDrive");
  let selected = null;
  const view = showSheet(title, nameOf(v.p) + " · " + name + "\n" + (m
    ? t("pathChanges", m.letter)
    : t("selectLetter")), m ? t("change") : t("connect"), async () => {
    if (!selected || slot(v, name)?.letter !== m?.letter) throw t("reselect");
    await changeMount(v, name, "letter", selected);
  });
  if (!view) return sheetOccupied();
  const grid = node("div", "letters", t("checkingLetters"));
  view.fields.append(grid);
  view.confirm.disabled = true;
  try {
    const letters = await invoke("get_drive_letters");
    if (!ownsSheet(view)) return;
    grid.replaceChildren();
    for (const entry of letters) {
      const el = button(entry.letter + ":", "outline");
      const active = m?.letter === entry.letter;
      el.disabled = active || entry.status !== "free";
      const status = active ? t("current") : entry.status === "free" ? ""
        : t(["reserved_app", "in_use_os"].includes(entry.status) ? entry.status : "unknown");
      if (el.disabled) el.append(node("span", "", status));
      el.title = [status, entry.label].filter(Boolean).join(" · ");
      el.setAttribute("aria-pressed", "false");
      el.onclick = () => {
        if (!ownsSheet(view)) return;
        selected = entry.letter;
        for (const item of grid.children) item.setAttribute("aria-pressed", String(item === el));
        view.confirm.disabled = false;
      };
      grid.append(el);
    }
    if (!grid.querySelector(":enabled")) sheetError(t("noLetters"));
  } catch (err) {
    if (ownsSheet(view)) {
      grid.replaceChildren();
      sheetError(message(err, t("lettersFailed")));
    }
  }
}

function shareRow() {
  const el = node("div", "share");
  const line = node("div", "section-line");
  const title = node("strong", "grow");
  const name = node("span", "truncate");
  title.append(icon("folder", 17), name);
  const letter = button("", "outline");
  const toggle = button("", "toggle");
  toggle.append(node("span", "switch-label", t("autoConnect")));
  toggle.setAttribute("role", "switch");
  line.append(title, letter, toggle);
  const actions = node("div", "actions");
  const badge = node("span");
  const retry = button("");
  const open = button(t("open"));
  const forget = button(t("remove"), "danger");
  actions.append(badge, retry, open, forget);
  const error = node("p", "danger");
  const capacity = node("div", "meta");
  const bar = node("progress", "space-bar");
  bar.max = 100;
  bar.setAttribute("aria-label", t("space"));
  el.append(line, capacity, bar, error, actions);
  el.parts = { name, letter, toggle, open, forget, retry, error, capacity, bar, badge };
  return el;
}

function updateRow(el, v, name) {
  const p = v.p;
  const m = slot(v, name);
  const a = el.parts;
  const target = nameOf(p) + " · " + name;
  const busyFiles = m?.status === "busy_open_files";
  const auth = m?.status === "auth_paused" || [86, 1326, 1219].includes(m?.errorCode);
  label(a.toggle.firstChild, t("autoConnect"));
  label(a.open, t("open"));
  label(a.forget, t("remove"));
  a.bar.setAttribute("aria-label", t("space"));
  titled(a.name, name);
  label(a.letter, (m ? m.letter + ":" : t("letter")) + " ▾");
  a.letter.setAttribute("aria-label", target + " " + t("driveLetter") + " " + (m?.letter || t("auto")));
  a.letter.onclick = () => chooseLetter(v, name);
  a.toggle.setAttribute("aria-label", nameOf(p) + " " + name + " " + t("autoConnect"));
  a.toggle.setAttribute("aria-checked", String(!!m?.enabled));
  a.toggle.title = m?.enabled ? t("autoOff") : t("autoOn");
  a.toggle.onclick = () => changeMount(v, name, "toggle", !m?.enabled).catch(err => toast(message(err), "error"));
  a.open.hidden = !m?.mounted || !canManage(p);
  a.open.setAttribute("aria-label", target + " " + t("open"));
  a.open.onclick = () => openDrive(p, m);
  a.badge.hidden = !m;
  if (m) {
    const status = m.enabled && m.status === "disconnected" ? "connecting" : m.status;
    const known = ["connected", "connecting", "disconnected", "auth_paused", "busy_open_files", "letter_conflict", "blocked", "error"];
    label(a.badge, t(known.includes(status) ? status : "checking"));
    a.badge.className = "badge " + (failed(m) ? "danger" : m.mounted ? "ok" : "meta");
  }
  a.error.hidden = !m || (!m.error && m.errorCode == null && !busyFiles);
  if (!a.error.hidden) label(a.error, busyFiles ? t("busy") : m.errorCode != null ? windowsError(m.errorCode) : message(m.error));
  a.retry.hidden = !m || !failed(m) || !p.inTailnet || p.ipv6Only || !!v.cleanup;
  label(a.retry, busyFiles ? t("force") : !available(p) ? t("checkConnection") : auth ? t("signAgain") : t("retry"));
  a.retry.onclick = () => {
    if (busyFiles) confirmDisconnect(true);
    else if (auth && available(p)) showLogin(v);
    else if (m.status === "letter_conflict" && available(p)) chooseLetter(v, name);
    else if (!available(p)) refresh();
    else changeMount(v, name, "toggle", m.enabled).catch(err => toast(message(err), "error"));
  };
  function confirmDisconnect(force) {
    const impact = t(force ? "forceWarn" : "forgetWarn");
    showSheet(t(force ? "force" : "forget"), target + " (" + m.letter + ":)\n" + impact,
      t(force ? "force" : "remove"), () => {
        const live = slot(v, name);
        if (live?.letter !== m.letter || (force && live.status !== "busy_open_files")) throw t("driveChanged");
        return changeMount(v, name, force ? "unmount" : "forget");
      }, true);
  }
  a.forget.hidden = !m;
  a.forget.setAttribute("aria-label", target + " " + t("remove"));
  a.forget.onclick = () => confirmDisconnect(false);
  a.capacity.hidden = !m?.mounted;
  a.bar.hidden = !m?.mounted || !Number.isFinite(m.total) || !Number.isFinite(m.free) || m.total <= 0;
  if (!a.bar.hidden) {
    const free = Math.max(0, Math.min(m.free, m.total));
    a.bar.value = 100 * (1 - free / m.total);
    titled(a.capacity, t("capacity", size(free), size(m.total)));
  } else if (m?.mounted) titled(a.capacity, t("noSize"));
  for (const btn of [a.toggle, a.letter, a.open, a.retry, a.forget]) btn.disabled = locked(v);
  a.letter.title = t("choose");
  if (!canManage(p) || v.cleanup) {
    a.toggle.disabled = a.letter.disabled = true;
    a.toggle.title = a.letter.title = v.cleanup ? t("finishCleanup") : t("ipv4Required");
  }
  if (busyFiles || (!m && !available(p))) a.letter.disabled = true;
}

function loginPanel(v) {
  const form = node("form", "login");
  const user = node("input");
  const pass = node("input");
  user.id = "user-" + v.uid;
  pass.id = "pass-" + v.uid;
  user.name = "user";
  pass.name = "pass";
  user.autocomplete = "username";
  user.spellcheck = false;
  pass.type = "password";
  pass.autocomplete = "current-password";
  user.required = pass.required = true;
  user.maxLength = pass.maxLength = 256;
  const userLabel = node("label", "", t("username"));
  const passLabel = node("label", "", t("password"));
  userLabel.htmlFor = user.id;
  passLabel.htmlFor = pass.id;
  const badge = node("span", "badge ok");
  const hint = node("p");
  const example = node("p");
  example.id = "example-" + v.uid;
  hint.id = "hint-" + v.uid;
  const reveal = button(t("show"), "outline", () => {
    pass.type = pass.type === "password" ? "text" : "password";
    label(reveal, pass.type === "password" ? t("show") : t("mask"));
    reveal.setAttribute("aria-pressed", String(pass.type === "text"));
  });
  reveal.setAttribute("aria-label", t("showPass"));
  reveal.setAttribute("aria-pressed", "false");
  const line = node("div", "cluster");
  line.append(pass, reveal);
  const remember = node("input");
  remember.type = "checkbox";
  remember.name = "remember";
  remember.checked = true;
  const save = node("label");
  save.append(remember, node("span"));
  const error = node("p", "danger");
  error.id = "auth-error-" + v.uid;
  error.setAttribute("role", "alert");
  user.setAttribute("aria-describedby", example.id + " " + error.id);
  pass.setAttribute("aria-describedby", hint.id + " " + error.id);
  const conflict = button(t("recover"), "outline", () => logout(v, true));
  const submit = button(t("login"), "primary");
  submit.type = "submit";
  const cancel = button(t("cancel"), "", () => dismissLogin(v));
  const actions = node("div", "actions");
  actions.append(cancel, submit);
  form.append(badge, userLabel, user, example, passLabel, line, hint, save, error, conflict, actions);
  form.onsubmit = ev => {
    ev.preventDefault();
    if (!locked(v)) login(v);
  };
  form.parts = { badge, hint, save, userLabel, passLabel, user, pass, remember, reveal, error, conflict, submit, cancel, example };
  return form;
}

function maskPass(v) {
  const { pass, reveal } = v.form.parts;
  if (pass.type === "password") return;
  pass.type = "password";
  label(reveal, t("show"));
  reveal.setAttribute("aria-pressed", "false");
}
function maskPasswords() {
  for (const v of peers.values()) maskPass(v);
}
window.addEventListener("blur", maskPasswords);
function restoreLoginWindow() {
  hideRequested = false;
  syncAuthWindow();
}
window.addEventListener("focus", () => {
  // Some WebViews restore focus without a visibility transition.
  if (hideRequested && !document.hidden) restoreLoginWindow();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return releaseLoginWindow();
  restoreLoginWindow();
});
function clearPass(v) {
  maskPass(v);
  v.form.parts.pass.value = "";
}
function showLogin(v) {
  if (v.cleanup || !available(v.p)) return;
  v.auth = true;
  v.invalid = "";
  v.conflict = false;
  paint();
  v.form.parts.user.focus({ preventScroll: true });
  v.form.scrollIntoView({ block: "nearest" });
}
function dismissLogin(v) {
  if (locked(v)) return;
  clearPass(v);
  v.auth = false;
  v.invalid = "";
  v.conflict = false;
  paint();
  restoreFocus([v.head, $("errors")]);
}

async function login(v) {
  const { ip, id: peerId } = v.p;
  const { tailnetId } = state;
  const { user, pass, remember } = v.form.parts;
  if (!available(v.p) || locked(v) || v.cleanup) return;
  if (!user.value.trim()) {
    v.invalid = { key: "missingUser" };
    paint();
    user.focus();
    return;
  }
  const seq = ++v.seq;
  authBusy.add(ip);
  // A superseded list request must not leave a loading indicator.
  if (v.list.status === "loading") v.list = { status: "auth" };
  v.invalid = "";
  v.conflict = false;
  paint();
  try {
    const request = invoke("login", { ip, peerId, tailnetId, user: user.value.trim(), pass: pass.value, remember: remember.checked });
    clearPass(v);
    const result = await request;
    if (!current(v) || seq !== v.seq) {
      if (result.saveWarning) toast(message(result.saveWarning), "warning");
      return;
    }
    if (result.status === "ok") {
      v.auth = false;
      v.list = { status: "ok", shares: result.shares, truncated: result.truncated };
      accept(result.snapshot);
      if (result.saveWarning || (remember.checked && !result.savedCred)) {
        toast(message(result.saveWarning, t("unsaved")), "warning");
      } else toast(result.savedCred ? t("saved") : t("signedIn"), "success");
    } else {
      v.conflict = result.status === "conflict" || result.code === 1219;
      // login_result prefixes post-login list failures with SignedIn in all four locales.
      const raw = message(result.message, "");
      const signedIn = /^(?:Signed in\.|로그인했습니다\.|サインインしました。|已登录。)/i.test(raw);
      v.invalid = { code: signedIn ? null : result.code, raw, key: v.conflict ? "conflict" : "loginFailed" };
    }
  } catch (err) {
    if (current(v) && seq === v.seq) v.invalid = { raw: err, key: "loginFailed" };
  } finally {
    clearPass(v);
    authBusy.delete(ip);
    paint();
    if (pendingListAfterAuth.delete(ip) && current(v)) requestIdleList(v, true);
    if (current(v) && seq === v.seq && !sheet.open && document.activeElement === document.body) {
      (v.auth ? pass : v.head).focus({ preventScroll: true });
    }
  }
}

function logoutNotes(out) {
  const notes = [t("unmounted", out.unmountedCount), t(out.credDeleted ? "deleted" : "notDeleted")];
  if (out.openFilesSkipped.length) notes.push(t("skipped") + " · " + out.openFilesSkipped.join(", "));
  notes.push(...out.warnings.map(item => message(item)));
  return notes;
}

function credentialWarning(p) {
  return p.credCheckFailed ? t("credCheckFailed") : p.credForeign ? t("foreignCred") : "";
}

function logout(v, retry = false) {
  const { ip, mounts, savedUser, credForeign, credCheckFailed } = v.p;
  const name = nameOf(v.p);
  const warning = credentialWarning(v.p);
  const targets = mounts.map(m => m.letter + ": " + m.share).join(", ");
  const impact = name + " · " + ip + "\n" + (savedUser || t("pcAccount")) +
    "\n" + (warning ? warning + "\n" : "") + t("logoutWarn") + "\n" +
    (targets ? t("targets", mounts.length) + " · " + targets : t("noSaved")) +
    (retry ? "\n" + t("passAgain") : "");
  showSheet(t("logoutTitle"), impact, t("logout"), async () => {
    if (!current(v) || locked(v) || v.p.savedUser !== savedUser ||
      v.p.credForeign !== credForeign || v.p.credCheckFailed !== credCheckFailed ||
      v.p.mounts.map(m => m.letter + ": " + m.share).join(", ") !== targets) throw t("changed");
    const seq = ++v.seq;
    pendingListAfterAuth.delete(ip);
    v.busy = true;
    v.list = { status: "signed_out" };
    paintPeer(v);
    try {
      const out = await invoke("logout_peer", { ip, force: false });
      const partial = out.openFilesSkipped.length > 0 || out.warnings.length > 0;
      const notes = logoutNotes(out);
      if (!current(v) || v.seq !== seq) {
        if (partial) toast([name, ...notes].join("\n"), "warning");
        return;
      }
      clearPass(v);
      if (!retry) v.form.parts.user.value = "";
      v.cleanup = partial ? { out, retry } : null;
      v.auth = retry && !partial;
      v.conflict = false;
      v.invalid = "";
      accept(out.snapshot);
      toast(notes.join("\n"), partial || v.p.hasCred ? "warning" : "success");
    } catch (err) {
      if (v.seq === seq && !v.cleanup) v.list = { status: "error", message: message(err) };
      throw err;
    } finally {
      v.busy = false;
      paint();
    }
  }, true);
}

function makePeer(p, key) {
  const v = { key, p, uid: ++serial, seq: 0, list: { status: "idle" }, invalid: "", auth: false, busy: false };
  v.el = node("article", "peer");
  v.rowHead = node("div", "peer-row-head");
  v.head = button("", "peer-head", () => {
    if (openPeers.has(key)) {
      clearPass(v);
      openPeers.delete(key);
      pendingListAfterAuth.delete(v.p.ip);
    }
    else openPeers.add(key);
    paintPeer(v);
    syncAuthWindow();
    requestIdleList(v);
  });
  const device = node("span", "device");
  device.append(icon(/linux|nas/i.test(p.os) ? "server" : "pc", 20), node("span", "probe"));
  v.title = node("span", "truncate");
  v.pill = node("span", "access-pill");
  v.meta = node("span", "meta");
  const titleLine = node("span", "title-line");
  titleLine.append(v.title, v.pill);
  const text = node("span", "grow");
  text.append(titleLine, v.meta);
  const arrow = node("span");
  arrow.append(icon("arrow", 17));
  arrow.className = "chevron";
  v.head.append(device, text, arrow);
  v.details = node("div", "peer-detail");
  v.details.id = "peer-" + v.uid;
  v.head.setAttribute("aria-controls", v.details.id);
  v.unhide = button("", "outline peer-unhide", () => showPeer(v));
  v.more = button("", "peer-more", () => {
    if (rowMenu?.origin === v.more) closeRowMenu();
    else openRowMenu(v, v.more);
  });
  v.more.append(icon("more", 18));
  v.more.setAttribute("aria-haspopup", "menu");
  v.more.setAttribute("aria-expanded", "false");
  v.rowHead.append(v.head, v.unhide, v.more);
  v.rowHead.oncontextmenu = ev => {
    ev.preventDefault();
    openRowMenu(v, v.head, { x: ev.clientX, y: ev.clientY });
  };
  v.head.onkeydown = ev => {
    if (ev.key !== "ContextMenu" && !(ev.shiftKey && ev.key === "F10")) return;
    ev.preventDefault();
    openRowMenu(v, v.head);
  };
  v.blockedBar = node("div", "blocked-bar");
  v.blockedNote = node("p");
  v.unblock = button("", "danger outline", () => togglePeerBlock(v));
  v.blockedBar.append(icon("ban", 16), v.blockedNote, v.unblock);
  v.cleanupBox = node("div", "notice warn cleanup");
  v.cleanupNote = node("p", "selectable");
  v.cleanupNote.setAttribute("role", "alert");
  v.cleanupAction = button(t("retryLogout"), "outline", () => logout(v, v.cleanup.retry));
  v.cleanupBox.append(node("strong", "", t("incomplete")), v.cleanupNote, v.cleanupAction);
  v.rows = node("div");
  v.info = node("p");
  v.info.setAttribute("role", "status");
  v.retry = button(t("retry"), "outline", () => {
    if (available(v.p)) loadShares(v);
    else refresh();
  });
  v.signIn = button(t("signAgain"), "", () => showLogin(v));
  const controls = node("div", "cluster");
  controls.append(v.retry, v.signIn);
  v.credentials = node("div", "credentials");
  v.credName = node("p", "selectable");
  v.session = node("small");
  v.logout = button(t("logout"), "danger", () => logout(v));
  const section = node("div", "section-line");
  section.append(v.session, v.logout);
  v.credWarning = node("p", "warn credential-warning");
  v.credWarning.setAttribute("role", "alert");
  v.credentials.append(v.credName, v.credWarning, section);
  v.form = loginPanel(v);
  v.details.append(v.blockedBar, v.cleanupBox, v.rows, v.info, controls, v.credentials, v.form);
  v.el.append(v.rowHead, v.details);
  return v;
}

function failToast(err) { toast(message(err), "error"); }
function viewOf(peerId) {
  return Array.from(peers.values()).find(v => v.p.id === peerId);
}
function policyEntry(p) {
  return { tailnetId: state.tailnetId, peerId: p.id, ip: p.ip || "", name: p.name || "" };
}

async function applyPeerBlock({ ip, peerId, tailnetId, name }, blocked) {
  if (!peerId || !tailnetId) throw t("peerChanged");
  const v = viewOf(peerId);
  securityBusy = true;
  if (v) v.busy = true;
  paint();
  try {
    const out = await invoke("set_peer_blocked", { ip: ip || "", peerId, tailnetId, name: name || "", blocked });
    if (blocked && v) {
      clearPass(v);
      v.auth = false;
      v.list = { status: "idle" };
    }
    accept(out.snapshot);
    const notes = [t(blocked ? "peerBlockedDone" : "peerUnblockedDone")];
    if (out.unmountedCount > 0) notes.push(t("unmounted", out.unmountedCount));
    if (out.openFilesSkipped?.length) notes.push(t("skipped") + " · " + out.openFilesSkipped.join(", "));
    for (const w of out.warnings || []) notes.push(message(w));
    if (out.firewallSyncNeeded) notes.push(t("policySyncHint"));
    const warn = !!out.openFilesSkipped?.length || !!out.warnings?.length || !!out.firewallSyncNeeded;
    toast(notes.join("\n"), warn ? "warning" : "success", notes.join("\n"), applyAction());
  } finally {
    securityBusy = false;
    if (v) v.busy = false;
    paint();
  }
}

function togglePeerBlock(v) {
  if (!current(v) || locked(v) || securityBusy || state?.securityStoreBlocked) return;
  const entry = policyEntry(v.p);
  if (v.p.blocked) {
    applyPeerBlock(entry, false).catch(failToast);
    return;
  }
  const { name, ip, id } = v.p;
  showSheet(t("blockTitle"), [aliasOf(v.p), name, ip, t("blockWarn")].filter(Boolean).join("\n"), t("blockPeer"), () => {
    if (!current(v) || v.p.id !== id || v.p.blocked) throw t("peerChanged");
    return applyPeerBlock(entry, true);
  }, true);
}

// Position the menu through its stylesheet rule so the page needs no inline styles.
function findRule(selector) {
  for (const file of document.styleSheets) {
    try {
      const rule = Array.from(file.cssRules).find(r => r.selectorText === selector);
      if (rule) return rule;
    } catch {}
  }
  return null;
}
const menuRule = findRule("#row-ctx");
let rowMenu = null;
function closeRowMenu(restore = true) {
  if (!rowMenu) return;
  const { menu, origin, v } = rowMenu;
  rowMenu = null;
  v.more.setAttribute("aria-expanded", "false");
  v.el.classList.remove("menu-open");
  menu.remove();
  if (restore) restoreFocus([origin]);
}
function menuItem({ id, glyph, text, hint, checked, danger, disabled, run }) {
  const el = button("", danger ? "danger" : "", () => {
    closeRowMenu();
    run();
  });
  const body = node("span", "ctx-text");
  body.append(node("span", "ctx-label", text));
  el.append(icon(glyph, 16), body);
  el.setAttribute("role", checked == null ? "menuitem" : "menuitemcheckbox");
  el.tabIndex = -1;
  el.disabled = !!disabled;
  if (id) el.id = id;
  if (checked != null) {
    el.setAttribute("aria-checked", String(checked));
    el.append(icon("check", 16));
  }
  if (hint) {
    const note = node("small", "", hint);
    note.id = id + "-hint";
    body.append(note);
    el.setAttribute("aria-label", text);
    el.setAttribute("aria-describedby", note.id);
  }
  return el;
}
function menuGroups(v) {
  const { p } = v;
  const alias = aliasOf(p);
  const groups = [[
    p.id && { glyph: "edit", text: t(alias ? "aliasChange" : "aliasSet"), run: () => editAlias(v) },
    alias && { glyph: "refresh", text: t("aliasReset"), run: () => saveAlias(p, null).catch(failToast) },
    p.ip && { glyph: "copy", text: t("copyIp"), run: () => copy(p.ip, t("copiedIp", p.ip)) },
  ]];
  if (p.inTailnet && !p.ipv6Only && p.id && state.tailnetId) {
    const frozen = securityBusy || !!state.securityStoreBlocked;
    const allowed = !!state.inboundRestrict && !!p.inboundAllowed && !p.blocked;
    groups.push([
      { id: "ctx-block", glyph: "ban", text: t("ctxBlock"), hint: t("ctxBlockHint"), checked: !!p.blocked,
        danger: true, disabled: frozen || locked(v), run: () => togglePeerBlock(v) },
      { id: "ctx-allow", glyph: "shield", text: t("ctxAllow"), hint: t("ctxAllowHint"), checked: allowed,
        disabled: frozen || !!p.blocked, run: () => setAllowed(policyEntry(p), !allowed) },
    ]);
  }
  const offline = offlineVisible().length;
  const listed = state.hiddenPeers.includes(p.id);
  groups.push([
    p.id && listed && { glyph: "eye", text: t("showPeer"), run: () => showPeer(v) },
    p.id && !listed && !inUse(p) && { glyph: "eyeOff", text: t("hidePeer"), run: () => hidePeer(v) },
    offline > 0 && { glyph: "eyeOff", text: t("hideOffline", offline), run: hideOffline },
  ]);
  return groups.map(group => group.filter(Boolean)).filter(group => group.length);
}
function openRowMenu(v, origin, point = null) {
  if (sheet.open || preferences.open || !current(v)) return;
  closeRowMenu(false);
  const menu = node("div");
  menu.id = "row-ctx";
  menu.setAttribute("role", "menu");
  menu.setAttribute("aria-label", nameOf(v.p));
  for (const group of menuGroups(v)) {
    if (menu.children.length) {
      const line = node("div");
      line.setAttribute("role", "separator");
      menu.append(line);
    }
    menu.append(...group.map(menuItem));
  }
  const items = Array.from(menu.querySelectorAll("button:enabled"));
  menu.oncontextmenu = ev => ev.preventDefault();
  menu.onkeydown = ev => {
    const i = items.indexOf(document.activeElement);
    const last = items.length - 1;
    const next = { ArrowDown: i < last ? i + 1 : 0, ArrowUp: i > 0 ? i - 1 : last, Home: 0, End: last };
    if (["Escape", "Tab"].includes(ev.key)) closeRowMenu();
    else if (Object.hasOwn(next, ev.key)) items[next[ev.key]]?.focus();
    else return; // Buttons handle Enter and Space.
    ev.preventDefault();
    ev.stopPropagation();
  };
  const anchor = origin.getBoundingClientRect();
  rowMenu = { menu, origin, v, top: anchor.top };
  v.more.setAttribute("aria-expanded", "true");
  v.el.classList.add("menu-open");
  document.body.append(menu);
  const { offsetWidth: width, offsetHeight: height } = menu;
  const fits = top => top >= 6 && top + height <= innerHeight - 6;
  const x = point ? point.x : origin === v.more ? anchor.right - width : anchor.left + 12;
  const below = point ? point.y : anchor.bottom + 4;
  const above = (point ? point.y : anchor.top - 4) - height;
  const y = fits(below) ? below : fits(above) ? above : Math.max(6, innerHeight - height - 6);
  if (menuRule) {
    menuRule.style.left = Math.round(Math.max(6, Math.min(x, innerWidth - width - 6))) + "px";
    menuRule.style.top = Math.round(y) + "px";
  }
  items[0]?.focus({ preventScroll: true });
}
document.addEventListener("pointerdown", ev => {
  if (!rowMenu || rowMenu.menu.contains(ev.target)) return;
  // The menu button closes its own menu on click.
  if (rowMenu.origin === rowMenu.v.more && rowMenu.origin.contains(ev.target)) return;
  closeRowMenu(false);
}, true);
window.addEventListener("scroll", () => {
  // Scroll events can arrive a frame late, so close only if the row has moved.
  if (rowMenu && Math.abs(rowMenu.origin.getBoundingClientRect().top - rowMenu.top) > 1) closeRowMenu(false);
}, true);
window.addEventListener("resize", () => closeRowMenu());
window.addEventListener("blur", () => closeRowMenu());

async function saveAlias(p, alias) {
  accept(await invoke("set_peer_alias", { peerId: p.id, alias }));
  toast(alias ? t("aliasSaved", alias) : t("aliasRemoved", p.name || p.ip), "success");
}
function editAlias(v) {
  const { p } = v;
  const before = aliasOf(p) || null;
  const input = node("input");
  const caption = node("label", "", t("aliasLabel"));
  input.id = caption.htmlFor = "peer-alias";
  input.maxLength = 40;
  input.value = before || "";
  input.placeholder = p.name || p.ip;
  input.autocomplete = "off";
  input.spellcheck = false;
  const view = showSheet(t("aliasTitle"), [p.name, p.ip].filter(Boolean).join(" · "), t("save"), () => {
    const value = input.value.trim();
    const alias = value && value !== p.name ? value : null;
    if (alias !== before) return saveAlias(p, alias);
  });
  if (!view) return sheetOccupied();
  view.fields.append(caption, input, node("p", "", t("aliasHint")));
  input.focus();
  input.select();
}

function offlineVisible() {
  return state.peers.filter(p => p.id && !p.online && !state.hiddenPeers.includes(p.id) && !inUse(p));
}
// Run one list change at a time so undo always restores the list it replaced.
async function changeHidden(next, done, undo = true) {
  if (listBusy) return;
  listBusy = true;
  const before = state.hiddenPeers;
  const visible = () => Array.from($("peers").querySelectorAll(".peer:not([hidden]) .peer-head"));
  const own = document.activeElement?.closest(".peer")?.querySelector(".peer-head");
  const at = Math.max(0, visible().indexOf(own));
  try {
    accept(await invoke("set_hidden_peers", { hiddenPeers: next }));
    const focus = document.activeElement;
    if (!preferences.open && (!focus || focus === document.body || focus.closest("[hidden]"))) {
      const left = visible();
      restoreFocus([own, left[at], left.at(-1), $("hidden-empty-show"), $("hidden-toggle")]);
    }
    if (next.some(id => !state.hiddenPeers.includes(id))) toast(t("hiddenLimit"), "warning");
    else toast(done, "success", done, undo ? {
      label: t("undo"), run: () => changeHidden(before, t("undone"), false),
    } : null);
  } catch (err) {
    failToast(err);
  } finally {
    listBusy = false;
    paintSettings();
  }
}
function hidePeer(v) {
  if (locked(v) || inUse(v.p)) return;
  clearPass(v);
  openPeers.delete(v.key);
  v.auth = false;
  changeHidden([...state.hiddenPeers, v.p.id], t("hiddenOne", nameOf(v.p)));
}
function showPeer(v) {
  changeHidden(state.hiddenPeers.filter(id => id !== v.p.id), t("shownOne", nameOf(v.p)));
}
function hideOffline() {
  const ids = offlineVisible().map(p => p.id);
  if (ids.length) changeHidden([...state.hiddenPeers, ...ids], t("hiddenMany", ids.length));
}
$("hidden-restore-all").onclick = $("hidden-empty-restore").onclick = $("pref-restore-hidden").onclick =
  () => changeHidden([], t("shownAll"));
$("hidden-toggle").onclick = $("hidden-empty-show").onclick = () => {
  hiddenOpen = !hiddenOpen;
  paint();
  restoreFocus([$("hidden-toggle"), $("hidden-empty-show")]);
  if (hiddenOpen) hiddenCap.scrollIntoView({ block: "start" });
};

function probe(p) {
  if (p.blocked) return t("blocked");
  if (p.ipv6Only) return t("ipv6");
  if (!p.inTailnet) return t("verifyNetwork");
  if (!p.online || p.smbProbeState === "offline") {
    return t("offline") + (p.mounts.some(m => m.enabled) ? " · " + t("pending") : "");
  }
  if (p.smbProbeState === "closed") return t("closed");
  if (p.smbProbeState !== "open" || !p.smb) return t("unchecked");
  const count = p.mounts.filter(m => m.mounted).length;
  return count ? t("connectedCount", count) : t("online");
}
function peerError(v) {
  return !!v.cleanup || !!v.invalid || v.p.mounts.some(failed) || v.p.smbProbeState === "closed" ||
    v.list.status === "error" || (v.list.status === "auth" && v.auth);
}

function setPill(el, kind, text) {
  el.hidden = !kind;
  if (!kind) return;
  if (el.dataset.kind !== kind) {
    el.dataset.kind = kind;
    el.className = "access-pill " + kind;
    el.replaceChildren(icon(kind === "danger" ? "ban" : "shield", 12), node("span"));
  }
  label(el.lastChild, text);
}

function paintPeer(v) {
  const { p, list } = v;
  const open = openPeers.has(v.key);
  const ready = available(p);
  const busy = locked(v);
  const status = probe(p);
  v.head.setAttribute("aria-expanded", String(open));
  titled(v.title, nameOf(p));
  titled(v.meta, [aliasOf(p) && p.name, p.ip, status].filter(Boolean).join(" · "));
  v.el.classList.toggle("is-blocked", !!p.blocked);
  v.head.firstChild.className = "device " + (p.blocked ? "blocked" : ready ? "ok" : "");
  v.head.querySelector(".probe").className = "probe " + (p.blocked || peerError(v) ? "danger" : ready ? "ok" : "");
  const access = p.blocked ? "danger" : state.inboundRestrict && p.inboundAllowed ? "allow" : "";
  setPill(v.pill, access, access && t(access === "danger" ? "restrictedPill" : "allowedPill"));
  label(v.unhide, t("showAgain"));
  v.unhide.setAttribute("aria-label", nameOf(p) + " · " + t("showPeer"));
  v.more.title = t("peerMenu", nameOf(p));
  v.more.setAttribute("aria-label", v.more.title);
  v.details.hidden = !open;
  if (!open) return;
  v.cleanupBox.hidden = !v.cleanup;
  label(v.cleanupNote, v.cleanup ? logoutNotes(v.cleanup.out).join("\n") : "");
  label(v.cleanupBox.firstChild, t("incomplete"));
  label(v.cleanupAction, t("retryLogout"));
  label(v.retry, t("retry"));
  label(v.signIn, t("signAgain"));
  label(v.logout, t("logout"));
  v.cleanupAction.disabled = busy;
  v.blockedBar.hidden = !p.blocked;
  label(v.blockedNote, t("blockedInfo"));
  label(v.unblock, t("unblockPeer"));
  v.unblock.disabled = busy || securityBusy || !p.id || !state.tailnetId || !!state.securityStoreBlocked;
  const names = new Map(p.mounts.map(m => [m.share.toLowerCase(), m.share]));
  for (const name of list.shares || []) if (!names.has(name.toLowerCase())) names.set(name.toLowerCase(), name);
  sync(v.rows, names.values(), name => name.toLowerCase(), shareRow, (el, name) => updateRow(el, v, name));
  const notes = {
    idle: "", loading: t("loading"), signed_out: t("signedOut"),
    ok: list.truncated ? t("truncated") : list.shares?.length ? "" : t("noShares"),
    error: v.conflict ? "" : list.code != null ? windowsError(list.code) : list.timeout ? t("listTimeout") : message(list.message, t("listFailed")),
    auth: v.auth ? "" : t("authRequired"),
  };
  const info = !p.inTailnet ? t("outside")
    : v.cleanup || p.blocked ? ""
    : p.ipv6Only ? t("ipv4Required")
    : !ready ? (p.smbProbeState === "closed" ? t("checkSharing") : p.online ? "" : t("offlineInfo"))
    : busy ? (v.busy ? t("applying") : "") : notes[list.status];
  v.info.hidden = !info;
  v.info.className = list.status === "error" ? "danger" : "";
  label(v.info, info || "");
  v.retry.hidden = p.blocked || !p.inTailnet || p.ipv6Only || !!v.cleanup || list.status === "loading" ||
    (ready && !["error", "signed_out"].includes(list.status) && !list.truncated);
  v.retry.disabled = busy || (!ready && refreshing);
  v.signIn.hidden = p.blocked || !ready || !!v.cleanup || v.auth || !["auth", "error", "signed_out"].includes(list.status);
  v.signIn.disabled = busy;
  const warning = credentialWarning(p);
  v.credentials.hidden = !(warning || p.hasCred || p.savedUser || p.sessionVerified || list.status === "auth" || v.auth || (!p.inTailnet && p.mounts.length));
  v.credWarning.hidden = !warning;
  label(v.credWarning, warning);
  v.credName.hidden = !!p.credCheckFailed;
  label(v.credName, !warning && p.savedUser ? t("savedUser", p.savedUser) : p.hasCred ? t("hasCred") : t("noCred"));
  label(v.session, p.sessionVerified ? t("verified") : p.hasCred || p.savedUser ? t("unverified") : t("noSession"));
  v.logout.disabled = busy || p.ipv6Only;
  v.logout.hidden = !!v.cleanup;
  v.form.hidden = !v.auth || !!v.cleanup || !p.inTailnet;
  if (v.form.hidden) clearPass(v);
  const a = v.form.parts;
  label(a.badge, t("keepOpen"));
  label(a.userLabel, t("username"));
  label(a.passLabel, t("password"));
  label(a.example, t("userTip"));
  label(a.hint, t("passTip"));
  label(a.reveal, t(a.pass.type === "password" ? "show" : "mask"));
  a.reveal.setAttribute("aria-label", t("showPass"));
  label(a.save.lastChild, t("remember"));
  label(a.conflict, t("recover"));
  label(a.cancel, t("cancel"));
  a.user.placeholder = (p.name || "PC") + "\\" + t("account");
  a.error.hidden = !v.invalid;
  if (v.invalid) label(a.error, v.invalid.code != null ? windowsError(v.invalid.code)
    : message(v.invalid.raw, t(v.invalid.key)));
  a.conflict.hidden = !v.conflict;
  for (const input of [a.user, a.pass]) input.setAttribute("aria-invalid", String(!!v.invalid));
  for (const el of v.form.elements) el.disabled = busy;
  a.submit.disabled = busy || !ready;
  label(a.submit, authBusy.has(p.ip) ? t("loggingIn") : ready ? t("login") : t("waiting"));
  v.form.setAttribute("aria-busy", String(authBusy.has(p.ip)));
}

// After reconnection, queue one list request until authentication finishes.
function requestIdleList(v, afterAuth = false) {
  if (!current(v) || !openPeers.has(v.key) || !available(v.p) || v.list.status !== "idle" || v.cleanup) return;
  if (authBusy.has(v.p.ip)) {
    pendingListAfterAuth.add(v.p.ip);
    return;
  }
  loadShares(v, afterAuth);
}

function loadShares(v, afterAuth = false) {
  if (!current(v) || !available(v.p) || locked(v) || v.cleanup) return;
  if (v.list.status === "loading") return v.pending;
  const seq = ++v.seq;
  v.list = { ...v.list, status: "loading" };
  paintPeer(v);
  v.pending = (async () => {
    let result;
    let timeout;
    try {
      // Expire the UI request only. The IPC call itself cannot be cancelled.
      const deadline = new Promise(resolve => {
        timeout = setTimeout(() => resolve({
          status: "error", timeout: true,
        }), SHARE_TIMEOUT_MS);
      });
      result = await Promise.race([invoke("list_shares", { ip: v.p.ip }), deadline]);
    } catch (err) {
      result = { status: "error", message: message(err) };
    } finally {
      clearTimeout(timeout);
    }
    if (!current(v) || v.seq !== seq) return;
    v.list = result;
    // Keep the form if the user is already editing it.
    const editing = v.form.contains(document.activeElement) && document.activeElement.matches("input");
    if (afterAuth && result.status === "ok" && !editing && !v.form.parts.pass.value && !v.invalid) {
      if (v.form.contains(document.activeElement)) v.head.focus({ preventScroll: true });
      v.auth = false;
    }
    const opening = !v.auth && (result.status === "auth" || result.code === 1219);
    if ((result.status === "auth" || result.code === 1219) && (!v.auth || (afterAuth && !v.invalid))) {
      v.auth = true;
      v.conflict = result.code === 1219;
      v.invalid = result.code != null || result.message
        ? { code: result.code, raw: result.message, key: "authRequired" } : "";
      if (!v.form.parts.user.value && !credentialWarning(v.p)) v.form.parts.user.value = v.p.savedUser || "";
    }
    paint();
    if (opening && v.form.getClientRects().length && !sheet.open && !preferences.open) {
      v.form.scrollIntoView({ block: "nearest" });
    }
  })();
  return v.pending;
}

const hiddenCap = node("h3", "hidden-cap");
hiddenCap.id = "hidden-cap";
function filterPeers() {
  const query = $("search").value.toLowerCase().trim();
  const hiddenTotal = Array.from(peers.values()).filter(v => isHidden(v.p)).length;
  if (!hiddenTotal) hiddenOpen = false;
  let shown = 0;
  let tucked = 0;
  for (const v of peers.values()) {
    const { p } = v;
    const fields = [aliasOf(p), p.name, p.ip, ...(v.list.shares || []), ...p.mounts.flatMap(m => [m.share, m.letter + ":"])];
    const editing = v.auth && v.form.contains(document.activeElement);
    const match = editing || ((!highlightedErrors || peerError(v)) && fields.some(text => text?.toLowerCase().includes(query)));
    const hidden = isHidden(p);
    const visible = match && (!hidden || hiddenOpen);
    if (match && hidden) tucked++;
    else if (match) shown++;
    if (!visible) clearPass(v);
    v.el.hidden = !visible;
    v.el.classList.toggle("is-hidden", hidden);
    v.unhide.hidden = !hidden;
  }
  syncAuthWindow();
  const filtering = !!query || highlightedErrors;
  const count = shown + (hiddenOpen ? tucked : 0);
  const allHidden = !filtering && !hiddenOpen && hiddenTotal > 0 && hiddenTotal === peers.size;
  label($("peers-label"), t("others") + " · " + count);
  $("empty").hidden = count > 0 || allHidden || state?.phase !== "ready";
  label($("empty"), peers.size ? t("noMatch") :
    t("noPeers"));
  hiddenCap.hidden = !hiddenOpen || !tucked;
  label(hiddenCap, t("hiddenCap", tucked));
  $("hidden-empty").hidden = !allHidden;
  label($("hidden-empty-show"), t("showHidden", hiddenTotal));
  $("hidden-bar").hidden = !hiddenTotal || allHidden;
  label($("hidden-toggle"), hiddenOpen ? t("collapseHidden")
    : filtering && tucked ? t("showHiddenMatches", tucked) : t("showHidden", hiddenTotal));
  $("hidden-toggle").setAttribute("aria-expanded", String(hiddenOpen));
  $("hidden-restore-all").hidden = !hiddenOpen;
}
$("search").oninput = () => {
  clearPasswords();
  filterPeers();
};
$("errors").onclick = () => {
  clearPasswords();
  highlightedErrors = !highlightedErrors;
  $("errors").setAttribute("aria-pressed", String(highlightedErrors));
  filterPeers();
};

const networkStates = {
  initializing: ["initializing", "initializing"],
  ok: ["ok"],
  missing: ["missing", "needApp"],
  needs_login: ["needs_login", "needLogin", "trayHint"],
  stopped: ["stopped", "needStart", "trayHint"],
  timeout: ["timeout", "needWait", "networkHint"],
  error: ["networkError", "needCheck", "networkHint"],
};
function paint() {
  if (!state) return;
  preserveView(() => {
    const ready = state.phase === "ready";
    const network = ready ? state.tailscale : "initializing";
    const [short, title, detail] = networkStates[network] || networkStates.error;
    const online = state.peers.filter(p => p.online && p.inTailnet).length;
    label($("network"), t(short, online));
    $("network").className = network === "ok" ? "ok" : network === "initializing" ? "" : "warn";
    $("setup").hidden = network === "ok";
    $("browse").hidden = network !== "ok";
    $("remote-security-blocked").hidden = !state.securityStoreBlocked;
    label($("setup-title"), title ? t(title) : "");
    label($("setup-detail"), detail ? t(detail) : "");
    $("steps").hidden = $("check").hidden = network === "initializing";
    $("download").hidden = network !== "missing";
    $("check").className = network === "missing" ? "outline" : "primary";
    label($("version"), state.appVersion ? "v" + state.appVersion : "");
    const drives = state.peers
      .filter(canManage)
      .flatMap(p => p.mounts.filter(m => m.mounted).map(m => ({ p, m })))
      .sort((a, b) => a.m.letter.localeCompare(b.m.letter));
    quickDrives(ready ? drives : []);
    $("active-count").hidden = network !== "ok";
    label($("active-count"), String(drives.length || online));
    const errors = Array.from(peers.values()).filter(v => peerError(v) && !isHidden(v.p)).length;
    $("error-count").hidden = network !== "ok" || !errors;
    label($("error-count"), "! " + errors);
    $("error-count").title = t("error") + " · " + errors;
    $("error-count").setAttribute("aria-label", $("error-count").title);
    const observed = state.lastObservedAt;
    label($("observed"), observed ? t("checked", new Date(observed).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" })) : "");
    const views = Array.from(peers.values());
    const tucked = views.filter(v => isHidden(v.p));
    const rows = views.filter(v => !tucked.includes(v));
    if (tucked.length) rows.push(hiddenCap, ...tucked);
    sync($("peers"), rows, v => v === hiddenCap ? "hidden" : String(v.uid), v => v === hiddenCap ? hiddenCap : v.el,
      (_, v) => { if (v !== hiddenCap) paintPeer(v); });
    filterPeers();
    if (rowMenu && (!current(rowMenu.v) || rowMenu.v.el.hidden)) closeRowMenu();
    paintLocal();
    $("pin").disabled = !ready || pinBusy;
    $("pin").setAttribute("aria-pressed", String(state.pinned));
    $("pin").title = state.pinned ? t("unpin") : t("pin");
    $("pin").setAttribute("aria-label", $("pin").title);
    $("autostart").disabled = !ready || savingStart;
    $("autostart").checked = state.autostart;
    const hints = [];
    if (state.autostartStatus === "stale") hints.push(t("stale"));
    if (state.autostartStatus === "unknown") hints.push(t("startUnknown"));
    if (state.persistenceWarning) hints.push(t("persistence"));
    $("warning").hidden = !hints.length;
    label($("warning"), hints.join(" · "));
  });
}

// Keep signed-out state until the next explicit request.
function accept(next) {
  if (!Number.isSafeInteger(next?.revision)) throw t("badState");
  if (state && next.revision <= state.revision) return;
  next.blockedPeers ||= [];
  next.inboundAllowedPeers ||= [];
  next.peerAliases ||= {};
  next.hiddenPeers ||= [];
  const previous = state;
  const old = new Map(peers);
  const switched = previous && previous.tailnetId !== next.tailnetId && previous.tailnetId && next.tailnetId;
  peers.clear();
  for (const p of next.peers) {
    const key = p.ip && !p.ipv6Only ? p.ip : "id:" + p.id;
    let v = old.get(key);
    if (v && (switched || (v.p.id && p.id && v.p.id !== p.id))) {
      openPeers.delete(key);
      v = null;
    }
    if (!v) v = makePeer(p, key);
    if ((!p.smb || !p.online || !p.inTailnet || next.tailscale !== "ok") && v.list.status !== "signed_out") {
      pendingListAfterAuth.delete(p.ip);
      if (v.list.status !== "idle" || v.p.smb) v.seq++;
      v.list = { status: "idle" };
    }
    if ((p.credForeign || p.credCheckFailed) &&
        (old.get(key) !== v || p.credForeign !== v.p.credForeign || p.credCheckFailed !== v.p.credCheckFailed)) {
      v.form.parts.user.value = "";
      v.form.parts.remember.checked = false;
      clearPass(v);
    }
    if (!p.inTailnet || next.tailscale !== "ok") clearPass(v);
    v.p = p;
    peers.set(key, v);
  }
  for (const [key, v] of old) {
    if (peers.get(key) !== v) {
      pendingListAfterAuth.delete(v.p.ip);
      clearPass(v);
      openPeers.delete(key);
    }
  }
  state = next;
  paint();
  for (const v of peers.values()) requestIdleList(v);
}

function exposureLabel(value) {
  return t(["tailnet_only", "broader_firewall"].includes(value) ? value : "scopeUnknown");
}
function shareOutcome(result, fallback, removed = false) {
  accept(result.snapshot);
  if (result.cancelled) {
    toast(t("cancelled"));
    return;
  }
  const details = [message(result.message, fallback)];
  if (!removed && result.exposure) details.push(exposureLabel(result.exposure));
  if (!removed && result.otherWriters) details.push(t("writers"));
  // The IPC response embeds cleanup, ACL and refresh warnings in its translated message.
  const delayed = /taking longer than expected|delayed|지연|時間がかかって|遅延|延迟|用时较长/i.test(details[0]);
  const cleanupFailed = /firewall|방화벽|ファイアウォール|防火墙/i.test(details[0]);
  const unverified = /could not be verified|unverified|미확인|未確認|尚未验证|未验证/i.test(details[0]);
  const warning = message(result.snapshot?.persistenceWarning, "");
  if (warning && !details[0].includes(warning)) details.push(warning);
  const uncertain = result.snapshot?.persistenceWarning || delayed || (removed
    ? cleanupFailed
    : result.exposure !== "tailnet_only" || result.otherWriters || unverified);
  toast(details.join("\n"), uncertain ? "warning" : "success");
}

function permissionPicker() {
  const rights = node("fieldset");
  rights.append(node("legend", "", t("permissions")));
  function choice(text, checked) {
    const radio = node("input");
    radio.type = "radio";
    radio.name = "permission";
    radio.value = checked ? "read" : "write";
    radio.checked = checked;
    const wrapper = node("label");
    wrapper.append(radio, text);
    rights.append(wrapper);
    return radio;
  }
  const read = choice(t("recommend"), true);
  choice(t("edit"), false);
  const warning = node("p", "warn", t("editWarn"));
  warning.setAttribute("role", "alert");
  warning.hidden = true;
  rights.append(warning);
  rights.onchange = () => { warning.hidden = read.checked; };
  return { rights, read };
}

async function submitShare(view, command, args, validate, fallback, confirmed = false) {
  if (!ownsSheet(view)) throw t("shareChanged");
  validate();
  const result = await invoke(command, args);
  const removing = command === "remove_share";
  if (!result.needsConfirm) {
    if (view.picked && result.cancelled) clearPicked();
    view.picked = false;
    shareOutcome(result, fallback, removing);
    return;
  }
  if (!ownsSheet(view)) return;
  accept(result.snapshot);
  // Never reuse approval if the backend asks for another review.
  if (confirmed || result.needsConfirm !== (removing ? "open_files" : "exposure")) {
    view.confirm.hidden = true;
    throw t("shareChanged");
  }
  const count = result.openFilesCount;
  const warning = removing
    ? [Number.isInteger(count) ? t("fileCount", count) : t("fileCountUnknown"), t("remoteLoss")]
    : [t(result.exposure === "broader_firewall" ? "exposureBroader" : "exposureUnknown")];
  const approved = removing ? { ...args, forceOpenFiles: true } : { ...args, allowBroader: true };
  return () => {
    sheet.setAttribute("role", "alertdialog");
    label($("sheet-title"), t(removing ? "remoteFiles" : "checkExposure"));
    label($("sheet-description"), [args.name, args.path, ...warning, t("uac")].filter(Boolean).join("\n\n"));
    view.fields.replaceChildren();
    $("sheet-error").hidden = true;
    sheet.querySelector(".sheet-content").scrollTop = 0;
    view.confirm.classList.add("danger");
    label(view.confirm, t(removing ? "forceStop" : "continueShare"));
    view.run = () => submitShare(view, command, approved, validate, fallback, true);
    queueMicrotask(() => { if (ownsSheet(view)) $("cancel").focus(); });
  };
}

function review(candidate) {
  const { path, suggestedName, accountName, tailnetReady, tailnetWarning, alreadyShared } = candidate;
  const name = node("input");
  name.id = "share-name";
  name.value = suggestedName;
  name.required = true;
  name.maxLength = 80;
  const nameLabel = node("label", "", t("shareName"));
  nameLabel.htmlFor = name.id;
  const { rights, read } = permissionPicker();
  const originalNet = state.tailnetId;
  const validate = () => {
    if (!tailnetReady || state.tailscale !== "ok" || state.tailnetId !== originalNet || state.localSharesError ||
        state.selfAccount !== accountName) throw t("recheckNet");
    if (state.myShares.some(s => s.name.toLowerCase() === name.value.toLowerCase())) throw t("duplicate");
  };
  const view = showSheet(t("review"), path + "\n" + t("access") + " · " + accountName, t("start"), () => {
    const value = name.value;
    if (!value.trim() || value !== value.trim() || /[\\/\[\]:|<>+=;,?*"\u2018-\u201f\u0000-\u001f\u007f-\u009f]|[.$]$/u.test(value) ||
      /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(value)) throw t("badName");
    return submitShare(view, "create_share", { path, name: value, readOnly: read.checked, allowBroader: false }, validate, t("started"));
  }, false, $("add"));
  if (!view) {
    clearPicked();
    return sheetOccupied();
  }
  view.picked = true;
  const { fields } = view;
  fields.append(nameLabel, name, rights,
    node("p", "", t("firewall")));
  if (alreadyShared) fields.append(node("p", "warn", t("alreadyShared")));
  if (!tailnetReady || tailnetWarning) fields.append(node("p", "warn", message(tailnetWarning, t("selectAgain"))));
  view.confirm.disabled = !tailnetReady;
}

$("add").onclick = async () => {
  if (picking || sheet.open) return;
  picking = true;
  paintLocal();
  try {
    const candidate = await invoke("pick_share_folder");
    if (candidate) {
      if (hideRequested || document.hidden) clearPicked();
      else review(candidate);
    }
  } catch (err) {
    toast(message(err, t("pickFailed")), "error");
  } finally {
    picking = false;
    paintLocal();
  }
};

function editLocal(s, remove) {
  const picker = !remove && s.readOnly == null ? permissionPicker() : null;
  const readOnly = s.readOnly !== true;
  const account = state.selfAccount;
  const action = remove ? t("stop") : picker ? t("permissionsChange") : readOnly ? t("makeRead") : t("makeWrite");
  const impact = remove ? t("stopWarn")
    : picker ? t("pickPermission")
    : readOnly ? t("readWarn")
    : t("editWarn");
  const originalNet = state.tailnetId;
  const validate = () => {
    const live = state.myShares.find(item => item.name === s.name);
    if (state.localSharesError || !live?.managed || !live.canModify || live.path !== s.path ||
      live.readOnly !== s.readOnly || account !== state.selfAccount || live.aclStatus !== s.aclStatus) {
      throw t("shareChanged");
    }
    if (!remove && originalNet !== state.tailnetId) throw t("recheckNet");
  };
  const view = showSheet(action, [s.name, s.path, account, impact, t("uac")].filter(Boolean).join("\n"), action, () => {
    return remove
      ? submitShare(view, "remove_share", { name: s.name, forceOpenFiles: false }, validate, t("shareStopped"))
      : submitShare(view, "set_share_mode", { name: s.name, readOnly: picker ? picker.read.checked : readOnly, allowBroader: false }, validate, t("updated"));
  }, remove || !readOnly);
  if (view && picker) {
    view.fields.append(picker.rights);
    picker.rights.addEventListener("change", () => {
      if (!ownsSheet(view)) return;
      view.confirm.classList.toggle("danger", !picker.read.checked);
      label(view.confirm, picker.read.checked ? t("makeRead") : t("makeWrite"));
    });
  }
}

function localCard(s) {
  const el = node("article", "card");
  const title = node("h3", "selectable");
  const path = node("span", "path");
  const badges = node("div", "cluster");
  const actions = node("div", "actions");
  const copyPath = button(t("copyPath"));
  actions.append(copyPath);
  const change = button(t("permissionsChange"), "outline");
  const stop = button(t("stop"), "danger");
  if (s.managed) actions.append(change, stop);
  el.append(title, path, badges, actions);
  el.parts = { title, path, badges, copyPath, change, stop };
  return el;
}
function updateLocal(el, s) {
  const { title, path, badges, copyPath, change, stop } = el.parts;
  label(copyPath, t("copyPath"));
  label(change, t("permissionsChange"));
  label(stop, t("stop"));
  label(title, s.name);
  label(path, s.path || t("noPath"));
  copyPath.hidden = !s.path;
  copyPath.onclick = () => copy(s.path);
  const tags = [[s.readOnly == null ? t("noRights") : s.readOnly ? t("read") : t("write"),
    s.readOnly == null ? "warn" : ""]];
  if (s.aclStatus !== "verified") {
    tags.push([({ drifted: t("drifted"), requested: t("requested") })[s.aclStatus] || t("uncheckedRights"), "warn"]);
  }
  tags.push([exposureLabel(s.exposure), s.exposure === "tailnet_only" ? "ok" : "warn",
    s.exposure === "tailnet_only" ? t("tailnetTip") : s.exposure === "broader_firewall" ? t("firewallTip") : ""]);
  if (s.otherWriters) tags.push([t("writers"), "warn"]);
  if (s.managed && !s.canModify) tags.push([t("locked"), "warn"]);
  sync(badges, tags, item => item[0], () => node("span"), (badge, [text, tone, hint]) => {
    badge.title = hint || text;
    badge.className = "badge " + tone;
    label(badge, text);
  });
  if (s.managed) {
    change.disabled = cleanupBusy || securityBusy || picking || !s.canModify || !!state.localSharesError || !!state.securityStoreBlocked;
    stop.disabled = cleanupBusy || securityBusy || picking || !s.canModify || !!state.localSharesError;
    change.onclick = () => editLocal(s, false);
    stop.onclick = () => editLocal(s, true);
  }
}
$("retry-cleanup").onclick = $("settings-retry-cleanup").onclick = async () => {
  if (cleanupBusy || !state?.firewallCleanupPending) return;
  cleanupBusy = true;
  paintLocal();
  try {
    const result = await invoke("retry_firewall_cleanup");
    accept(result.snapshot);
    if (result.cancelled) toast(t("cancelled"));
    else if (state.firewallCleanupPending) toast(t("cleanupPending"), "warning");
    else {
      const cleaned = message(result.message, t("cleaned"));
      const warning = message(result.snapshot.persistenceWarning, "");
      toast(warning ? cleaned + "\n" + warning : cleaned, warning ? "warning" : "success");
    }
  } catch (err) {
    toast(message(err, t("cleanupPending")), "warning");
  } finally {
    cleanupBusy = false;
    paintLocal();
  }
};
async function saveInboundPolicy(restrict, allowedPeers, done = t("policySaved")) {
  if (securityBusy || !state || state.securityStoreBlocked) return;
  securityBusy = true;
  paint();
  try {
    accept(await invoke("set_inbound_policy", { restrict, allowedPeers }));
    const stale = state.firewallPolicyStale;
    const text = stale ? done + "\n" + t("policySyncHint") : done;
    toast(text, stale ? "warning" : "success", null, applyAction());
  } catch (err) {
    failToast(err);
  } finally {
    securityBusy = false;
    paint();
  }
}

function entryName(e) {
  return aliasOf({ id: e.peerId }) || viewOf(e.peerId)?.p.name || e.name || e.ip || e.peerId;
}
// Preserve active saved entries when whitelist is already enforced; never silently resurrect hidden stale entries when turning whitelist on from the context menu.
function setAllowed(entry, allow) {
  const base = state.inboundRestrict ? state.inboundAllowedPeers : [];
  const rest = base.filter(e => e.peerId !== entry.peerId);
  const next = allow ? [...rest, entry] : rest;
  // Allowing a PC has no effect unless the allow list is enforced.
  return saveInboundPolicy(allow || !!state.inboundRestrict, next,
    allow ? t("allowedOn", entryName(entry), next.length) : t("allowedOff", entryName(entry)));
}

$("inbound-restrict").onchange = ev => saveInboundPolicy(ev.target.checked, state.inboundAllowedPeers);

function applyAction() {
  return state.firewallPolicyStale && !state.localSharesError && !state.securityStoreBlocked
    ? { label: t("applyNow"), run: syncFirewall } : null;
}
async function syncFirewall() {
  if (cleanupBusy || securityBusy || picking || !state?.firewallPolicyStale || state.localSharesError || state.securityStoreBlocked || state.firewallCleanupPending) return;
  securityBusy = true;
  paintLocal();
  try {
    const result = await invoke("sync_firewall_policy");
    shareOutcome(result, t("firewallSynced"));
  } catch (err) {
    toast(message(err), "error");
  } finally {
    securityBusy = false;
    paintLocal();
  }
}
$("sync-firewall").onclick = $("settings-sync-firewall").onclick = syncFirewall;

function confirmEmergencyLock(trigger) {
  if (!state || securityBusy || cleanupBusy) return;
  const managed = state.myShares.filter(s => s.managed);
  const names = managed.map(s => s.name).join(", ");
  const desc = [names ? t("myFolders") + " · " + names : "", t("emergencyLockWarn"), t("uac")].filter(Boolean).join("\n\n");
  const view = showSheet(t("emergencyLockTitle"), desc, t("emergencyLockAction"), async () => {
    securityBusy = true;
    paintLocal();
    try {
      const result = await invoke("emergency_lock_shares");
      accept(result.snapshot);
      if (result.cancelled) {
        toast(t("cancelled"));
        return;
      }
      const msg = message(result.message, t("emergencyLocked"));
      const partial = !result.firewallRemoved || state.myShares.some(s => s.managed);
      toast(msg, partial ? "warning" : "success");
    } finally {
      securityBusy = false;
      paintLocal();
    }
  }, true, trigger);
  if (!view) sheetOccupied();
}
$("emergency-lock").onclick = () => confirmEmergencyLock($("emergency-lock"));
$("settings-emergency-lock").onclick = () => {
  preferences.close();
  confirmEmergencyLock($("settings"));
};

async function changeAliases(entries, done, action = null) {
  if (listBusy) return;
  listBusy = true;
  paintSettings();
  try {
    for (const [peerId, alias] of entries) accept(await invoke("set_peer_alias", { peerId, alias }));
    toast(done, "success", done, action);
  } catch (err) {
    failToast(err);
  } finally {
    listBusy = false;
    paintSettings();
  }
}
$("pref-clear-aliases").onclick = () => {
  const before = Object.entries(state.peerAliases);
  changeAliases(before.map(([id]) => [id, null]), t("aliasesCleared"),
    { label: t("undo"), run: () => changeAliases(before, t("undone")) });
};

function allowRow() {
  const el = node("label", "allow-item");
  const box = node("input");
  box.type = "checkbox";
  const text = node("span", "truncate");
  const ip = node("small");
  const badge = node("span", "badge danger");
  el.append(box, text, badge, ip);
  el.parts = { box, text, ip, badge };
  return el;
}
function ruleRow() {
  const el = node("div", "kv");
  const text = node("span", "lbl");
  const name = node("span", "truncate");
  const sub = node("small");
  text.append(name, sub);
  const side = node("span", "val");
  const badge = node("span", "badge");
  const action = button("", "outline");
  side.append(badge, action);
  el.append(text, side);
  el.parts = { name, sub, badge, action };
  return el;
}
function setBadge(id, text, tone = "") {
  $(id).className = "badge " + tone;
  label($(id), text);
}

function paintSettings() {
  const { securityStoreBlocked, hostSmb1Enabled, hostInsecureGuest, firewallPolicyStale, firewallCleanupPending,
    blockedPeers, inboundAllowedPeers, inboundRestrict } = state;
  const alert = !!(securityStoreBlocked || hostSmb1Enabled || hostInsecureGuest || firewallPolicyStale || firewallCleanupPending);
  for (const id of ["settings", "pref-tab-security"]) $(id).classList.toggle("has-warn", alert);
  $("settings").title = t(alert ? "settingsWarn" : "settings");
  $("settings").setAttribute("aria-label", $("settings").title);

  const managed = state.myShares.filter(s => s.managed).length;
  const busy = securityBusy || cleanupBusy || picking;
  const policyDisabled = busy || state.phase !== "ready" || state.tailscale !== "ok" || !!securityStoreBlocked;
  $("inbound-restrict").checked = !!inboundRestrict;
  $("inbound-restrict").disabled = policyDisabled;
  label($("inbound-hint"), t(inboundRestrict ? "inboundRestrictHint" : "inboundAllHint"));
  $("inbound-peers").hidden = !inboundRestrict;
  if (inboundRestrict) {
    const eligible = state.peers
      .filter(p => p.inTailnet && !p.ipv6Only && p.id)
      .sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
    if (!eligible.length) {
      $("inbound-peers").replaceChildren(node("p", "", t("noAllowPeers")));
    } else {
      sync($("inbound-peers"), eligible, p => p.id, allowRow, (el, p) => {
        const { box, text, ip, badge } = el.parts;
        box.checked = !p.blocked && !!p.inboundAllowed;
        box.disabled = policyDisabled || !!p.blocked;
        box.onchange = () => setAllowed(policyEntry(p), box.checked);
        titled(text, nameOf(p));
        label(ip, p.ip);
        badge.hidden = !p.blocked;
        label(badge, t("blocked"));
      });
    }
  }
  const [rule, ruleTone] = firewallCleanupPending ? ["fwCleanup", "warn"]
    : firewallPolicyStale ? ["fwStale", "warn"]
    : securityStoreBlocked || state.localSharesError ? ["unknown", "warn"] : managed ? ["fwApplied", "ok"] : ["fwNone"];
  setBadge("firewall-status", t(rule), ruleTone);
  $("settings-sync-firewall").hidden = !firewallPolicyStale || !!firewallCleanupPending || !!securityStoreBlocked;
  $("settings-sync-firewall").disabled = $("sync-firewall").disabled;
  $("settings-retry-cleanup").hidden = !firewallCleanupPending;
  $("settings-retry-cleanup").disabled = $("retry-cleanup").disabled;

  const rules = [...blockedPeers.map(e => ({ e, blocked: true })),
    ...(inboundRestrict ? inboundAllowedPeers : []).map(e => ({ e, blocked: false }))];
  $("no-rules").hidden = rules.length > 0;
  sync($("peer-rules"), rules, ({ e, blocked }) => [blocked, e.tailnetId, e.peerId].join("/"), ruleRow, (el, { e, blocked }) => {
    const { name, sub, badge, action } = el.parts;
    const live = viewOf(e.peerId)?.p;
    const host = live?.name || e.name;
    const title = entryName(e);
    titled(name, title);
    label(sub, [host !== title && host, live?.ip || e.ip, t(!live ? "goneRule" : live.online ? "online" : "offline")]
      .filter(Boolean).join(" · "));
    badge.className = "badge " + (blocked ? "danger" : "ok");
    label(badge, t(blocked ? "blocked" : "allowedBadge"));
    label(action, t(blocked ? "unblockPeer" : "removeRule"));
    action.setAttribute("aria-label", title + " · " + action.textContent);
    action.disabled = policyDisabled;
    action.onclick = () => {
      if (blocked) applyPeerBlock(e, false).catch(failToast);
      else setAllowed(e, false);
    };
  });

  setBadge("status-store", t(securityStoreBlocked ? "storeBad" : "storeOk"), securityStoreBlocked ? "danger" : "ok");
  setBadge("status-smb1", t(hostSmb1Enabled ? "onRisk" : "offSafe"), hostSmb1Enabled ? "warn" : "ok");
  setBadge("status-guest", t(hostInsecureGuest ? "onRisk" : "offSafe"), hostInsecureGuest ? "warn" : "ok");
  setBadge("emergency-status", state.localSharesError ? t("unknown") : managed ? t("sharesActive", managed) : t(firewallCleanupPending ? "fwCleanup" : "fwNone"),
    state.localSharesError || (!managed && firewallCleanupPending) ? "warn" : managed ? "ok" : "");
  $("settings-emergency-lock").disabled = busy || (!managed && !firewallCleanupPending);

  $("pref-autostart").checked = !!state.autostart;
  $("pref-autostart").disabled = state.phase !== "ready" || savingStart;
  $("pref-pin").checked = !!state.pinned;
  $("pref-pin").disabled = state.phase !== "ready" || pinBusy;
  const aliases = Object.keys(state.peerAliases).length;
  label($("pref-hidden-count"), String(state.hiddenPeers.length));
  label($("pref-alias-count"), String(aliases));
  $("pref-restore-hidden").disabled = listBusy || !state.hiddenPeers.length;
  $("pref-clear-aliases").disabled = listBusy || !aliases;
  label($("pref-self"), state.selfName || t("thisPC"));
  label($("pref-account"), state.selfAccount || t("noAccount"));
  $("pref-copy-account").disabled = !state.selfAccount;
}

function paintLocal() {
  $("local-security-blocked").hidden = !state.securityStoreBlocked;
  const hostIssues = [];
  if (state.hostSmb1Enabled) hostIssues.push(t("hostSmb1"));
  if (state.hostInsecureGuest) hostIssues.push(t("hostGuest"));
  $("host-security").hidden = !hostIssues.length;
  label($("host-security-detail"), hostIssues.join("\n"));
  $("firewall-stale").hidden = !state.firewallPolicyStale || !!state.securityStoreBlocked;
  $("sync-firewall").disabled = cleanupBusy || securityBusy || picking || !!state.localSharesError || !!state.securityStoreBlocked;
  $("cleanup-pending").hidden = !state.firewallCleanupPending;
  $("retry-cleanup").disabled = cleanupBusy || securityBusy || picking || !!state.localSharesError;
  const managed = state.myShares.filter(s => s.managed);
  const external = state.myShares.filter(s => !s.managed);
  $("emergency-lock").hidden = !managed.length && !state.firewallCleanupPending;
  $("emergency-lock").disabled = cleanupBusy || securityBusy || picking;
  $("local-security-bar").className = state.securityStoreBlocked ? "danger" : state.inboundRestrict ? "ok" : "";
  label($("security-mode"), state.securityStoreBlocked ? t("modeLocked")
    : state.inboundRestrict ? t("modeSelected", state.inboundAllowedPeers.length) : t("modeAll"));
  setPill($("blocked-count"), state.blockedPeers.length ? "danger" : "", t("blockedCount", state.blockedPeers.length));
  label($("managed-count"), state.localSharesError ? "?" : String(managed.length));
  label($("local-count"), String(managed.length));
  label($("self"), state.selfName || t("thisPC"));
  label($("account"), state.selfAccount || t("noAccount"));
  $("copy-account").disabled = !state.selfAccount;
  $("local-error").hidden = !state.localSharesError;
  label($("local-detail"), message(state.localSharesError, t("outdated")));
  $("add").disabled = cleanupBusy || securityBusy || picking || state.phase !== "ready" || !!state.localSharesError || !!state.securityStoreBlocked;
  label($("add"), picking ? t("picking") : t("add"));
  $("no-local").hidden = !!managed.length || !!state.localSharesError;
  $("external-group").hidden = !external.length;
  sync($("managed"), managed, s => s.name, localCard, updateLocal);
  sync($("external"), external, s => s.name, localCard, updateLocal);
  paintSettings();
}
$("copy-account").onclick = $("pref-copy-account").onclick = () => copy(state.selfAccount);

let pinBusy = false;
$("pin").onclick = $("pref-pin").onchange = async () => {
  if (pinBusy || !state) return;
  pinBusy = $("pin").disabled = $("pref-pin").disabled = true;
  try {
    accept(await invoke("set_pinned", { pinned: !state.pinned }));
    toast(state.pinned ? t("pinned") : t("unpinned"));
  } catch (err) {
    toast(message(err), "error");
  } finally {
    pinBusy = false;
    paint();
  }
};
async function setAutostart(on) {
  if (!state || savingStart) return;
  savingStart = $("autostart").disabled = $("pref-autostart").disabled = true;
  try {
    accept(await invoke("set_autostart", { on }));
  } finally {
    savingStart = false;
    paint();
  }
}
$("autostart").onchange = $("pref-autostart").onchange = ev => setAutostart(ev.target.checked).catch(err => toast(message(err), "error"));
$("warning").onclick = () => {
  const stale = state.autostartStatus === "stale";
  const hint = stale ? t("registerHint")
    : state.autostartStatus === "unknown" ? t("startUnknown") : "";
  const warning = state.persistenceWarning ? message(state.persistenceWarning, t("persistHint")) : "";
  showSheet(t("checkSettings"), [hint, warning].filter(Boolean).join("\n"), stale ? t("register") : "", stale ? () => setAutostart(true) : null);
};
$("quit").onclick = () => invoke("quit").catch(err => toast(message(err), "error"));

document.addEventListener("keydown", ev => {
  if (ev.key !== "Escape" || ev.isComposing || ev.keyCode === 229 || ev.defaultPrevented) return;
  ev.preventDefault();
  if (rowMenu) return closeRowMenu();
  if (preferences.open) return preferences.close();
  if (sheet.open) {
    if (!submitting) cancelSheet();
    return;
  }
  const active = Array.from(peers.values()).find(v => v.auth && v.form.contains(ev.target));
  if (active) return dismissLogin(active);
  if (!$("remote").hidden && $("search").value) {
    $("search").value = "";
    filterPeers();
    $("search").focus();
    return;
  }
  const expanded = Array.from(peers.values()).find(v => v.auth && !v.form.closest("[hidden]"));
  if (expanded) return dismissLogin(expanded);
  hideWindow();
});

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  $("refresh").setAttribute("aria-busy", "true");
  $("refresh").disabled = $("check").disabled = $("recheck").disabled = true;
  try {
    const initial = !subscribed || !state;
    const generations = new Map(Array.from(peers.values(), v => [v, v.seq]));
    if (!hiddenSubscribed) {
      await window.__TAURI__.event.listen("window-hidden", () => {
        hideRequested = true;
        releaseLoginWindow();
      });
      hiddenSubscribed = true;
    }
    if (!lockSubscribed) {
      await window.__TAURI__.event.listen("open-emergency-lock", () => {
        closeRowMenu(false);
        if (preferences.open) preferences.close();
        if (sheet.open) return;
        selectTab($("local-tab"));
        confirmEmergencyLock($("emergency-lock"));
      });
      lockSubscribed = true;
    }
    if (!subscribed) {
      await window.__TAURI__.event.listen("state", event => {
        try { accept(event.payload); } catch (err) { toast(message(err), "error"); }
      });
      subscribed = true;
    }
    if (initial) accept(await invoke("get_state"));
    else accept(await invoke("refresh_now"));
    // Preserve newer requests started during refresh.
    for (const v of peers.values()) {
      if (openPeers.has(v.key) && generations.get(v) === v.seq) loadShares(v);
    }
  } catch (err) {
    if (!state) {
      label($("setup-title"), t("initFailed"));
      label($("setup-detail"), t("checkAgain"));
      label($("network"), t("error"));
      $("check").hidden = false;
    }
    toast(message(err, t("getFailed")), "error");
  } finally {
    refreshing = false;
    $("refresh").setAttribute("aria-busy", "false");
    $("refresh").disabled = $("check").disabled = $("recheck").disabled = false;
    for (const v of peers.values()) if (openPeers.has(v.key)) paintPeer(v);
  }
}
$("refresh").onclick = $("check").onclick = $("recheck").onclick = refresh;
syncAuthWindow();
setLocale(locale);
refresh();
