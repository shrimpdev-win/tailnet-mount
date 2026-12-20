import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";

const browser = [
  process.env.CHROME_PATH, process.env.EDGE_PATH,
  ...[process.env.ProgramFiles, process.env["ProgramFiles(x86)"], process.env.LOCALAPPDATA]
    .filter(Boolean).flatMap(root => ["Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe"]
      .map(file => join(root, file))),
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].find(path => path && existsSync(path));
assert(browser, "Set CHROME_PATH to a local Chrome or Edge executable.");

const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const files = { "index.html": "text/html", "app.js": "text/javascript", "i18n.js": "text/javascript",
  "style.css": "text/css", "app-icon.png": "image/png" };
const server = createServer(async (req, res) => {
  const file = req.url === "/" ? "index.html" : req.url.slice(1);
  if (file === "favicon.ico") return res.writeHead(204).end();
  if (!Object.hasOwn(files, file)) return res.writeHead(404).end();
  try {
    const body = await readFile(new URL("../ui/" + file, import.meta.url));
    const headers = { "Content-Type": files[file] };
    if (file === "index.html") headers["Content-Security-Policy"] = CSP;
    res.writeHead(200, headers).end(body);
  } catch {
    res.writeHead(500).end();
  }
});

// Keep the entire IPC boundary local. No drive, account or sharing operations reach Windows.
function installMock() {
  const drive = (letter, share) => ({ letter, share, mounted: true, enabled: true, status: "connected",
    total: 512 * 2 ** 30, free: 126.5 * 2 ** 30 });
  const peer = (n, name, mounts) => ({ name, mounts, ip: "100.64.0." + n, id: "device-" + n,
    online: true, inTailnet: true, os: "windows", smb: true, smbProbeState: "open",
    blocked: false, inboundAllowed: false });
  const folder = (name, writable) => ({ name, managed: true, path: "D:\\Shared\\" + name,
    aclStatus: writable ? "drifted" : "verified", canModify: true, readOnly: !writable,
    exposure: writable ? "broader_firewall" : "tailnet_only", otherWriters: writable });
  const initial = {
    phase: "ready", tailscale: "ok", firewallCleanupPending: false, securityStoreBlocked: false,
    inboundRestrict: false, firewallPolicyStale: false, hostSmb1Enabled: false, hostInsecureGuest: false,
    tailnetId: "sample", appVersion: "1.1.0", selfName: "Studio",
    selfAccount: "Studio\\Alex", pinned: false, autostart: true, autostartStatus: "registered",
    blockedPeers: [], inboundAllowedPeers: [], peerAliases: {}, hiddenPeers: [],
    peers: [peer(10, "Office", [drive("Z", "Projects")]), peer(11, "Notebook", [drive("M", "Photos")]),
      { ...peer(12, "Archive", []), online: false, smb: false, smbProbeState: "offline" }],
    myShares: [folder("Documents", false), folder("Media", true)], lastObservedAt: Date.now(),
  };
  let revision = 0;
  const events = new Map();
  window.emitNative = name => events.get(name)?.({ payload: null });
  const snapshot = () => structuredClone({ ...window.data, revision: ++revision });
  window.data = structuredClone(initial);
  window.calls = [];
  window.update = (patch = {}) => {
    Object.assign(window.data, patch);
    events.get("state")({ payload: snapshot() });
  };
  window.resetData = () => window.update(structuredClone(initial));
  window.setHidden = hidden => {
    Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
    document.dispatchEvent(new Event("visibilitychange"));
  };
  window.authRequests = () => calls.filter(([cmd]) => cmd === "set_auth_keep_open").map(([, args]) => args.active);
  window.authActive = true;
  window.__TAURI__ = {
    event: { listen: async (event, fn) => { events.set(event, fn); } },
    core: { invoke: async (cmd, args) => {
      calls.push([cmd, cmd === "login" ? { ip: args.ip, peerId: args.peerId, tailnetId: args.tailnetId } : args]);
      switch (cmd) {
        case "get_state": case "refresh_now": return snapshot();
        case "list_shares": return window.listResult || { status: "ok", shares: ["Design"] };
        case "login": return window.loginOK ? { status: "ok", shares: ["Design"], savedCred: true, snapshot: snapshot() }
          : window.loginFailure || { status: "conflict", code: 1219, message: "Raw error" };
        case "set_auth_keep_open":
          if (window.authPaused) await new Promise(resolve => { window.completeAuth = resolve; });
          if (!args.active && window.failRelease) {
            window.failRelease = false;
            throw "Window state unavailable.";
          }
          window.authActive = args.active;
          return;
        case "open_drive":
          if (window.driveFailure) throw window.driveFailure;
          return;
        case "clear_picked_share": return;
        case "retry_firewall_cleanup":
          if (window.cleanupFailure) throw "Check the firewall.";
          data.firewallCleanupPending = false;
          return { snapshot: snapshot(), cancelled: false, message: window.cleanupMessage };
        case "remove_share": case "set_share_mode": case "create_share":
          if (cmd === "remove_share" && window.openFiles !== undefined && !args.forceOpenFiles) {
            return { snapshot: snapshot(), needsConfirm: "open_files", openFilesCount: window.openFiles };
          }
          if (cmd !== "remove_share" && window.exposure && !args.allowBroader) {
            return { snapshot: snapshot(), needsConfirm: "exposure", exposure: window.exposure };
          }
          return { snapshot: snapshot(), cancelled: false, otherWriters: false,
            exposure: cmd === "remove_share" ? "unknown" : "tailnet_only", message: window.shareResult };
        case "unmount_mount": case "forget_mount": {
          const p = data.peers.find(item => item.ip === args.ip);
          const m = p.mounts.find(item => item.share === args.share);
          if (cmd === "forget_mount") p.mounts.splice(p.mounts.indexOf(m), 1);
          else Object.assign(m, { mounted: false, enabled: false, status: "disconnected", error: null, errorCode: null });
          return snapshot();
        }
        case "pick_share_folder": return { path: "D:\\Shared\\Work", suggestedName: "Work",
          tailnetReady: true, accountName: data.selfAccount };
        case "get_drive_letters": return Array.from("DEFGHIJKLMNOPQRSTUVWXYZ", letter => ({ letter,
          status: letter === "D" ? "in_use_os" : letter === "M" ? "reserved_app" : "free" }));
        case "set_peer_blocked": {
          const p = data.peers.find(item => item.id === args.peerId);
          if (p) {
            p.blocked = !!args.blocked;
            if (p.blocked) { p.inboundAllowed = false; p.smb = false; p.smbProbeState = "blocked"; }
          }
          data.blockedPeers = data.blockedPeers.filter(e => e.peerId !== args.peerId);
          if (args.blocked) {
            data.blockedPeers.push({ tailnetId: args.tailnetId, peerId: args.peerId, ip: args.ip, name: args.name });
            data.inboundAllowedPeers = data.inboundAllowedPeers.filter(e => e.peerId !== args.peerId);
            if (p) for (const m of p.mounts) Object.assign(m, { mounted: false, enabled: false, status: "disconnected" });
          } else if (p) {
            p.smb = p.online;
            p.smbProbeState = p.online ? "open" : "offline";
          }
          data.firewallPolicyStale = data.myShares.some(s => s.managed);
          return { snapshot: snapshot(), unmountedCount: args.blocked ? 1 : 0, openFilesSkipped: [], warnings: [], firewallSyncNeeded: data.firewallPolicyStale };
        }
        case "set_inbound_policy": {
          data.inboundRestrict = !!args.restrict;
          data.inboundAllowedPeers = structuredClone(args.allowedPeers || []);
          const allowed = new Set((args.allowedPeers || []).map(e => e.peerId));
          for (const p of data.peers) p.inboundAllowed = !p.blocked && allowed.has(p.id);
          data.firewallPolicyStale = data.myShares.some(s => s.managed);
          return snapshot();
        }
        case "sync_firewall_policy":
          data.firewallPolicyStale = false;
          return { snapshot: snapshot(), cancelled: false, otherWriters: false, exposure: "tailnet_only", message: "Synced." };
        case "emergency_lock_shares":
          data.myShares = data.myShares.filter(s => !s.managed);
          data.firewallCleanupPending = false;
          data.firewallPolicyStale = false;
          return { snapshot: snapshot(), cancelled: false, stoppedShares: 2, closedSessions: 1, firewallRemoved: true, message: "Locked." };
        case "set_peer_alias":
          if (args.alias && args.alias.trim()) data.peerAliases[args.peerId] = args.alias.trim();
          else delete data.peerAliases[args.peerId];
          return snapshot();
        case "set_hidden_peers":
          data.hiddenPeers = [...new Set(args.hiddenPeers || [])];
          return snapshot();
        case "set_pinned":
          data.pinned = !!args.pinned;
          return snapshot();
        case "set_autostart":
          data.autostart = !!args.on;
          return snapshot();
        case "set_locale": case "hide_window": case "open_external_url": return;
        default: console.error("Unexpected IPC", cmd);
      }
    } },
  };
}

const errors = [];
function connect(ws) {
  let serial = 0;
  const requests = new Map();
  ws.onclose = () => {
    for (const request of requests.values()) request.reject(new Error("CDP connection closed"));
    requests.clear();
  };
  ws.onmessage = event => {
    const { id, method, params, result, error } = JSON.parse(event.data);
    if (id) {
      const pending = requests.get(id);
      if (!pending) return;
      requests.delete(id);
      if (error) pending.reject(new Error(error.message));
      else pending.resolve(result);
    } else if (method === "Runtime.exceptionThrown" ||
      (method === "Runtime.consoleAPICalled" && ["error", "assert"].includes(params.type)) ||
      (method === "Log.entryAdded" && params.entry.level === "error") ||
      (method === "Network.responseReceived" && params.response.status >= 400)) {
      errors.push([method, params]);
    }
  };
  return (method, params = {}) => new Promise((resolve, reject) => {
    if (ws.readyState !== WebSocket.OPEN) return reject(new Error("CDP disconnected"));
    const id = ++serial;
    const timeout = setTimeout(() => {
      requests.delete(id);
      reject(new Error("CDP timeout " + method));
    }, 10000);
    requests.set(id, { resolve(value) { clearTimeout(timeout); resolve(value); },
      reject(err) { clearTimeout(timeout); reject(err); } });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

let profile, screens, chrome, socket, cdp, exited;
let passed = false;
async function waitForBrowser(signal) {
  const portFile = join(profile, "DevToolsActivePort");
  let lastError;
  while (!signal.aborted) {
    try {
      const port = Number((await readFile(portFile, { encoding: "utf8", signal })).split("\n")[0]);
      assert(Number.isInteger(port) && port > 0 && port <= 65535, "Incomplete DevTools port");
      const response = await fetch("http://127.0.0.1:" + port + "/json/list", {
        signal: AbortSignal.any([signal, AbortSignal.timeout(2000)]),
      });
      assert(response.ok, "CDP discovery HTTP " + response.status);
      const pages = await response.json();
      const page = pages.find(p => p.type === "page" && p.webSocketDebuggerUrl);
      assert(page, "No page WebSocket URL yet");
      const ws = new WebSocket(page.webSocketDebuggerUrl);
      try {
        await once(ws, "open", { signal: AbortSignal.any([signal, AbortSignal.timeout(2500)]) });
        return ws;
      } catch (err) {
        ws.close();
        throw err;
      }
    } catch (err) {
      lastError = err;
      await sleep(100, undefined, { signal }).catch(() => {});
    }
  }
  throw new Error("Browser startup: " + signal.reason, { cause: lastError });
}
async function evaluate(expression) {
  const { result, exceptionDetails } = await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  assert(!exceptionDetails, expression + "\n" + exceptionDetails?.exception?.description);
  return result.value;
}
async function until(condition) {
  for (let i = 0; i < 100; i++) {
    if (await evaluate(condition)) return;
    await sleep(30);
  }
  throw new Error("Timed out waiting for " + condition + "\n" + JSON.stringify(errors));
}
async function viewport(width, height, deviceScaleFactor = 1) {
  await cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor, mobile: false });
}
async function capture(name) {
  const { data } = await cdp("Page.captureScreenshot", { format: "png" });
  await writeFile(join(screens, name + ".png"), Buffer.from(data, "base64"));
}

try {
  profile = await mkdtemp(join(tmpdir(), "tailnet-mount-profile-"));
  screens = await mkdtemp(join(tmpdir(), "tailnet-mount-ui-"));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const stopped = new AbortController();
  chrome = spawn(browser, ["--headless=new", "--disable-gpu", "--remote-debugging-port=0",
    "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--user-data-dir=" + profile, "about:blank"], { stdio: "ignore", windowsHide: true });
  chrome.on("error", err => stopped.abort(err));
  chrome.once("exit", (code, signal) => stopped.abort(new Error("Browser exited: " + (signal || code))));
  exited = new Promise(resolve => chrome.once("close", resolve));
  socket = await waitForBrowser(AbortSignal.any([stopped.signal, AbortSignal.timeout(20000)]));
  cdp = connect(socket);
  for (const domain of ["Page", "Runtime", "Log", "Network"]) await cdp(domain + ".enable");
  await viewport(440, 640);
  await cdp("Page.addScriptToEvaluateOnNewDocument", { source: "(" + installMock + ")()" });
  await cdp("Page.navigate", { url: "http://127.0.0.1:" + server.address().port + "/" });
  await until("document.readyState === 'complete' && document.querySelector('.peer-head') !== null");
  await evaluate("document.fonts.ready.then(() => true)");
  await run();
  assert.deepEqual(errors, []);
  stopped.signal.throwIfAborted();
  passed = true;
  console.log("PASS · 0 console, runtime or HTTP errors");
} catch (error) {
  if (cdp) await capture("failure").catch(() => {});
  throw error;
} finally {
  server.close();
  server.closeAllConnections();
  const cleanTemp = path => rm(path, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 });
  try {
    if (socket?.readyState === WebSocket.OPEN) {
      await cdp("Browser.close").catch(() => {});
      socket.close();
    }
    if (exited) {
      const timer = setTimeout(() => chrome.kill(), 3000);
      await exited;
      clearTimeout(timer);
    }
    if (profile) await cleanTemp(profile);
  } catch (err) {
    passed = false;
    throw err;
  } finally {
    if (screens) {
      if (passed && process.env.KEEP_E2E_SHOTS !== "1") await cleanTemp(screens);
      else console.log("Screenshots", screens);
    }
  }
}

function inspectLayout() {
  const issues = [];
  function luminance(rgb) {
    const [r, g, b] = rgb.match(/\d+/g).slice(0, 3).map(channel => {
      const s = Number(channel) / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  const visible = el => el.getClientRects().length > 0;
  const check = (el, reason) => issues.push([el.id || el.className || el.tagName, reason,
    el.textContent.trim().slice(0, 70), el.getBoundingClientRect().toJSON()]);
  if (document.documentElement.scrollWidth !== innerWidth) check(document.documentElement, "horizontal overflow");
  for (const img of document.images) if (!img.complete || !img.naturalWidth) check(img, "broken image");
  const scope = document.querySelector("dialog[open]") || document;
  const controls = [];
  for (const el of scope.querySelectorAll("main, section, .sheet-content, .cards, .peer, .options, button, input")) {
    if (!visible(el)) continue;
    const box = el.getBoundingClientRect();
    if (!box.width || !box.height) check(el, "collapsed");
    if (box.left < 0 || box.right > innerWidth || el.scrollWidth > el.clientWidth + (el.matches("input") ? 2 : 0)) {
      check(el, "horizontal clipping");
    }
    if (!el.matches("button, input")) continue;
    if (el.matches("button.primary:enabled, button[aria-pressed=true]:enabled")) {
      const style = getComputedStyle(el);
      const fg = luminance(style.color);
      const bg = luminance(style.backgroundColor);
      if ((Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05) < 4.5) check(el, "low contrast");
    }
    if (el.matches("button") && el.scrollHeight > el.clientHeight) check(el, "text clipping");
    const scroll = el.closest(".peer-scroll, .local-scroll, .settings-body, .allow-list, .rule-list, #quick, #setup, #row-ctx, .sheet-content, #toast-message");
    if (!scroll && (box.top < 0 || box.bottom > innerHeight)) check(el, "unreachable action");
    if (scroll) {
      const parent = scroll.getBoundingClientRect();
      if (box.left < parent.left || box.right > parent.right || box.height > Math.max(scroll.clientHeight, 60)) check(el, "scroll clipping");
    }
    for (const [other, r] of controls) {
      if (other.closest(".peer-scroll, .local-scroll, .settings-body, .allow-list, .rule-list, #quick, #setup, #row-ctx, .sheet-content, #toast-message") !== scroll) continue;
      if (Math.min(box.bottom, r.bottom) - Math.max(box.top, r.top) > 1 &&
          Math.min(box.right, r.right) - Math.max(box.left, r.left) > 1) check(el, "overlap with " + other.textContent);
    }
    controls.push([el, box]);
  }
  return issues;
}
async function audit(name, screenshot = false) {
  const issues = await evaluate("(" + inspectLayout + ")()");
  assert.deepEqual(issues, [], name + " " + JSON.stringify(issues));
  assert.deepEqual(errors, []);
  if (screenshot) await capture(name);
}
async function click(selector) {
  const pos = await evaluate('(() => { const el = document.querySelector(' + JSON.stringify(selector) + ');' +
    'if (!el || el.disabled || !el.getClientRects().length) return null;' +
    'el.scrollIntoView({block:"nearest"}); const r = el.getBoundingClientRect();' +
    'const x = r.x + r.width / 2, y = r.y + r.height / 2; return el.contains(document.elementFromPoint(x,y)) && {x,y}; })()');
  assert(pos, "Cannot click " + selector);
  await cdp("Input.dispatchMouseEvent", { type: "mousePressed", ...pos, button: "left", clickCount: 1 });
  await cdp("Input.dispatchMouseEvent", { type: "mouseReleased", ...pos, button: "left", clickCount: 1 });
}
function valueOf(selector) { return evaluate("document.querySelector(" + JSON.stringify(selector) + ").textContent.trim()"); }
function lastCall(cmd) { return evaluate("calls.findLast(([cmd]) => cmd === " + JSON.stringify(cmd) + ")?.[1]"); }
async function preferencesFor(lang, theme) {
  await click("#settings");
  await click("#pref-tab-general");
  await click("#languages [lang=" + lang + "]");
  await click("#themes [data-theme=" + theme + "]");
  assert.deepEqual(await lastCall("set_locale"), { locale: lang });
  assert.equal(await valueOf("header h1"), "TailnetMount");
  await click("#pref-tab-about");
  assert.equal(await valueOf("#preferences strong"), "TailnetMount v1.1.0 · GPL-3.0-only");
  if (lang === "ko") assert.equal(await valueOf("[data-i18n=subtitle]"), "Tailscale 공유 폴더 · 네트워크 드라이브");
  assert.deepEqual(await evaluate("[document.documentElement.lang, localStorage.locale, localStorage.theme, getComputedStyle(document.body).backgroundColor]"),
    [lang, lang, theme, theme === "dark" ? "rgb(16, 20, 23)" : "rgb(245, 247, 248)"]);
}
async function pressKey(name, code = name, modifiers = 0, vk = 0) {
  const args = { key: name, code, modifiers, windowsVirtualKeyCode: vk };
  await cdp("Input.dispatchKeyEvent", { type: "keyDown", ...args });
  await cdp("Input.dispatchKeyEvent", { type: "keyUp", ...args });
}
async function rightClick(selector) {
  const pos = await evaluate("(() => { const el = document.querySelector(" + JSON.stringify(selector) + "); if (!el || !el.getClientRects().length) return null; el.scrollIntoView({block:'nearest'}); const r = el.getBoundingClientRect(); const x = r.x + Math.min(60, r.width / 2), y = r.y + r.height / 2; return el.contains(document.elementFromPoint(x, y)) && { x, y }; })()");
  assert(pos, "Cannot right-click " + selector);
  await cdp("Input.dispatchMouseEvent", { type: "mousePressed", ...pos, button: "right", clickCount: 1 });
  await cdp("Input.dispatchMouseEvent", { type: "mouseReleased", ...pos, button: "right", clickCount: 1 });
}
async function clickMenuItem(prefixExpr) {
  const ok = await evaluate("(() => { const b = [...document.querySelectorAll('#row-ctx button')].find(b => b.textContent.startsWith(" + prefixExpr + ")); if (!b) return false; b.click(); return true; })()");
  assert(ok, "Cannot click menu item " + prefixExpr);
}
async function inView(selector) {
  return evaluate("(() => { const r = document.querySelector(" + JSON.stringify(selector) + ").getBoundingClientRect(); return r.top >= 0 && r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight; })()");
}
async function checkInnerScrollers() {
  return evaluate("['remote','local'].every(id => $(id).scrollHeight <= $(id).clientHeight + 1 || $(id).hidden) && document.documentElement.scrollHeight <= innerHeight");
}
async function checkAuthWindow() {
  const password = "document.querySelector('.login input[name=pass]')";
  await evaluate(password + ".value='sample'");
  await click(".login .cluster button");
  await evaluate("window.dispatchEvent(new Event('blur')); update()");
  assert.deepEqual(await evaluate("[" + password + ".type, " + password + ".value.length, authActive]"), ["password", 6, true]);
  await click("#hide");
  assert.deepEqual(await evaluate("[" + password + ".value, authRequests().at(-1), authActive]"), ["", false, false]);
  const hiddenCount = await evaluate("authRequests().length");
  await evaluate("update(); setHidden(true); update(); update()");
  assert.equal(await evaluate("authRequests().length"), hiddenCount);
  await evaluate("setHidden(false)");
  await until("authActive");

  await evaluate(password + ".value='sample'; emitNative('window-hidden')");
  assert.deepEqual(await evaluate("[" + password + ".value, authActive]"), ["", false]);
  await evaluate("setHidden(false)");
  await until("authActive");
  await evaluate(password + ".value='sample'");
  await click(".peer-head");
  assert.equal(await evaluate(password + ".value"), "");
  await click(".peer-head");
  await evaluate(password + ".value='sample'; $('search').dispatchEvent(new Event('input'))");
  assert.equal(await evaluate(password + ".value"), "");
  // Simulate a native tray hide without the header button.
  await evaluate(password + ".value='sample'; setHidden(true); update()");
  assert.deepEqual(await evaluate("[" + password + ".value, authActive]"), ["", false]);
  await evaluate("setHidden(false)");
  await until("authActive");

  // Escape can hide the window when an open login form is on the other tab.
  await evaluate(password + ".value='sample'");
  await click("#local-tab");
  assert.equal(await evaluate(password + ".value"), "");
  const hideCount = await evaluate("calls.filter(([cmd]) => cmd === 'hide_window').length");
  await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  assert.equal(await evaluate("calls.filter(([cmd]) => cmd === 'hide_window').length"), hideCount + 1);
  assert.deepEqual(await evaluate("[" + password + ".value, authActive]"), ["", false]);
  await evaluate("setHidden(true); setHidden(false)");
  assert.equal(await evaluate("authActive"), false);
  await click("#remote-tab");
  await until("authActive");

  await evaluate("window.failRelease = true");
  await click("#local-tab");
  await until("!window.failRelease && !document.querySelector('#toast').hidden");
  assert.equal(await evaluate("authActive"), true);
  await evaluate("update()");
  await until("!authActive");
  assert.deepEqual(await evaluate("authRequests().slice(-2)"), [false, false]);
  await click("#close-toast");

  // A slow enable must finish before a subsequent disable is sent.
  await evaluate("window.authPaused = true");
  await click("#remote-tab");
  await until("typeof window.completeAuth === 'function'");
  await click("#local-tab");
  assert.equal(await evaluate("authRequests().at(-1)"), true);
  await evaluate("window.authPaused = false; completeAuth()");
  await until("!authActive && authRequests().at(-1) === false");
  assert.deepEqual(await evaluate("authRequests().slice(-2)"), [true, false]);
  await click("#remote-tab");
  await until("authActive");
  console.log("PASS · hide, Escape, visibility, blur, failed release retry and serialized auth IPC");
}

async function checkLoginMessages(submit) {
  const variants = [
    ["Signed in.", ["Credentials saved.", "Could not save credentials.", "Credentials were not saved."],
      "Could not load shares.", "Refresh the list and try again."],
    ["로그인했습니다.", ["계정을 저장했습니다.", "계정 저장에 실패했습니다.", "계정은 저장하지 않았습니다."],
      "공유 목록을 가져오지 못했습니다.", "목록을 다시 조회하세요."],
    ["サインインしました。", ["資格情報を保存しました。", "資格情報を保存できませんでした。", "資格情報は保存していません。"],
      "共有一覧を取得できませんでした。", "一覧を更新して再試行してください。"],
    ["已登录。", ["已保存凭据。", "无法保存凭据。", "未保存凭据。"], "无法获取共享列表。", "请刷新列表后重试。"],
  ];
  for (const [languageIndex, [signedIn, outcomes, failed, retry]] of variants.entries()) {
    await preferencesFor(["en", "ko", "ja", "zh"][languageIndex], "light");
    await click("#close-settings");
    for (const [index, saved] of outcomes.entries()) {
      for (const code of [5, 1219]) {
        const reason = await evaluate("windowsError(" + code + ")");
        const message = [signedIn, saved, failed, reason, retry].join(" ");
        const failure = { status: code === 1219 ? "conflict" : "error", code, message };
        await evaluate("document.querySelector('[name=remember]').checked=" + (index !== 2) +
          "; window.loginFailure=" + JSON.stringify(failure));
        await submit();
        assert.equal(await valueOf(".login .danger"), message);
        assert.equal(await evaluate("document.querySelector('.login > button').hidden"), code !== 1219);
        assert.equal(await evaluate("document.querySelector('[name=pass]').value"), "");
      }
    }
  }
  await evaluate("window.loginFailure={status:'error', code:5, message:'Signed in. Credentials saved. PowerShell exception'}");
  await submit();
  assert.equal(await valueOf(".login .danger"), await evaluate("windowsError(5)"));
  await preferencesFor("en", "light");
  await click("#close-settings");
  assert.equal(await valueOf(".login .danger"), "Access denied. Check your account.");
  await evaluate("delete window.loginFailure; document.querySelector('[name=remember]').checked = true");
  console.log("PASS · 24 post-login list failures preserve credential outcomes, unsafe message filtered");
}

async function checkShareResults() {
  const cases = [
    ["en", "Sharing stopped.", "Sharing stopped, but the firewall rule could not be removed. Check the rule.",
      "Changes were applied. Refreshing the status is taking longer than expected."],
    ["ko", "공유를 중지했습니다.", "공유는 중지했지만 방화벽 규칙 정리에 실패했습니다. 다시 확인해 주세요.",
      "변경은 적용됐으나 최신 상태 확인이 지연 중입니다."],
    ["ja", "共有を停止しました。", "共有は停止しましたが、ファイアウォール規則を削除できませんでした。規則を確認してください。",
      "変更を適用しました。状態の更新に時間がかかっています。"],
    ["zh", "已停止共享。", "已停止共享，但未能删除防火墙规则。请检查该规则。", "更改已应用，状态刷新延迟。"],
  ];
  await click("#local-tab");
  for (const [lang, stopped, cleanup, delayed] of cases) {
    await preferencesFor(lang, "light");
    await click("#close-settings");
    for (const [action, text, warning, expected] of [
      ["danger", stopped, null, "success"], ["danger", stopped + " " + cleanup, null, "warning"],
      ["danger", stopped, "Settings unavailable.", "warning"], ["outline", delayed, null, "warning"],
      ["outline", "", null, "success"], ["outline", "", "Settings unavailable.", "warning"],
    ]) {
      await evaluate("window.shareResult=" + JSON.stringify(text) + "; data.persistenceWarning=" + JSON.stringify(warning));
      await click("#managed .card:first-child .actions ." + action);
      await click("#confirm");
      await until("!document.querySelector('#sheet').open && !document.querySelector('#toast').hidden");
      assert.equal(await evaluate("document.querySelector('#toast').className"), expected, lang + " " + text);
      if (warning) assert((await valueOf("#toast-message")).includes(warning));
      await click("#close-toast");
    }
  }
  await evaluate("data.persistenceWarning = null; update()");
  await click("#remote-tab");
  console.log("PASS · share removal, cleanup warnings, delayed refresh and persistence in 4 languages");
}

async function checkHardening() {
  await viewport(380, 480);
  await evaluate("resetData(); window.driveFailure = { canCopyPath: false, message: 'Unverified' }");
  await click(".drive:first-child");
  assert(await evaluate("$('copy-toast').hidden && !$('copy-toast').onclick && $('toast-message').textContent === t('verifyDrive')"));
  await evaluate("window.driveFailure.canCopyPath = true");
  await click(".drive:first-child");
  assert(await evaluate("!$('copy-toast').hidden && $('copy-toast').textContent === t('copyPath')"));
  await click("#close-toast");
  await evaluate("delete window.driveFailure; update({peers: []}); resetData(); window.listResult = {status:'auth', code:5}; Object.assign(data.peers[0], {hasCred:true, savedUser:'Previous', credForeign:true}); update()");
  await click(".peer-head");
  await until("!document.querySelector('.login').hidden");
  assert(await evaluate("document.querySelector('[name=user]').value === '' && !document.querySelector('[name=remember]').checked"));
  assert.equal(await valueOf(".credential-warning"), await evaluate("t('foreignCred')"));
  await click(".credentials button");
  assert(await evaluate("$('sheet-description').textContent.includes(t('foreignCred'))"));
  await click("#cancel");
  await evaluate("Object.assign(data.peers[0], {credForeign:false, credCheckFailed:true, hasCred:false}); update()");
  assert.equal(await valueOf(".credential-warning"), await evaluate("t('credCheckFailed')"));
  await evaluate("Object.assign(data.peers[0], {inTailnet:false, online:false, smb:false, savedUser:null, credCheckFailed:false, hasCred:true, credForeign:true}); update()");
  assert.equal(await valueOf(".credential-warning"), await evaluate("t('foreignCred')"));
  await click(".credentials button");
  assert(await evaluate("$('sheet-description').textContent.includes(t('foreignCred'))"));
  await click("#cancel");
  await click("#local-tab");
  const count = cmd => evaluate("calls.filter(([c]) => c === " + JSON.stringify(cmd) + ").length");
  const picked = await count("clear_picked_share");
  await click("#add");
  await click("#cancel");
  assert.equal(await count("clear_picked_share"), picked + 1);
  await click("#add");
  await evaluate("emitNative('window-hidden'); setHidden(false)");
  assert.equal(await count("clear_picked_share"), picked + 2);
  assert(await evaluate("!sheet.open"));

  for (const lang of ["en", "ko", "ja", "zh"]) {
    for (const theme of ["light", "dark"]) {
      await preferencesFor(lang, theme);
      await click("#close-settings");
      await evaluate("update({firewallCleanupPending:true})");
      await audit(lang + theme + "-pending");
      assert(await evaluate("!$('cleanup-pending').hidden && $('retry-cleanup').textContent === t('retryCleanup')"));
      for (const [cmd, selector, args, key] of [
        ["create_share", "#add", { name: "Work", path: "D:\\Shared\\Work", readOnly: true }, "allowBroader"],
        ["set_share_mode", "#managed .card .outline", { name: "Documents", readOnly: false }, "allowBroader"],
        ["remove_share", "#managed .card .danger", { name: "Documents" }, "forceOpenFiles"],
      ]) {
        const removing = cmd === "remove_share";
        const broader = cmd === "create_share";
        await evaluate("window.exposure = " + JSON.stringify(broader ? "broader_firewall" : "unknown") +
          "; window.openFiles = " + (theme === "light" ? "3" : "null"));
        const before = await count(cmd);
        await click(selector);
        await click("#confirm");
        await until("sheet.open && sheet.getAttribute('role') === 'alertdialog' && !submitting && $('sheet-description').textContent.includes(t('" +
          (removing ? "remoteLoss" : broader ? "exposureBroader" : "exposureUnknown") + "'))");
        assert.equal(await count(cmd), before + 1);
        assert.deepEqual(await lastCall(cmd), { ...args, [key]: false });
        if (removing) assert(await evaluate("$('sheet-description').textContent.includes(" +
          (theme === "light" ? "t('fileCount',3)" : "t('fileCountUnknown')") + ")"));
        await audit(lang + theme + "-" + cmd);
        await click("#confirm");
        await until("!sheet.open && !$('toast').hidden");
        assert.equal(await count(cmd), before + 2);
        assert.deepEqual(await lastCall(cmd), { ...args, [key]: true });
        await click("#close-toast");
      }
    }
  }
  await click("#add");
  await click("#confirm");
  const creates = await count("create_share");
  await click("#cancel");
  assert.equal(await count("create_share"), creates);
  assert.equal(await count("clear_picked_share"), picked + 3);
  await evaluate("delete window.exposure; delete window.openFiles; window.cleanupFailure = true; update({myShares: []})");
  await click("#retry-cleanup");
  assert(await evaluate("!$('cleanup-pending').hidden && !$('retry-cleanup').disabled"));
  await evaluate("window.cleanupFailure = false");
  for (const [warning, delay] of [["Previous settings warning", ""], ["", " Refresh delayed."], ["", ""]]) {
    await evaluate("window.cleanupMessage = t('cleaned') + " + JSON.stringify(delay) +
      "; update({firewallCleanupPending:true, persistenceWarning:" + JSON.stringify(warning || null) + "})");
    await click("#retry-cleanup");
    await until("$('cleanup-pending').hidden && !$('toast').hidden");
    const text = await valueOf("#toast-message");
    assert(text.includes(await evaluate("t('cleaned')")));
    assert(!text.includes(await evaluate("t('cleanupPending')")));
    if (warning) assert(text.includes(warning));
    if (delay) assert(text.includes(delay));
    await click("#close-toast");
  }
  assert.equal(await count("retry_firewall_cleanup"), 4);
  await evaluate("delete window.cleanupMessage");
  await click("#remote-tab");
  await evaluate("update({peers:[]}); resetData()");
  await click(".peer-head");
  await viewport(440, 640);
  console.log("PASS · identity, credentials, selection reset, exposure, open files and cleanup · 4 languages × 2 themes at 380×480");
}

async function run() {
  const strings = {
    en: ["Tailscale connected · 2", "Remote Drives", "Share Folders", "Errors only", "Incorrect username or password.", "Another account is connected to this PC."],
    ko: ["Tailscale 연결됨 · 2대", "원격 연결", "내 폴더 공유", "오류만", "사용자 이름 또는 암호가 틀렸습니다.", "같은 PC에 다른 계정 세션이 열려 있습니다."],
    ja: ["Tailscale 接続中 · 2 台", "リモートドライブ", "フォルダー共有", "エラーのみ", "ユーザー名またはパスワードが違います。", "この PC には別のアカウントで接続しています。"],
    zh: ["Tailscale 已连接 · 2 台", "远程驱动器", "共享文件夹", "仅错误", "用户名或密码错误。", "已有其他账户连接到此电脑。"],
  };
  assert.equal(await evaluate("document.documentElement.lang"), (await lastCall("set_locale")).locale);
  assert.equal(await evaluate("document.title"), "TailnetMount for Tailscale");
  assert.deepEqual(await evaluate("authRequests()"), [false]);
  assert.equal(await evaluate("authActive"), false);
  assert.equal(await evaluate("document.querySelector('#remote').firstElementChild.id"), "quick");
  assert.equal(await valueOf("#local-count"), "2");
  assert.equal(await valueOf("#active-count"), "2");
  assert.equal(await evaluate("document.querySelectorAll('.peer-head[aria-expanded=true]').length"), 0);
  assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('#quick strong'), e => e.textContent)"), ["M:", "Z:"]);
  assert.match(await valueOf(".drive .meta"), /126.5.*GB/);
  await click(".drive:last-child");
  assert.deepEqual(await lastCall("open_drive"), { letter: "Z", expectedIp: "100.64.0.10", expectedShare: "Projects" });
  await click(".drive:first-child");
  assert.deepEqual(await lastCall("open_drive"), { letter: "M", expectedIp: "100.64.0.11", expectedShare: "Photos" });
  await click("#hide");
  assert(await evaluate("calls.some(([cmd]) => cmd === 'hide_window')"));
  await evaluate("setHidden(true); setHidden(false)");
  assert.equal(await evaluate("message('Try again.', 'fallback')"), "Try again.");
  assert(await evaluate(String.raw`["PowerShell", "test.ps1", "D:\\Demo", "\\\\share\\docs", "Exception", "StackTrace",
    "encodedcommand", "HRESULT", "AppData", "system32", "panicked at", "os error"].every(x => message(x,"safe") === "safe")`));
  console.log("PASS · quick open, counts, hide and safe messages");

  await preferencesFor("en", "light");
  assert.equal(await valueOf("#version"), "v1.1.0");
  for (const [selector, target] of [["#website", "website_en"], ["#github", "github"], ["#license", "license"]]) {
    await click(selector);
    assert.deepEqual(await lastCall("open_external_url"), { target });
  }
  await click("#close-settings");
  await evaluate("update({ tailscale: 'missing', tailscaleDetail: 'Tailscale is required' })");
  assert.equal(await evaluate("document.body.innerText.split('Tailscale is required').length - 1"), 1);
  assert.equal(await evaluate("document.querySelectorAll('#steps li').length"), 3);
  assert(await evaluate("['search','errors','quick','empty','active-count','error-count'].every(id => !document.getElementById(id).getClientRects().length)"));
  assert.equal(await valueOf("#download"), "Download Tailscale");
  await click("#download");
  assert.deepEqual(await lastCall("open_external_url"), { target: "tailscale_download" });
  await audit("onboarding", true);
  for (const status of ["needs_login", "stopped", "timeout", "error"]) {
    await evaluate("update({ tailscale: '" + status + "' })");
    assert(await evaluate("document.querySelector('#browse').hidden && document.querySelector('#download').hidden"));
  }
  await evaluate("resetData(); window.listResult = { status: 'auth', code: 5 };");
  await click(".peer-head");
  await until("document.querySelector('.login').getClientRects().length > 0");
  assert.deepEqual(await lastCall("set_auth_keep_open"), { active: true });
  await audit("login", true);
  assert(await evaluate("['input[name=pass]', '.login .primary'].every(s => {const r = document.querySelector(s).getBoundingClientRect(), p = document.querySelector('main').getBoundingClientRect(); return r.top >= p.top && r.bottom <= p.bottom})"));
  await click("#local-tab");
  assert.deepEqual(await lastCall("set_auth_keep_open"), { active: false });
  await click("#remote-tab");
  assert.deepEqual(await lastCall("set_auth_keep_open"), { active: true });
  await checkAuthWindow();
  const submit = async () => {
    await evaluate("document.querySelector('[name=user]').value='Alex'; document.querySelector('[name=pass]').value='sample';");
    await click(".login .primary");
  };
  await checkLoginMessages(submit);
  assert.deepEqual(await lastCall("login"), { ip: "100.64.0.10", peerId: "device-10", tailnetId: "sample" });
  await submit();
  await until("!document.querySelector('.login > button').hidden");
  assert.equal(await valueOf(".login > button"), "Clear existing connections and retry");
  for (const [lang, words] of Object.entries(strings)) {
    await preferencesFor(lang, "dark");
    await click("#close-settings");
    assert.equal(await valueOf(".login .danger"), words[5]);
  }
  await click(".login .actions button:first-child");
  assert.deepEqual(await lastCall("set_auth_keep_open"), { active: false });
  await click(".peer-detail > .cluster button:last-child");
  await evaluate("window.loginOK = true");
  await submit();
  await until("document.querySelector('.login').hidden");
  assert.deepEqual(await lastCall("set_auth_keep_open"), { active: false });
  await click("#close-toast");
  console.log("PASS · onboarding, allowlisted links, login window lifecycle and 1219 recovery");

  await evaluate("Object.assign(data.peers[0].mounts[0], {status:'busy_open_files', errorCode:2401}); update()");
  await click(".share .actions button:first-of-type");
  await click("#confirm");
  await until("!document.querySelector('#sheet').open");
  assert.deepEqual(await lastCall("unmount_mount"), { ip: "100.64.0.10", share: "Projects", force: true });
  assert.equal(await lastCall("forget_mount"), undefined);
  assert.equal(await evaluate("data.peers[0].mounts.length"), 1);
  await click(".share .actions button.danger");
  await click("#confirm");
  await until("!document.querySelector('#sheet').open");
  assert.deepEqual(await lastCall("forget_mount"), { ip: "100.64.0.10", share: "Projects", force: false });
  await click("#close-toast");
  console.log("PASS · force disconnect preserves entry, remove is separate");
  await checkShareResults();
  await checkHardening();
  // Phase 2 & TailnetDesk-grade UX controls: context menu, red access restriction badges, aliases, hide/undo, 3-tab settings & inner scrolling
  await evaluate("delete window.listResult; openPeers.clear(); navigator.clipboard.writeText = async text => { window.clip = text; }; resetData()");
  await click("#remote-tab");
  // Floating toast never shrinks <main>; zero nested buttons.
  const mainH = await evaluate("document.querySelector('main').getBoundingClientRect().height");
  await evaluate("toast('Saved', 'success')");
  assert.equal(await evaluate("document.querySelector('main').getBoundingClientRect().height"), mainH);
  await click("#close-toast");
  assert.equal(await evaluate("document.querySelectorAll('button button').length"), 0);
  // Expanded peer keeps IP/status visible in header.
  if (await evaluate("document.querySelector('.peer-head').getAttribute('aria-expanded') !== 'true'")) {
    await click(".peer-head");
  }
  assert(await evaluate("document.querySelector('.peer-head[aria-expanded=true] .meta').getClientRects().length > 0"));
  // Right-click context menu uses CSSOM positioning (no inline style attribute) and blocks peer with red pill/card.
  await rightClick(".peer .peer-row-head");
  assert(await evaluate("rowMenu && !document.querySelector('#row-ctx').hasAttribute('style')"));
  assert(await inView("#row-ctx"));
  await click("#ctx-block");
  await until("document.querySelector('#sheet').open");
  await click("#confirm");
  await until("!document.querySelector('#sheet').open");
  assert.deepEqual(await lastCall("set_peer_blocked"), { ip: "100.64.0.10", peerId: "device-10", tailnetId: "sample", name: "Office", blocked: true });
  assert.equal(await evaluate("document.querySelector('.peer').classList.contains('is-blocked') && !document.querySelector('.peer .access-pill.danger').hidden"), true);
  assert.equal(await evaluate("document.querySelector('#quick').hidden"), false);
  assert.equal(await evaluate("document.querySelectorAll('#quick .drive').length"), 1);
  await click("#close-toast");
  await click(".blocked-bar button");
  await until("!data.peers[0].blocked");
  assert.deepEqual(await lastCall("set_peer_blocked"), { ip: "100.64.0.10", peerId: "device-10", tailnetId: "sample", name: "Office", blocked: false });
  await click("#close-toast");
  // Alias, IP copy, and hide/bulk-hide with Undo + #hidden-bar.
  await click(".peer-more");
  await clickMenuItem("t('aliasSet')");
  await until("sheet.open && document.activeElement.id === 'peer-alias'");
  await cdp("Input.insertText", { text: " WorkPC " });
  await click("#confirm");
  await until("!sheet.open && data.peerAliases['device-10'] === 'WorkPC'");
  assert.equal(await valueOf(".peer .truncate"), "WorkPC");
  await click("#close-toast");
  await click(".peer-more");
  await clickMenuItem("t('aliasReset')");
  await until("!data.peerAliases['device-10']");
  await click("#close-toast");
  await click(".peer-more");
  await clickMenuItem("t('copyIp')");
  assert.equal(await evaluate("window.clip"), "100.64.0.10");
  await click("#close-toast");
  await evaluate("[...peers.values()].find(v => v.p.id === 'device-12').more.click()");
  await clickMenuItem("t('hidePeer')");
  await until("data.hiddenPeers.length === 1 && !$('hidden-bar').hidden && !$('toast-action').hidden");
  await click("#toast-action");
  await until("data.hiddenPeers.length === 0");
  await click(".peer-more");
  await clickMenuItem("t('hideOffline', 1)");
  await until("data.hiddenPeers.length === 1");
  await click("#close-toast");
  await click("#hidden-toggle");
  assert(await evaluate("$('hidden-toggle').getAttribute('aria-expanded') === 'true'"));
  await click("#hidden-restore-all");
  await until("data.hiddenPeers.length === 0");
  await evaluate("$('toast').hidden = true");
  // Context-menu allow from off-state never silently resurrects hidden past entries; when already restricted it preserves active entries; IPv6-only peers hide security shortcuts.
  await evaluate("update({ inboundRestrict: false, inboundAllowedPeers: [{ tailnetId: 'sample', peerId: 'stale-gone', ip: '100.64.0.99', name: 'Stale' }] })");
  await click(".peer-more");
  await click("#ctx-allow");
  await until("data.inboundRestrict");
  assert.deepEqual((await lastCall("set_inbound_policy")).allowedPeers.map(e => e.peerId), ["device-10"]);
  await click("#close-toast");
  await evaluate("update({ peers: [...data.peers, { name: 'IPv6Box', mounts: [], ip: '', id: 'device-v6', online: true, inTailnet: true, ipv6Only: true, os: 'linux', smb: false, smbProbeState: 'unknown', blocked: false, inboundAllowed: false }] })");
  await evaluate("[...peers.values()].find(v => v.p.id === 'device-v6').more.click()");
  assert.equal(await evaluate("!document.querySelector('#ctx-block') && !document.querySelector('#ctx-allow')"), true);
  await evaluate("closeRowMenu(); resetData()");
  // Local Share compact security bar, 3-tab Settings (Security / General / About), offline/gone rules, host SMB warnings, DPAPI lock & emergency lock.
  await click("#local-tab");
  await evaluate("update({ hostSmb1Enabled: true, hostInsecureGuest: true, blockedPeers: [{ tailnetId: 'sample', peerId: 'device-90', ip: '100.64.0.90', name: 'Sold-Tablet' }] })");
  assert.equal(await evaluate("document.querySelector('#host-security').hidden"), false);
  assert.equal(await evaluate("document.querySelector('#settings').classList.contains('has-warn')"), true);
  assert(await checkInnerScrollers());
  await click("#open-security-settings");
  await until("preferences.open && document.querySelector('#peer-rules').children.length === 1");
  await evaluate("[...$('peer-rules').children].find(r => r.textContent.includes('Sold-Tablet')).querySelector('button').click()");
  await until("data.blockedPeers.length === 0");
  await click("#close-toast");
  await click("#inbound-restrict");
  await until("!document.querySelector('#inbound-peers').hidden && !document.querySelector('#firewall-stale').hidden");
  assert.equal(await evaluate("calls.filter(([c]) => c === 'set_inbound_policy').at(-1)[1].restrict"), true);
  await click("#close-toast");
  await click("#pref-tab-general");
  await click("#pref-autostart");
  await until("!data.autostart && !$('autostart').checked");
  await click("#pref-pin");
  await until("data.pinned && $('pin').getAttribute('aria-pressed') === 'true'");
  await click("#close-toast");
  await click("#pref-tab-security");
  await click("#close-settings");
  await click("#sync-firewall");
  await until("document.querySelector('#firewall-stale').hidden");
  assert.equal(await evaluate("calls.some(([c]) => c === 'sync_firewall_policy')"), true);
  await click("#close-toast");
  await evaluate("update({ securityStoreBlocked: true })");
  assert.equal(await evaluate("!document.querySelector('#local-security-blocked').hidden && document.querySelector('#add').disabled"), true);
  assert.equal(await evaluate("document.querySelector('#managed .card .outline').disabled && !document.querySelector('#managed .card .danger').disabled"), true);
  await evaluate("update({ securityStoreBlocked: false })");
  await click("#settings");
  await click("#settings-emergency-lock");
  await until("document.querySelector('#sheet').open && !preferences.open");
  await click("#confirm");
  await until("!document.querySelector('#sheet').open && document.querySelector('#managed-count').textContent === '0'");
  assert.equal(await evaluate("calls.some(([c]) => c === 'emergency_lock_shares')"), true);
  await click("#close-toast");
  await click("#remote-tab");
  console.log("PASS · context menu, red access badges, aliases, hide/undo, 3-tab settings, host SMB warnings, DPAPI lock & emergency lock");

  await evaluate("resetData(); window.listResult = { status:'error', code:1326, message:'Untranslated' }; Object.assign(data.peers[0].mounts[0], { status:'auth_paused', errorCode:1326, error:'Untranslated' }); update()");
  await click("#refresh");
  await until("!document.querySelector('.peer-detail > [role=status]').hidden");
  for (const [lang, words] of Object.entries(strings)) {
    for (const theme of ["light", "dark"]) {
      for (const [width, height] of [[380, 480], [440, 640], [520, 800]]) {
        const id = [lang, theme, width, height].join("-");
        const sample = width === 380 && lang === "ko" || width === 440 && lang === "en";
        await viewport(width, height);
        await preferencesFor(lang, theme);
        await audit(id + "-settings", sample);
        await click("#close-settings");
        for (const [index, selector] of ["#network", "#remote-tab span", "#local-tab span", "#errors", ".share p.danger"].entries()) {
          assert.equal(await valueOf(selector), words[index], id + selector);
        }
        assert.equal(await valueOf(".peer-detail > [role=status]"), words[4]);
        await audit(id + "-remote");
        await click(".share .outline");
        await until("document.querySelectorAll('.letters button').length === 23");
        assert(await evaluate("[...document.querySelectorAll('.letters button:enabled')].every(e => /^[A-Z]:$/.test(e.textContent))"));
        assert.equal(await evaluate("document.querySelectorAll('.letters button:disabled span').length"), 3);
        await audit(id + "-letters", sample);
        await click("#cancel");
        await click("#local-tab");
        await audit(id + "-local", sample);
        await click("#add");
        await until("document.querySelector('#sheet').open");
        await click("#sheet-fields input[value=write]");
        await audit(id + "-review", sample);
        await click("#cancel");
        await click("#remote-tab");
      }
    }
    console.log("PASS · " + lang + " · 3 viewports × 2 themes × 5 views · 0px overflow, 0 clipped controls");
  }
  await click(".peer-head");
  await viewport(440, 640);
  await evaluate("update({ peers: [] }); resetData(); document.querySelector('#remote').scrollTop = 0");
  if (process.env.KEEP_E2E_SHOTS === "1") {
    // Capture high-resolution README images from the real UI using fictional devices.
    await viewport(440, 640, 2);
    await evaluate(`(() => {
      const [office, nas, laptop] = data.peers;
      Object.assign(office, { name: "Office-PC", ip: "100.64.10.10" });
      Object.assign(office.mounts[0], { total: 2 * 2 ** 40, free: 820 * 2 ** 30 });
      Object.assign(nas, { name: "Home-NAS", ip: "100.64.10.20", os: "linux" });
      Object.assign(nas.mounts[0], { share: "Media", total: 8 * 2 ** 40, free: 2.4 * 2 ** 40 });
      Object.assign(laptop, { name: "Travel-Laptop", ip: "100.64.10.30",
        mounts: [{ letter: "T", share: "Travel", enabled: true, mounted: false, status: "disconnected" }] });
      update({ myShares: data.myShares.slice(0, 1) });
    })()`);
    for (const theme of ["light", "dark"]) {
      await preferencesFor("en", theme);
      await click("#close-settings");
      await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
      await audit("hero-" + theme, true);
    }
    await viewport(440, 640);
    await evaluate("resetData()");
  }
  for (const theme of ["light", "dark"]) {
    await preferencesFor("ko", theme);
    await click("#close-settings");
    await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
    await audit("after-" + theme, true);
    await evaluate("update({peers:[], myShares:[]})");
    assert(await evaluate("document.querySelector('#quick').hidden"));
    await audit("empty-" + theme, true);
    await evaluate("update({phase:'initializing'})");
    await audit("loading-" + theme);
    await evaluate("resetData()");
  }
  await cdp("Page.reload");
  await until("document.readyState === 'complete' && document.querySelector('.peer-head') && document.documentElement.lang === 'ko' && document.documentElement.dataset.theme === 'dark' && authRequests().length === 1");
  assert.deepEqual(await evaluate("authRequests()"), [false]);
  assert.deepEqual(await lastCall("set_locale"), { locale: "ko" });
  console.log("PASS · persisted preferences and primary button contrast ≥ 4.5:1");
}
