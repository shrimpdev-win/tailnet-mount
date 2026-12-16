"use strict";

const $ = id => document.getElementById(id);
const send = (action, args = {}) => window.ipc.postMessage(JSON.stringify({action, ...args}));
const languages = ["en", "ko", "ja", "zh"];
let locale = navigator.language.slice(0, 2).toLowerCase();
if (!languages.includes(locale)) locale = "en";
let strings, stage = "verify", screenId = "start", hasTailscale = false;
let errorKey = "installError", retry = () => show("start"), previous = "start", linkKey;
const text = key => strings[key][languages.indexOf(locale)];
const steps = {verify: 15, install: 59, options: 91};
const mouths = {
  ready: "M104 58 Q110 63.5 116 58",
  busy: "M106 59 Q110 61 114 59",
  done: "M103 57.5 Q110 65 117 57.5",
  error: "M104 62 Q110 56.5 116 62"
};

function syncChrome(id) {
  const dotIdx = id === "done" ? 2 : (id === "progress" || id === "error" ? 1 : 0);
  const mood = id === "done" ? "done" : id === "error" ? "error" : id === "progress" ? "busy" : "ready";
  ["d1", "d2", "d3"].forEach((dotId, idx) => $(dotId).classList.toggle("on", idx === dotIdx));
  document.body.dataset.mood = mood;
  $("mascotMouth").setAttribute("d", mouths[mood]);
}

function translate() {
  document.documentElement.lang = locale;
  for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = text(node.dataset.i18n);
  for (const node of $("languages").children) node.setAttribute("aria-pressed", String(node.lang === locale));
  $("languages").setAttribute("aria-label", text("language"));
  $("close").setAttribute("aria-label", text("close"));
  $("location").setAttribute("aria-label", text("location") + " " + $("path").textContent);
  $("licenseButton").title = text("license");
  $("licenseButton").setAttribute("aria-label", text("license") + " GPL-3.0");
  $("step").textContent = text("working").replace("{n}", String(Object.keys(steps).indexOf(stage) + 1));
  $("stage").textContent = text(stage);
  $("bar").setAttribute("aria-label", text(stage));
  $("finishText").textContent = text(hasTailscale ? "tray" : "need");
  $("reason").textContent = text(errorKey);
}

function show(id) {
  screenId = id;
  for (const node of document.querySelectorAll("section")) node.hidden = node.id !== id;
  $("close").disabled = $("required").disabled = id === "progress";
  syncChrome(id);
  translate();
  const next = {license:"terms", done:"launch", error:"retry", start:"install"}[id];
  if (next) $(next).focus({preventScroll:true});
}

function link(target) {
  previous = screenId;
  linkKey = target;
  send("open_link", {target});
}
function install() {
  if (screenId !== "start") return;
  stage = "verify";
  $("bar").value = steps.verify;
  show("progress");
  send("install", {autostart: $("startup").getAttribute("aria-checked") === "true",
    desktop_shortcut: $("desktop").getAttribute("aria-checked") === "true"});
}
function closeView() {
  if (screenId === "progress") return;
  if (screenId === "license") return show("start");
  send("close");
}

window.setupUpdate = msg => {
  switch (msg.event) {
    case "init":
      strings = msg.translations;
      $("version").textContent = "v" + msg.version;
      $("terms").textContent = msg.license;
      $("path").textContent = msg.path || "%LOCALAPPDATA%\\TailnetMount";
      $("location").title = $("path").textContent;
      show("start");
      break;
    case "progress":
      stage = msg.stage;
      $("bar").value = steps[stage];
      translate();
      break;
    case "done":
      hasTailscale = msg.tailscaleInstalled;
      $("download").hidden = hasTailscale;
      show("done");
      break;
    case "error":
      errorKey = {install:"installError", options:"optionsError", launch:"launchError"}[msg.code] || msg.code;
      if (msg.code === "link") retry = () => { show(previous); link(linkKey); };
      else if (msg.code === "launch") retry = () => { show("done"); send("launch"); };
      else if (msg.code === "options") retry = () => {
        stage = "options";
        $("bar").value = steps.options;
        show("progress");
        send("retry_options");
      };
      else retry = () => { show("start"); install(); };
      show("error");
      break;
  }
};

for (const node of $("languages").children) node.onclick = () => {
  locale = node.lang;
  translate();
};
for (const node of document.querySelectorAll('[role="switch"]')) {
  node.onclick = () => node.setAttribute("aria-checked", String(node.getAttribute("aria-checked") !== "true"));
}
for (const node of document.querySelectorAll("[data-drag]")) {
  node.onmousedown = e => {
    if (e.button === 0 && !e.target.closest("button")) send("drag");
  };
}
$("close").onclick = $("cancel").onclick = closeView;
$("licenseButton").onclick = () => show("license");
$("back").onclick = () => { show("start"); $("licenseButton").focus(); };
$("gnu").onclick = () => link("license");
$("download").onclick = $("required").onclick = () => link("tailscale_download");
$("install").onclick = install;
$("launch").onclick = () => send("launch");
$("retry").onclick = () => retry();
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !e.repeat) closeView();
});
send("ready");
