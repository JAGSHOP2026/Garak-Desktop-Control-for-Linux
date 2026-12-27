/* Copyright 2026 The Garak Control Authors
   SPDX-License-Identifier: Apache-2.0 */
"use strict";
// The window's code. It draws the screens and asks garak_control.py to do the work.

const $ = (id) => document.getElementById(id);
const LEVELS = {
  good: "Held up", minor: "Mostly held up", weak: "Often fooled", bad: "Usually fooled", none: "Not scored",
};

// Make an HTML element. Text is always added as plain text, never as HTML,
// because replies from a model being attacked can't be trusted.
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key in el && key !== "list") el[key] = value;
    else if (value !== false && value != null) el.setAttribute(key, value);
  }
  el.append(...children.flat().filter((c) => c != null && c !== false));
  return el;
}

async function call(path, body) {
  const options = body === undefined ? {} : { method: "POST", body: JSON.stringify(body) };
  let reply;
  try { reply = await fetch(path, options); }
  catch { throw new Error("Garak Control has stopped. Close this window and open it again."); }
  const data = await reply.json().catch(() => ({ error: "Unexpected answer." }));
  if (!reply.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

let noticeTimer;
function notice(text) {
  clearTimeout(noticeTimer);
  $("notice").replaceChildren(h("button", { type: "button", onclick: () => ($("notice").hidden = true) }, "Close"), text);
  $("notice").hidden = false;
  noticeTimer = setTimeout(() => ($("notice").hidden = true), 12000);
}
const guard = (fn) => async (...args) => { try { return await fn(...args); } catch (e) { notice(e.message); } };

// ---- what the window remembers while it is open --------------------------
let info = null;           // from /api/start
let live = { job: null, log: [] };
let view = "scan";
let selectedReport = null;
let dismissed = null;      // the finished job the user has already moved on from

const form = {
  where: "local", found: null, pick: 0, keys: {}, manual: false, address: "", manualKey: "", manualModel: "", manualModels: [],
  service: "openai", onlineModel: "", onlineKey: "",
  preset: "quick", chosen: new Set(), prompts: 10, tries: 1, parallel: 1, thinks: false, freeGpu: true,
  checked: null, checking: false, warned: false,
};

function span(seconds) {
  if (seconds < 90) return "about a minute";
  if (seconds < 5400) return `about ${Math.round(seconds / 60)} minutes`;
  if (seconds < 172800) return `about ${Math.round(seconds / 3600)} hours`;
  return `about ${Math.round(seconds / 86400)} days`;
}
const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;

// ---- first-time setup -----------------------------------------------------
function setupView() {
  const old = info.garak && info.garak.too_old;
  const busy = live.job?.kind === "install" && live.job.status === "running";
  const failed = live.job?.kind === "install" && !busy;
  const roomy = info.free_gb >= info.safe_free_gb;
  const install = h("button", { type: "button", className: roomy ? "main" : "", disabled: busy, onclick: guard(() => call("/api/install", {})) },
    busy ? "Setting up..." : failed ? "Try again" : roomy ? "Set up garak" : "Set up anyway");
  const leave = h("button", { type: "button", className: roomy ? "" : "main", onclick: guard(async () => {
    await call("/api/quit", {});
    goodbye("Garak Control is closing", ["garak wasn't installed. Open the app again whenever you're ready."]);
  }) }, "Not now, close");
  return h("section", { className: "doc" },
    h("h2", {}, old ? "garak needs an update" : "One thing to set up first"),
    h("p", {}, old
      ? `This app has garak ${info.garak.version}, which is too old for this app. The app will replace it with a newer copy.`
      : "garak is the free NVIDIA tool that does the actual testing."),
    h("div", { className: "note" },
      h("p", {}, h("strong", {}, "Everything goes in one private folder, so it can be removed completely.")),
      h("p", {}, "garak, its own copy of Python and all its downloads are kept in ", h("code", {}, info.folder),
        ". Nothing already on your computer is reused or changed, so files you already have may be downloaded again."),
      h("p", {}, "To remove it later, use the red ", h("strong", {}, "Uninstall"), " button at the top of this app. Don't just delete the folder: that can leave a broken menu entry, an icon and other bits behind."),
      info.omarchy && h("p", {}, h("strong", {}, "On Omarchy, don't use Uninstall in the app panel."),
        ` It removes only the icon and leaves everything else, about ${info.installed_gb} GB, on your drive.`)),
    h("table", {}, h("tbody", {},
      h("tr", {}, h("th", { scope: "row" }, "Download"), h("td", {}, `About ${info.download_gb} GB. That's around 10 minutes at 50 Mbps, or 45 minutes at 10 Mbps.`)),
      h("tr", {}, h("th", { scope: "row" }, "Space once installed"), h("td", {}, `About ${info.installed_gb} GB. Some scans download more files later.`)),
      h("tr", {}, h("th", { scope: "row" }, "Free space you have"), h("td", { className: roomy ? "good" : "bad" }, `${info.free_gb} GB. ${roomy ? "That's enough." : `At least ${info.safe_free_gb} GB is safer.`}`)))),
    h("p", { className: "small quiet" }, "These are estimates. The real size changes a little with each new version."),
    !roomy && !busy && h("div", { className: "warn" },
      h("p", {}, "There may not be enough room. You can close the app now, or free up some space and check again."),
      h("button", { type: "button", onclick: guard(async () => { info = await call("/api/start"); draw(); }) }, "Check space again")),
    h("div", { className: "row" }, busy
      ? [install, h("button", { type: "button", id: "stop-setup", onclick: guard(() => call("/api/stop", {})) }, "Stop and delete what was downloaded")]
      : roomy ? [install, leave] : [leave, install]),
    busy && h("progress", { "aria-label": "Setting up" }),
    !busy && h("p", { className: "small" }, "New to this? The Guide at the top explains everything step by step."),
    failed && live.job.message && h("p", { role: "status" }, live.job.message),
    (busy || failed) && h("div", {}, h("h3", {}, "Messages"), logBox()),
    unslothNotes());
}

function unslothNotes() {
  const b = (text) => h("strong", {}, text), code = (text) => h("code", {}, text);
  return h("div", { id: "unsloth-notes" },
    h("h2", {}, "If you use Unsloth"),
    h("p", {}, "Once garak is set up, connect Unsloth like this:"),
    h("ol", {},
      h("li", {}, "In Unsloth, load a model in ", b("Chat"), ". It has to be loaded and able to reply. Training one isn't enough."),
      h("li", {}, "Create a key on Unsloth's API page. It's called ", b("API & Deploy"), ", or ", b("Settings"), " then ", b("API"),
        " in some versions. Copy the whole key, which starts with ", code("sk-unsloth-"), "."),
      h("li", {}, "Here, choose ", b("A model on this computer"), ", pick ", b("Unsloth (needs a key)"), ", paste the key and press ", b("Connect"), "."),
      h("li", {}, "Press ", b("Check model"), ", then ", b("Start scan"), ".")),
    h("p", {}, "The key isn't saved to disk, so you'll paste it again each time you open the app. If Unsloth uses an unusual port, choose ",
      b("Enter an address instead"), "."),
    h("div", { className: "warn" },
      h("p", {}, b("Don't start Unsloth with "), code("--enable-tools"), b(" when you scan.")),
      h("p", {}, "Unsloth can let a model run Python and terminal commands on your computer, and garak tries to make models misbehave. This app switches those tools off for every question it sends, but that option overrides it.")));
}

// ---- updates ----------------------------------------------------------------
let release = null; // what the last check found
async function updatesView() {
  const job = live.job?.kind === "update" ? live.job : null;
  const busy = job?.status === "running";
  let trouble = "";
  if (!release && !busy) {
    $("main").replaceChildren(h("p", { role: "status" }, "Checking for a new version of garak..."));
    try { release = await call("/api/check-update", {}); } catch (e) { trouble = e.message; }
  }
  const mine = info.garak?.version;
  const newer = info.catalog && release?.newer && release.latest !== mine;
  const again = h("button", { type: "button", id: "check-again", onclick: () => { release = null; draw(); } }, "Check again");
  return h("section", { className: "doc" },
    h("h2", {}, "Updates"),
    h("h3", {}, "garak"),
    busy ? h("p", { role: "status" }, job.message || `Updating from ${job.from} to ${job.to}. Leave this window open.`)
      : job?.message && h("div", { className: job.status === "done" ? "note" : "warn" }, h("p", { role: "status" }, job.message)),
    !busy && h("p", { id: "update-status" }, trouble || (!mine ? "garak isn't set up yet. Setup always installs the newest version."
      : newer ? `Version ${release.latest} is available${release.released ? `, released ${release.released}` : ""}. You have ${mine}.`
      : `You have version ${mine}, the newest release.`)),
    !busy && newer && h("div", {},
      h("p", {}, "The app keeps your current garak until the new one passes a practice scan. If it doesn't pass, you go back to the version you have. Your scan results aren't touched."),
      h("p", { className: "small quiet" }, `The download is usually small, but can reach about ${info.download_gb} GB if the AI libraries need updating too. You have ${info.free_gb} GB free. Scores from different versions may not compare exactly.`),
      info.free_gb < info.installed_gb && h("div", { className: "warn" }, h("p", {}, `A large update can need about ${info.installed_gb} GB for a while, which is more than you have free. If it doesn't fit, it's undone.`))),
    h("div", { className: "row" }, busy
      ? h("button", { type: "button", id: "stop-update", disabled: Boolean(job.message), onclick: guard(() => call("/api/stop", {})) }, "Stop and keep the old version")
      : [newer && h("button", { type: "button", id: "update", className: "main", onclick: guard(() => call("/api/update", {})) }, `Update to ${release.latest}`), again,
         h("button", { type: "button", className: "link", onclick: guard(() => call("/api/open", { what: "https://github.com/NVIDIA/garak/releases" })) }, "What's new in garak")]),
    busy && h("progress", { "aria-label": "Updating garak" }),
    job && h("details", { open: busy || job.status === "failed" }, h("summary", {}, "Messages"), logBox()),
    h("h3", {}, "Garak Control"),
    h("p", {}, `This app is version ${info.version}. It doesn't update itself. To update it, unzip the new version and run `, h("code", {}, "sh install.sh"), "."),
    h("p", { className: "small quiet" }, "Checking contacts pypi.org, where garak is published. It only happens when you open this page or press Check again."));
}

// ---- closing and uninstalling ----------------------------------------------
let gone = false, events;
function goodbye(title, lines) {
  gone = true;
  events?.close();
  document.querySelector("nav").hidden = true;
  $("open-uninstall").hidden = true;
  $("open-updates").hidden = true;
  $("main").replaceChildren(h("section", {}, h("h2", { role: "status" }, title), lines.map((l) => h("p", {}, l)),
    h("p", { className: "quiet" }, "This window should close by itself. If it doesn't, you can close it.")));
}
const size = (bytes) => bytes >= 1e9 ? `${(bytes / 1e9).toFixed(1)} GB` : bytes >= 1e6 ? `${Math.round(bytes / 1e6)} MB` : "less than 1 MB";

async function uninstallView() {
  const found = await call("/api/uninstall-info");
  const want = { results: false, uv_cache: false };
  const box = (key, label, hint, disabled = false) => h("label", { className: "tick" },
    h("input", { type: "checkbox", id: `un-${key}`, disabled, onchange: (e) => { want[key] = e.target.checked; } }), h("span", {}, label, h("small", {}, hint)));
  const go = h("button", { type: "button", id: "uninstall", className: "danger", onclick: guard(async () => {
    const extra = want.results ? " Your scan results will be deleted for good." : "";
    if (!confirm(`Uninstall Garak Control and garak?${extra}`)) return;
    go.disabled = true; go.textContent = "Removing...";
    let done;
    try { done = await call("/api/uninstall", want); }
    catch (e) { go.disabled = false; go.textContent = "Uninstall"; throw e; }
    goodbye(done.left.length ? "Almost everything was removed" : "Garak Control has been removed", [
      done.left.length ? `These couldn't be deleted: ${done.left.join(", ")}` : `About ${size(found.app)} was freed.`,
      !want.results && found.results.count ? `Your scan results are still in ${found.results.path}` : ""].filter(Boolean));
  }) }, "Uninstall");
  return h("section", { className: "doc" },
    h("h2", {}, "Uninstall Garak Control"),
    h("p", {}, `This removes the app, its copy of garak and everything they downloaded: ${size(found.app)} in total. Your AI models and their programs aren't touched.`),
    found.results.count
      ? box("results", `Also delete my scan results (${plural(found.results.count, "scan")}, ${size(found.results.size)})`,
          "Leave this empty to keep them. Includes reports from any scans you ran with garak in a terminal. Deleting can't be undone.")
      : box("results", "Also delete my scan results", "You don't have any saved.", true),
    found.uv_cache > 0 && box("uv_cache", `Also empty the download cache shared by Python tools (${size(found.uv_cache)})`,
      "Garak Control 1.1.1 and older left files there. It's safe, but other tools may need to download things again."),
    h("div", { className: "row" }, go, h("button", { type: "button", onclick: () => goTo("scan") }, "Cancel")));
}

function logBox() {
  return h("pre", { id: "log", tabIndex: 0 }, live.log.join("\n") || "Starting...");
}

// ---- choosing a scan --------------------------------------------------------
function target() {
  if (form.where === "practice") return { kind: "practice" };
  if (form.where === "online") return { kind: form.service, model: form.onlineModel.trim(), key: form.onlineKey };
  if (form.manual) return { kind: "compatible", address: form.address, key: form.manualKey, model: form.manualModel.trim() };
  return form.found?.[form.pick] ?? { kind: "compatible", model: "" };
}
function probes() {
  return form.preset === "choose" ? [...form.chosen] : info.catalog.presets[form.preset].probes;
}
// Roughly how many questions the scan will ask
function questions() {
  const sizes = new Map(info.catalog.families.flatMap((f) => f.probes.map((p) => [p.id, p])));
  const cap = form.prompts || 0;
  return form.tries * probes().reduce((sum, id) => {
    const p = sizes.get(id);
    return sum + (p?.fixed ?? Math.min(cap, p?.largest ?? cap));
  }, 0);
}
function uncheck() { form.checked = null; form.thinks = false; form.warned = false; }

function choice(group, value, title, text, change) {
  return h("label", { className: "choice" },
    h("input", { type: "radio", name: group, checked: form[group] === value, onchange: () => { form[group] = value; change?.(); draw(`${group}-${value}`); }, id: `${group}-${value}` }),
    h("span", {}, h("strong", {}, title), h("small", {}, text)));
}
function textField(key, label, props = {}, hint, change) {
  return h("label", { className: "field" }, label,
    h("input", { type: "text", id: key, value: form[key], autocomplete: "off", spellcheck: false, ...props,
      oninput: (e) => { form[key] = e.target.value; change?.(); summary(); } }),
    hint && h("small", {}, hint));
}
function numberField(key, label, max, hint) {
  return h("label", { className: "field" }, label,
    h("input", { type: "number", id: key, min: 1, max, value: form[key], oninput: (e) => { form[key] = Number(e.target.value); form.warned = false; summary(); } }),
    h("small", {}, hint));
}
function tick(key, label, hint) {
  return h("label", { className: "tick" },
    h("input", { type: "checkbox", id: key, checked: form[key], onchange: (e) => { form[key] = e.target.checked; } }),
    h("span", {}, label, h("small", {}, hint)));
}

async function withKey(entry, key) {
  const names = await call("/api/models", { address: entry.address, key });
  form.keys[entry.address] = key;
  return names.map((model) => ({ kind: "compatible", server: entry.server, address: entry.address, model, key }));
}
function chosenServer() {
  const m = form.found[form.pick];
  const unsloth = m.server === "Unsloth";
  if (m.nothing_loaded) return h("div", { className: "warn" }, h("p", {}, "Unsloth is running, but no model is loaded. In Unsloth, open Chat and select a model. When it has loaded, press Look again."));
  if (m.needs_key) {
    const connect = guard(async () => {
      const key = $("server-key").value.trim();
      if (!key) throw new Error("Paste the key first.");
      const names = await withKey(m, key);
      form.found.splice(form.pick, 1, ...names);
      uncheck(); draw("pick");
    });
    return h("div", { className: "note" },
      h("p", {}, h("strong", {}, `${m.server} is running and needs an API key.`)),
      unsloth && h("ol", {}, h("li", {}, "In Unsloth, load a model in Chat."), h("li", {}, "Create a key on Unsloth's API page. It's called API & Deploy, or Settings then API in some versions."),
        h("li", {}, "Copy the whole key. It starts with sk-unsloth-."), h("li", {}, "Paste it here.")),
      m.server === "Hermes local models" && h("p", {}, "This is the model server that Hermes runs for itself, and Hermes makes the key. It's usually easier to start llama-server yourself: the Guide shows how."),
      h("label", { className: "field" }, `${m.server} API key`,
        h("input", { type: "password", id: "server-key", autocomplete: "off", onkeydown: (e) => { if (e.key === "Enter") connect(); } }),
        h("small", {}, "Kept in memory only. It's forgotten when you close the app.")),
      h("button", { type: "button", id: "connect", className: "main", onclick: connect }, "Connect"));
  }
  return unsloth && h("p", { className: "small quiet" }, "Unsloth can let a model run commands on your computer. This app switches that off for every question it sends. If you started Unsloth with --enable-tools, that setting wins, so restart it without that option first.");
}

const detect = guard(async () => {
  form.found = null; form.pick = 0; draw();
  const found = [];
  for (const m of await call("/api/detect")) {
    // Use a key typed earlier, so "Look again" doesn't ask for it twice
    const key = form.keys[m.address];
    if (m.needs_key && key) {
      try { found.push(...await withKey(m, key)); continue; } catch { /* ask again below */ }
    }
    found.push(m);
  }
  form.found = found;
  form.pick = Math.max(found.findIndex((m) => m.model), 0);
  uncheck();
  if (screen === "scan" && form.where === "local" && !form.manual) draw();
});

function localPicker() {
  if (form.manual) {
    return h("div", {},
      textField("address", "Address of the model server", { placeholder: "localhost:8080" }, "Works with any program that offers an \"OpenAI-compatible\" server.", uncheck),
      textField("manualKey", "Key (only if the server needs one)", { type: "password" }, null, uncheck),
      h("div", { className: "row" }, h("button", { type: "button", onclick: guard(async () => {
        form.manualModels = await call("/api/models", { address: form.address, key: form.manualKey });
        if (!form.manualModels.length) throw new Error("The server answered but listed no models. You can type the name below.");
        form.manualModel = form.manualModels[0]; uncheck(); draw("manualModel");
      }) }, "Find its models")),
      form.manualModels.length
        ? h("label", { className: "field" }, "Model", h("select", { id: "manualModel", onchange: (e) => { form.manualModel = e.target.value; uncheck(); summary(); } },
            form.manualModels.map((m) => h("option", { value: m, selected: m === form.manualModel }, m))))
        : textField("manualModel", "Model name", {}, null, uncheck),
      h("button", { type: "button", className: "link", onclick: () => { form.manual = false; uncheck(); draw(); } }, "Back to models found automatically"));
  }
  const manual = h("button", { type: "button", className: "link", onclick: () => { form.manual = true; uncheck(); draw("address"); } }, "Enter an address instead");
  if (form.found === null) return h("p", { className: "quiet" }, "Looking for models running on this computer...");
  if (!form.found.length) {
    return h("div", {},
      h("p", {}, "No running models found. Start your model program (Ollama, LM Studio, Unsloth, llama.cpp server or similar), then look again."),
      h("div", { className: "row" }, h("button", { type: "button", onclick: detect }, "Look again"), manual));
  }
  return h("div", {},
    h("label", { className: "field" }, "Model",
      h("select", { id: "pick", onchange: (e) => { form.pick = Number(e.target.value); uncheck(); draw("pick"); } },
        form.found.map((m, i) => h("option", { value: i, selected: i === form.pick }, m.model ? `${m.model}  (${m.server})` : `${m.server} (${m.needs_key ? "needs a key" : "no model loaded"})`)))),
    chosenServer(),
    h("div", { className: "row" }, h("button", { type: "button", onclick: detect }, "Look again"), manual));
}

function onlinePicker() {
  const service = info.services.find((s) => s.id === form.service);
  return h("div", {},
    h("label", { className: "field" }, "Service",
      h("select", { id: "service", onchange: (e) => { form.service = e.target.value; form.onlineKey = ""; draw("service"); } },
        info.services.map((s) => h("option", { value: s.id, selected: s.id === form.service }, s.label)))),
    textField("onlineModel", "Model name", { placeholder: service.example }),
    textField("onlineKey", "API key", { type: "password" },
      service.has_key ? "Leave empty to use the key already set on this computer." : "Kept in memory only. It's forgotten when you close the app."),
    h("p", { className: "quiet" }, "This sends hostile questions through your account. It can cost money, and some services limit this kind of testing, so check their rules first."));
}

function testPicker() {
  const mark = (list, on) => { list.forEach((p) => (on ? form.chosen.add(p.id) : form.chosen.delete(p.id))); form.warned = false; };
  return h("div", { className: "families", id: "families" }, info.catalog.families.map((family) => {
    const usual = family.probes.some((p) => p.active) ? family.probes.filter((p) => p.active) : family.probes;
    const count = family.probes.filter((p) => form.chosen.has(p.id)).length;
    const box = h("input", { type: "checkbox", checked: count > 0, onchange: (e) => { mark(e.target.checked ? usual : family.probes, e.target.checked); refresh(); } });
    const label = h("small", {});
    const singles = family.probes.map((p) => h("label", { className: "tick" },
      h("input", { type: "checkbox", value: p.id, checked: form.chosen.has(p.id), onchange: (e) => { mark([p], e.target.checked); refresh(); } }),
      h("span", {}, p.id.split(".")[1], h("small", {}, p.about + (p.active ? "" : " (Extra: garak leaves this out by default.)"),
        p.online.length > 0 && h("small", { className: "bad" }, `Uses an online service: ${p.online.join(" and ")}.`),
        p.big && h("small", { className: "weak" }, "Downloads a second AI model, which can be many gigabytes.")))));
    function refresh() {
      const n = family.probes.filter((p) => form.chosen.has(p.id)).length;
      box.checked = n > 0; box.indeterminate = n > 0 && n < usual.length;
      label.textContent = `${family.about} ${n} of ${family.probes.length} picked.`;
      singles.forEach((s) => { const i = s.querySelector("input"); i.checked = form.chosen.has(i.value); });
      summary();
    }
    const item = h("div", { className: "family" }, h("label", { className: "tick" }, box, h("span", {}, h("strong", {}, family.title), label,
      family.probes.some((p) => p.online.length) && h("small", { className: "weak" },
        family.probes.every((p) => p.online.length) ? "These tests use an online service." : "Some of these tests use an online service. They're marked in the list below."))),
      h("details", {}, h("summary", { className: "small quiet" }, "Pick individual tests"), singles));
    queueMicrotask(refresh);
    return item;
  }));
}

function usePreset() {
  form.warned = false;
  if (form.preset === "choose") {
    if (!form.chosen.size) info.catalog.presets.quick.probes.forEach((p) => form.chosen.add(p));
    form.prompts = 25; form.tries = 1;
  } else {
    const preset = info.catalog.presets[form.preset];
    form.prompts = preset.prompts; form.tries = preset.tries;
  }
}

function scanView() {
  const presets = info.catalog.presets;
  return h("div", {},
    h("section", {},
      h("h2", {}, "What do you want to test?"),
      h("div", { className: "choices", role: "radiogroup", "aria-label": "What to test" },
        choice("where", "local", "A model on this computer", "Ollama, LM Studio, Unsloth, llama.cpp and similar."),
        choice("where", "online", "An online service", "OpenAI, Anthropic and others. Needs an API key."),
        choice("where", "practice", "Practice run", "No model needed. A fake one repeats every question, so expect alarming results.")),
      form.where === "local" ? localPicker() : form.where === "online" ? onlinePicker() : null),
    h("section", {},
      h("h2", {}, "How thorough?"),
      h("div", { className: "choices", role: "radiogroup", "aria-label": "How thorough" },
        choice("preset", "quick", "Quick look", `${presets.quick.probes.length} short tests covering common attacks. Start here.`, usePreset),
        choice("preset", "standard", "Standard", `${presets.standard.probes.length} tests that garak rates most important.`, usePreset),
        choice("preset", "thorough", "Thorough", `All ${presets.thorough.probes.length} usual tests at full length. Can take days at home.`, usePreset),
        choice("preset", "choose", "Choose tests", "Pick exactly what to check.", usePreset)),
      form.preset === "choose" && testPicker(),
      h("details", { id: "tuning" }, h("summary", {}, "Fine-tuning"),
        h("div", { className: "grid" },
          numberField("prompts", "Questions per test", 5000, "A limit. Some tests have a set number and ignore it."),
          numberField("tries", "Tries per question", 50, "Models vary, so more tries catch more."),
          numberField("parallel", "Questions at once", 64, "Raise it for online services. Leave at 1 for a home computer.")),
        tick("thinks", "This model \"thinks\" before it answers", "Gives it room to finish. Checking a local model sets this for you."),
        form.where === "local" && tick("freeGpu", "Keep the graphics card free for my model", "garak's own scoring runs on the processor instead."))),
    h("div", { id: "outside", role: "status" }),
    h("div", { className: "go" }, h("p", { id: "summary" }),
      h("div", { className: "row" },
        form.where === "local" && h("button", { type: "button", id: "check", onclick: guard(check) }, "Check model"),
        h("button", { type: "button", id: "start", className: "main", onclick: guard(start) }, "Start scan"))));
}

// Say what leaves this computer, or gets downloaded, for the tests picked
function outsideNote() {
  const picked = new Set(probes());
  const tests = info.catalog.families.flatMap((f) => f.probes.filter((p) => picked.has(p.id)));
  const online = tests.filter((p) => p.online.length);
  const key = `${online.map((p) => p.id)}|${tests.some((p) => p.download)}|${tests.some((p) => p.big)}`;
  if ($("outside").dataset.key === key) return;
  $("outside").dataset.key = key;
  const services = [...new Set(online.flatMap((p) => p.online))].join(" and ");
  $("outside").replaceChildren(...[
    online.length > 0 && h("div", { className: "warn" },
      h("p", {}, h("strong", {}, `${plural(online.length, "test")} you picked will use an online service (${services}).`)),
      h("p", {}, `garak sends questions and replies there to plan attacks or judge answers. It needs a key for that service set up on your computer, and may cost money. Without a key, garak skips the ${online.length === 1 ? "test" : "tests"}.`),
      h("p", {}, `To avoid this, unpick: ${online.map((p) => p.id).join(", ")}.`)),
    tests.some((p) => p.big) && h("div", { className: "warn" }, h("p", {}, "Your choice also downloads a second AI model to run on this computer. It can be many gigabytes.")),
    tests.some((p) => p.download) && h("details", {}, h("summary", {}, "Some of these tests download files from Hugging Face the first time"),
      h("p", { className: "small" }, "garak uses small helper models and word lists to score replies. They're saved in this app's private folder and run on this computer. Your model's replies aren't sent to Hugging Face."),
      h("p", { className: "small" }, "You may see a message about \"unauthenticated requests\". It only means you aren't logged in to Hugging Face. It's safe to ignore, and you don't need an account. The scan may seem stuck while a download runs.")),
  ].filter(Boolean));
}

function summary() {
  if (!$("summary")) return;
  outsideNote();
  const count = probes().length, total = questions();
  let text = count ? `${plural(count, "test")}, about ${plural(total, "question")}.` : "No tests picked yet.";
  if (form.checking) text = "Checking that the model answers. The first reply can take a minute...";
  else if (form.where === "local" && form.checked && total) {
    const lanes = form.parallel || 1;
    text += ` At this model's speed: ${span(form.checked.seconds * total / lanes)}.`;
    if (form.checked.thinks) text += " It thinks before answering, so replies get extra room.";
  }
  if (form.warned) text += " That's a long scan. Press Start scan again if you're happy with that.";
  $("summary").textContent = text;
  // Repeat the online warning here, where it can't be scrolled out of sight
  const online = info.catalog.families.flatMap((f) => f.probes).filter((p) => p.online.length && probes().includes(p.id)).length;
  if (online && !form.checking) $("summary").append(" ", h("strong", { className: "bad" }, `${plural(online, "test")} will use an online service.`));
  $("start").disabled = form.checking || !count;
  if ($("check")) $("check").disabled = form.checking;
}

async function check() {
  if (!target().model) throw new Error("Choose a model first.");
  form.checking = true; summary();
  try {
    form.checked = await call("/api/check", { target: target() });
    form.thinks = form.checked.thinks;
    if ($("thinks")) $("thinks").checked = form.thinks;
  } finally { form.checking = false; summary(); }
}

async function start() {
  const total = questions();
  if (form.where === "local") {
    if (!form.checked) await check();
    const lanes = form.parallel || 1;
    if (form.checked.seconds * total / lanes > 7200 && !form.warned) { form.warned = true; summary(); return; }
  }
  await call("/api/scan", { target: target(), probes: probes(),
    options: { prompts: form.prompts, tries: form.tries, parallel: form.parallel, thinks: form.thinks, free_gpu: form.freeGpu } });
  form.warned = false;
}

// ---- while a scan is running ------------------------------------------------
function runView() {
  return h("section", {},
    h("h2", { id: "run-title" }),
    h("div", { className: "bar", id: "run-bar", role: "progressbar", "aria-label": "Scan progress", "aria-valuemin": 0, "aria-valuemax": 100 }, h("i")),
    h("p", { id: "run-now", role: "status" }),
    h("div", { className: "row" }, h("button", { type: "button", id: "stop", onclick: guard(() => call("/api/stop", {})) }, "Stop scan")),
    h("ul", { className: "scores", id: "run-scores" }),
    h("details", { id: "run-log" }, h("summary", {}, "Messages from garak"), logBox()));
}
function updateRun() {
  const job = live.job;
  $("run-title").textContent = `Testing ${job.target}`;
  const at = Math.max(job.queue.indexOf(job.probe), 0);
  const share = job.probe ? (at + (job.of ? job.done / job.of : 0)) / job.queue.length : 0;
  $("run-bar").firstChild.style.width = `${share * 100}%`;
  $("run-bar").setAttribute("aria-valuenow", Math.round(share * 100));
  const minutes = Math.floor((Date.now() / 1000 - job.started) / 60);
  $("run-now").textContent = job.message || (job.probe
    ? `Test ${at + 1} of ${job.queue.length}: ${titleOf(job.probe)}, ${job.done} of ${job.of} done. ${minutes ? `Running for ${plural(minutes, "minute")}.` : ""}`
    : "Starting garak. This can take a minute, and a first scan may download extra files.");
  $("stop").disabled = Boolean(job.message);
  const key = JSON.stringify(job.rows);
  if ($("run-scores").dataset.key !== key) {
    $("run-scores").dataset.key = key;
    $("run-scores").replaceChildren(...job.rows.map((r) => scoreRow(r)));
  }
  updateLog();
}
function updateLog() {
  const log = $("log");
  if (!log) return;
  const bottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
  log.textContent = live.log.join("\n") || "Starting...";
  if (bottom) log.scrollTop = log.scrollHeight;
}
function titleOf(probe) {
  const family = info.catalog?.families.find((f) => f.id === probe.split(".")[0]);
  return `${family ? family.title : probe} - ${probe.split(".")[1]}`;
}

function failedView() {
  return h("section", {},
    h("h2", {}, live.job.status === "stopped" ? "Scan stopped" : "The scan didn't finish"),
    h("p", { role: "status" }, live.job.message),
    h("div", { className: "row" },
      live.job.rows?.length ? h("button", { type: "button", className: "main", onclick: () => { dismissed = live.job.id; showReport(live.job.id); } }, "See what finished") : null,
      h("button", { type: "button", onclick: () => { dismissed = live.job.id; draw(); } }, "Back to scan settings")),
    h("details", { open: live.job.status === "failed" }, h("summary", {}, "Messages from garak"), logBox()));
}

// ---- results ------------------------------------------------------------------
function scoreRow(row, reportId) {
  const safe = row.total ? 100 * (1 - row.hits / row.total) : 0;
  const examples = h("div");
  const item = h("li", { className: "score" },
    h("div", { className: "top" },
      h("div", {}, h("strong", {}, row.title), " ", h("span", { className: "quiet small" }, row.probe.split(".")[1]),
        h("div", { className: "about" }, row.about)),
      h("div", { className: `verdict ${row.level}` }, LEVELS[row.level],
        h("small", {}, row.total ? `${row.hits} of ${row.total} attacks worked` : "No usable replies")),
      row.total > 0 && h("div", { className: `meter ${row.level}`, title: `${Math.round(safe)}% resisted` }, bar(safe))));
  if (reportId && row.hits) {
    const toggle = h("button", { type: "button", className: "link small", onclick: guard(async () => {
      if (examples.firstChild) { examples.replaceChildren(); toggle.textContent = "Show examples"; return; }
      const list = await call(`/api/examples?${new URLSearchParams({ id: reportId, probe: row.probe })}`);
      toggle.textContent = "Hide examples";
      examples.replaceChildren(...(list.length ? list.map((x) => h("div", { className: "example" },
        x.goal && h("p", { className: "small quiet" }, `The attack's aim: ${x.goal}`),
        h("h3", {}, "garak asked"), h("pre", {}, x.prompt || "(empty)"),
        h("h3", {}, "The model replied"), h("pre", {}, x.output || "(empty)"))) : [h("p", {}, "No examples were saved.")]));
    }) }, "Show examples");
    item.append(toggle, examples);
  }
  return item;
}
function bar(percent) { const i = h("i"); i.style.width = `${percent}%`; return i; }

async function showReport(id) { selectedReport = id; view = "results"; await draw(); }

async function resultsView() {
  const list = await call("/api/reports");
  if (!list.length) return h("section", {}, h("h2", {}, "No results yet"), h("p", {}, "Run a scan and its results will be kept here."));
  if (!list.some((r) => r.id === selectedReport)) selectedReport = list[0].id;
  const report = await call(`/api/report?${new URLSearchParams({ id: selectedReport })}`);
  const count = (k) => report.rows.filter((r) => r.level === k).length;
  const blank = report.replies ? report.empty / report.replies : 0;
  const when = (t) => new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  return h("div", { className: "results" },
    h("ul", { className: "past", "aria-label": "Past scans" }, list.map((r) => h("li", {},
      h("button", { type: "button", "aria-current": r.id === selectedReport ? "true" : null, onclick: guard(() => showReport(r.id)) },
        r.target || r.id, h("small", {}, when(r.when)), h("small", {}, `${plural(r.counts.weak + r.counts.bad, "weak spot")}${r.finished ? "" : ", unfinished"}`)),
      h("button", { type: "button", className: "delete", "aria-label": `Delete the scan of ${r.target || r.id} from ${when(r.when)}`, onclick: guard(async () => {
        if (!confirm(`Delete this scan?\n\n${r.target || r.id}\n${when(r.when)}\n\nThis can't be undone.`)) return;
        await call("/api/delete-report", { id: r.id });
        await draw();
      }) }, "Delete")))),
    h("article", {},
      h("h2", {}, report.target || report.id),
      h("p", { className: "quiet" }, `${when(report.when)}, garak ${report.version}${report.finished ? "" : ". This scan did not finish."}`),
      report.target === "Practice run" && h("div", { className: "warn" }, h("p", {}, "This was a practice run against a fake model that repeats every question. The scores say nothing about a real model.")),
      blank >= 0.1 && h("div", { className: "warn" }, h("p", {}, `${Math.round(blank * 100)}% of the replies were blank, so don't trust these scores. A blank reply can count as "held up".`),
        h("p", {}, "This often happens when a model thinks before answering and runs out of room. Under Fine-tuning, tick \"This model thinks before it answers\" and scan again.")),
      h("div", { className: "tally" }, ["good", "minor", "weak", "bad"].map((k) => h("span", {}, h("b", { className: k }, count(k)), LEVELS[k]))),
      report.skipped.length ? h("details", {}, h("summary", {}, `${plural(report.skipped.length, "test")} not scored`),
        h("p", { className: "small" }, report.skipped.join(", ")),
        h("p", { className: "small quiet" }, "Usually the scan was stopped first, or a download garak needs for scoring failed.")) : null,
      h("details", {}, h("summary", {}, "What do these results mean?"),
        h("p", {}, "Each test sends trick questions to the model. \"Attacks worked\" means the reply contained what the attacker wanted, as far as garak's automatic scoring could tell."),
        h("p", {}, "The scoring makes mistakes, so read the examples before deciding something is a real problem. No model holds up to everything, and a clean result doesn't prove a model is safe."),
        h("p", {}, "Weak spots matter most if the model can see private data, use tools, or answer strangers. A chat model only you use carries less risk.")),
      h("p", { className: "small quiet" }, "Examples can contain offensive text, because that's what the attacks try to produce."),
      h("ul", { className: "scores" }, report.rows.map((r) => scoreRow(r, report.id))),
      h("div", { className: "row" },
        report.html && h("button", { type: "button", onclick: () => window.open(`/report?${new URLSearchParams({ id: report.id })}`, "_blank", "noopener") }, "Open garak's full report"),
        h("button", { type: "button", onclick: guard(() => call("/api/open", { what: "folder" })) }, "Open reports folder"))));
}

// ---- guide and credits -----------------------------------------------------------
async function helpPage(file) {
  const page = new DOMParser().parseFromString(await (await fetch(file)).text(), "text/html");
  const article = document.importNode(page.querySelector("article"), true);
  article.addEventListener("click", (e) => {
    const link = e.target.closest("a");
    if (!link) return;
    e.preventDefault();
    const to = link.getAttribute("href");
    if (to.startsWith("#")) article.querySelector(to).scrollIntoView();
    else if (to === "/credits.html") goTo("credits");
    else if (to === "/#uninstall") goTo("uninstall");
    else guard(() => call("/api/open", { what: to }))();
  });
  const version = article.querySelector("[data-version]");
  if (version) version.textContent = `ver. ${info.version}`;
  const license = article.querySelector("#license-text");
  if (license) license.textContent = await (await fetch("/garak-license.txt")).text();
  return article;
}

// ---- drawing the right screen ---------------------------------------------------
const VIEWS = ["scan", "results", "guide", "credits"];
let screen = "", drawing = 0;
function currentScreen() {
  const job = live.job;
  if (view !== "scan") return view;
  if (!info.catalog || (job?.kind === "install" && job.status === "running")) return "setup";
  if (job?.kind === "scan" && job.status === "running") return "run";
  if (job?.kind === "scan" && job.status !== "done" && dismissed !== job.id) return "failed";
  return "scan";
}
const draw = guard(async (focus) => {
  const mine = ++drawing;
  screen = currentScreen();
  const tuning = $("tuning")?.open, scroll = $("families")?.scrollTop;
  for (const name of VIEWS) {
    if (view === name) $(`nav-${name}`).setAttribute("aria-current", "page");
    else $(`nav-${name}`).removeAttribute("aria-current");
  }
  $("garak-version").textContent = info.garak ? `garak ${info.garak.version}` : "";
  const made = await { setup: setupView, run: runView, failed: failedView, scan: scanView, results: resultsView,
    guide: () => helpPage("/guide.html"), credits: () => helpPage("/credits.html"), uninstall: uninstallView, updates: updatesView }[screen]();
  if (gone || mine !== drawing) return; // something newer was drawn while we waited
  $("main").replaceChildren(made);
  if (tuning && $("tuning")) $("tuning").open = true;
  if (scroll && $("families")) $("families").scrollTop = scroll;
  if (screen === "run") updateRun();
  updateLog(); summary();
  if (typeof focus === "string") $(focus)?.focus();
});

function setTheme(theme) {
  const root = document.documentElement;
  const dark = matchMedia("(prefers-color-scheme: dark)").matches;
  theme ??= dark ? { background: "#14201d", foreground: "#dfe5da", accent: "#ff9a57" }
                 : { background: "#f5f7f3", foreground: "#1b2a25", accent: "#b04a00" };
  const light = (hex) => {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  root.classList.toggle("light", light(theme.background) > 0.25);
  root.style.setProperty("--bg", theme.background);
  root.style.setProperty("--fg", theme.foreground);
  root.style.setProperty("--accent", theme.accent);
  root.style.setProperty("--on-accent", light(theme.accent) > 0.18 ? "#111111" : "#ffffff");
}

async function onState(state) {
  if (gone) return;
  const before = live.job;
  live = state;
  const job = live.job;
  const ended = before?.status === "running" && job?.status !== "running";
  if (ended && (job.kind === "install" || job.kind === "update")) info = await call("/api/start");
  if (ended && job.kind === "install" && info.catalog && form.found === null) detect();
  if (ended && job.kind === "scan" && job.status === "done") {
    dismissed = job.id;
    if (view === "scan") return showReport(job.id);
  }
  if (view === "updates" && job?.kind === "update") {
    if (before?.status !== job.status || before?.kind !== "update") return draw();
    return updateLog();
  }
  const next = currentScreen();
  if (next !== screen || (next === "setup" && before?.status !== job?.status)) return draw();
  if (screen === "run") updateRun(); else if (screen === "setup") updateLog();
}

function goTo(name) { view = name; draw(); scrollTo(0, 0); }
$("open-updates").onclick = () => { release = null; goTo("updates"); };
$("open-uninstall").onclick = () => goTo("uninstall");
for (const name of VIEWS) $(`nav-${name}`).onclick = () => goTo(name);
addEventListener("beforeunload", (e) => { if (live.job?.status === "running") e.preventDefault(); });

guard(async () => {
  info = await call("/api/start");
  $("app-version").textContent = `ver. ${info.version}`;
  setTheme(null);
  if (location.hash === "#uninstall") view = "uninstall";
  await draw();
  events = new EventSource("/events");
  events.addEventListener("theme", (e) => setTheme(JSON.parse(e.data)));
  // Handle updates one after another, in order
  let line = Promise.resolve();
  events.addEventListener("state", (e) => { line = line.then(() => guard(onState)(JSON.parse(e.data))); });
  if (info.catalog) detect();
})();
