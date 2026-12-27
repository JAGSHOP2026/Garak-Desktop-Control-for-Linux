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
let view = "files";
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
      : "garak is the free NVIDIA tool that does the testing in step 2. You can use step 1, Check files, without it."),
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
    !busy && h("p", { className: "small" }, "New to this? The Garak Guide at the top explains everything step by step."),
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

// ---- step 1: checking files ---------------------------------------------------
const VERDICTS = { ok: ["Nothing suspicious found", "good"], look: ["Look closer", "weak"], bad: ["Don't load this", "bad"], none: ["Couldn't be checked", "quiet"] };
const files = { list: null, from: [], ticks: new Map(), path: "", another: "", compare: false, original: "", fingerprint: false, page: "", trusted: "", open: null };
const sizeOf = (bytes) => bytes >= 1e6 ? size(bytes) : `${Math.max(1, Math.round(bytes / 1e3))} KB`;
const rank = (m) => ({ bad: 0, look: 1, none: 2, ok: 4 }[m.result?.verdict] ?? 3); // worst first
const sentence = (text) => text ? text[0].toUpperCase() + text.slice(1) : "";

async function filesView() {
  const job = live.job?.kind === "files" ? live.job : null;
  const busy = job?.status === "running";
  if (!files.list) {
    if (screen !== "files" || !$("files-list")) $("main").replaceChildren(h("p", { role: "status" }, "Looking for models on this computer..."));
    try {
      files.list = await call(`/api/files?${new URLSearchParams({ from: JSON.stringify(files.from) })}`);
    } catch (e) {  // such as a chosen folder on a drive that was unplugged
      if (!files.from.length) throw e;
      files.from = []; files.list = await call("/api/files");
      notice(e.message);
    }
  }
  const { models, places } = files.list;
  const start = (paths) => call("/api/check-files", { paths, from: files.from, compare: files.compare, original: files.original,
    fingerprint: files.fingerprint, page: files.page, trusted: files.trusted });
  const option = (key, label, hint) => h("label", { className: "tick" },
    h("input", { type: "checkbox", id: `files-${key}`, checked: files[key], onchange: (e) => { files[key] = e.target.checked; } }), h("span", {}, label, h("small", {}, hint)));
  const entry = (key, label, example, hint) => h("label", { className: "field" }, label,
    h("input", { type: "text", id: `files-${key}`, value: files[key], placeholder: example, autocomplete: "off", spellcheck: false, oninput: (e) => { files[key] = e.target.value; } }),
    h("small", {}, hint));
  const todo = models.filter((m) => !m.others && (!m.result || m.changed)), real = models.filter((m) => !m.others);
  // Look first, and only then change the list, so a wrong path changes nothing
  const show = async (from, focus) => {
    const list = await call(`/api/files?${new URLSearchParams({ from: JSON.stringify(from) })}`);
    files.from = from; files.list = list; files.path = ""; files.another = "";
    await draw(focus);
  };
  const pick = (folder, more) => guard(async () => {
    const { path } = await call("/api/pick", { folder });
    if (path) await show(more ? [...new Set([...files.from, path])] : [path], "check-all");
  });
  const typed = (key, more) => guard(async () => {
    const path = files[key].trim();
    if (!path) throw new Error("Type or paste a path first, or use the buttons to choose one.");
    await show(more ? [...new Set([...files.from, path])] : [path], "check-all");
  });
  const box = (key, label, go) => h("input", { type: "text", id: `files-${key}`, value: files[key], "aria-label": label, placeholder: "/home/you/models", autocomplete: "off", spellcheck: false,
    oninput: (e) => { files[key] = e.target.value; }, onkeydown: (e) => { if (e.key === "Enter") go(); } });
  const tick = (test) => () => { for (const m of models) files.ticks.set(m.path, test(m)); showTicks(); };
  return h("div", {},
    h("section", {},
      h("h2", {}, "Check every model you download before you load it"),
      h("p", {}, "A model file can carry hidden code, or secret instructions in its chat template that make it tell you, or your AI agent, to do something harmful. garak can't see these, because it only talks to a model that's already loaded."),
      h("p", {}, "This check reads the file without running it. If nothing suspicious turns up, load the model and go on to ", h("strong", {}, "2. Test with garak"), ".")),
    h("section", {},
      h("h2", {}, "Choose a file or folder"),
      h("p", { className: "quiet" }, "Only the models inside it are listed below, so you can pick which to check. If you don't choose anything, the list shows the usual places."),
      h("div", { className: "row" }, box("path", "Path of the model file or folder", typed("path", false)),
        h("button", { type: "button", id: "check-path", disabled: busy, onclick: typed("path", false) }, "Show models"),
        h("button", { type: "button", id: "pick-folder", disabled: busy, onclick: pick(true, false) }, "Choose folder"),
        h("button", { type: "button", id: "pick-file", disabled: busy, onclick: pick(false, false) }, "Choose file")),
      files.from.length > 0 && h("div", { className: "note", id: "files-from" },
        h("p", {}, h("strong", {}, "Showing only models from:")),
        h("ul", { className: "chosen" }, files.from.map((path) => h("li", {}, h("span", {}, path),
          h("button", { type: "button", className: "link small", "aria-label": `Remove ${path} from the list`, disabled: busy, onclick: guard(() => show(files.from.filter((p) => p !== path))) }, "Remove")))),
        h("div", { className: "row" }, box("another", "Path of another folder", typed("another", true)),
          h("button", { type: "button", id: "add-path", disabled: busy, onclick: typed("another", true) }, "Add"),
          h("button", { type: "button", id: "add-folder", disabled: busy, onclick: pick(true, true) }, "Choose another folder")),
        h("p", {}, h("button", { type: "button", id: "files-usual", className: "link", disabled: busy, onclick: guard(() => show([])) }, "Go back to the usual places"))),
      h("details", { id: "files-more", open: files.compare || files.fingerprint || Boolean(files.trusted) }, h("summary", {}, "More checks"),
        h("p", { className: "small quiet" }, "These are off until you turn them on, and then apply to every check. Clear the names before you check a different model."),
        option("compare", "Compare its chat template with the original", "Shows what was added to the first maker's template. Uses the internet: only the model's name is sent to Hugging Face."),
        entry("original", "Original model (optional)", "Qwen/Qwen3-8B", "The first company's model, not the copy you downloaded. If you leave it empty, the app uses the name written in the file, which could be a lie."),
        option("fingerprint", "Check the whole file against its download page", "Proves that not one byte has changed since it was published. Reads everything, so a big model can take several minutes. Uses the internet, and also finds identical copies on this computer."),
        entry("page", "Page you downloaded it from (optional)", "unsloth/Qwen3-8B-GGUF", "Its name on Hugging Face. The app can often work this out for Hugging Face and LM Studio downloads."),
        entry("trusted", "Folder with a copy you trust (optional)", "/home/you/models/trusted-copy", "Compares the two number by number and shows which parts were changed. For safetensors models only."))),
    h("section", {},
      h("div", { className: "row spread" }, h("h2", {}, files.from.length ? "Models in what you chose" : "Models in the usual places"),
        h("div", { className: "row" },
          h("button", { type: "button", id: "files-again", onclick: () => { files.list = null; draw(); } }, "Look again"),
          h("button", { type: "button", id: "files-clear", disabled: busy || !models.some((m) => m.result), onclick: guard(async () => {
            if (!confirm("Clear all results from step 1?\n\nEvery model goes back to \"Not checked yet\". " + (files.from.length ? "" : "Models from outside the usual places leave the list. ") + "No model files are deleted, and your step 2 results are kept.")) return;
            await call("/api/clear-checked", {});
            files.list = null; files.open = null; files.cleared = job?.started;
            await draw();
          }) }, "Clear all results"))),
      models.length > 0 && h("div", {},
        h("p", {}, "Untick any model you don't want checked, then press the orange button."),
        h("div", { className: "row" },
          h("button", { type: "button", id: "check-all", className: "main", disabled: busy, onclick: guard(() => start(models.filter(ticked).map((m) => m.path))) }),
          h("button", { type: "button", id: "tick-all", disabled: busy, onclick: tick((m) => !m.others) }, "Tick all models"),
          h("button", { type: "button", id: "tick-none", disabled: busy, onclick: tick(() => false) }, "Untick all"),
          todo.length > 0 && todo.length < real.length && h("button", { type: "button", id: "tick-new", disabled: busy, onclick: tick((m) => todo.includes(m)) }, "Tick only new or changed"))),
      busy && h("div", {},
        h("div", { className: "bar", id: "files-bar", role: "progressbar", "aria-label": "File check progress", "aria-valuemin": 0, "aria-valuemax": 100 }, h("i")),
        h("div", { className: "row" }, h("p", { id: "files-now", role: "status" }), h("button", { type: "button", id: "files-stop", onclick: guard(() => call("/api/stop", {})) }, "Stop"))),
      job && !busy && job.message && files.cleared !== job.started && h("div", { className: "warn" }, h("p", { role: "status" }, job.message)),
      job?.status === "failed" && files.cleared !== job.started && h("details", { open: true }, h("summary", {}, "Messages"), logBox()),
      models.length
        ? h("ul", { className: "scores", id: "files-list" }, [...models].sort((a, b) => Boolean(a.others) - Boolean(b.others) || rank(a) - rank(b)).map((m) => fileRow(m, busy, start)))
        : h("p", { id: "files-list" }, files.from.length ? "No models were found there. The app looks for files such as .gguf, .safetensors, .bin and .pt." : "None were found in the usual places. Choose a file or folder above."),
      files.list.full && h("p", { className: "warn" }, "Only the first 500 are shown. Choose a smaller folder to see the rest."),
      !files.from.length && h("details", {}, h("summary", {}, "Where the app looks"),
        h("p", { className: "small" }, places.length ? places.join(", ") : "None of the usual folders exist on this computer."),
        h("p", { className: "small quiet" }, "If your models are somewhere else, use Choose folder.")),
      h("p", { className: "small quiet" }, "\"Nothing suspicious found\" isn't a promise. A model can also be trained to behave badly, and no file check can see that. That's what step 2 is for.")));
}

function fileRow(m, busy, start) {
  const r = m.result, [word, colour] = r ? VERDICTS[r.verdict] : ["Not checked yet", "quiet"];
  const main = r?.reasons.filter((x) => x.level === "RED" || x.level === "YELLOW") ?? [];
  const notes = r?.reasons.filter((x) => x.level !== "RED" && x.level !== "YELLOW") ?? [];
  const template = h("div");
  const toggle = r && h("button", { type: "button", className: "link small", onclick: guard(async () => {
    if (template.firstChild) { template.replaceChildren(); toggle.textContent = "Show its chat template"; return; }
    const all = Object.entries(await call(`/api/file-template?${new URLSearchParams({ path: m.path })}`));
    toggle.textContent = "Hide its chat template";
    template.replaceChildren(...(all.length ? all.flatMap(([name, text]) => [h("p", { className: "small quiet" }, name), h("pre", { tabIndex: 0 }, text)])
      : [h("p", {}, "This model doesn't have one inside it.")]));
  }) }, "Show its chat template");
  const line = (x) => h("li", { className: x.level === "RED" ? "red" : x.level === "YELLOW" ? "yellow" : "" }, sentence(x.text), x.detail && h("small", {}, x.detail),
    x.file && x.file !== m.name && !x.file.startsWith("sha256-") && h("small", { className: "quiet" }, `In ${x.file}`));
  return h("li", { className: "score file", "data-path": m.path },
    h("div", { className: "top" },
      h("label", { className: "tick" },
        h("input", { type: "checkbox", className: "pick", checked: ticked(m), disabled: busy, onchange: (e) => { files.ticks.set(m.path, e.target.checked); showTicks(); } }),
        h("span", {}, h("strong", {}, m.name), h("small", { className: "about" }, `${sizeOf(m.size)}, in ${m.folder}`),
          m.others && h("small", { className: "about" }, "Not models, so this starts unticked. Tick it if you plan to run any of them. Ordinary scripts often get \"Look closer\"."))),
      h("div", { className: `verdict ${colour}` }, word,
        r && h("small", {}, m.changed ? "The file has changed since. Check it again." : `Checked ${new Date(r.when * 1000).toLocaleDateString([], { dateStyle: "medium" })}`),
        h("button", { type: "button", className: "small", "aria-label": `${r ? "Check again" : "Check"}: ${m.name}`, disabled: busy, onclick: guard(() => start([m.path])) }, r ? "Check again" : "Check"))),
    r && h("details", { open: files.open === m.path || r.verdict === "bad" },
      h("summary", {}, main.length ? `Why? ${plural(main.length, "reason")}` : "Details"),
      r.verdict === "bad" && !m.others && h("p", {}, "Don't open this model in any program. Delete it, then download it again from the original maker or a publisher you trust. If you've already used it, don't follow any commands or links it gave you."),
      r.verdict === "bad" && m.others && h("p", {}, "Don't run these files unless you wrote them or know exactly what they do."),
      r.verdict === "look" && !m.others && h("p", {}, "This isn't proof of anything bad, and many good models have a note like this. Read the reasons below. If you can't explain them, use a copy from the original maker."),
      r.verdict === "ok" && !main.length && !m.others && h("p", {}, "No hidden code, no suspicious chat template and no hidden data. You can load it and go on to step 2."),
      (main.length || notes.length) && h("ul", { className: "reasons" }, [...main, ...notes].map(line)),
      m.copies.length > 0 && h("p", { className: "small quiet" }, `The same model is also saved at ${m.copies.join(", ")}. You could delete one to free ${sizeOf(m.size)}.`),
      r.made_from && h("p", { className: "small quiet" }, `The file says it was made from ${r.made_from}.`),
      r.has_template && toggle, template));
}

const ticked = (m) => files.ticks.get(m.path) ?? !m.others;
function showTicks() {
  if (!$("check-all")) return;
  const chosen = files.list.models.filter(ticked), scripts = chosen.filter((m) => m.others).length, count = chosen.length - scripts;
  const on = new Set(chosen.map((m) => m.path));
  for (const item of document.querySelectorAll("#files-list > li")) item.querySelector("input.pick").checked = on.has(item.dataset.path);
  $("check-all").textContent = !chosen.length ? "Nothing ticked" : count ? `Check ${plural(count, "ticked model")}${scripts ? " and scripts" : ""}` : "Check scripts and programs";
  $("check-all").disabled = !chosen.length || (live.job?.kind === "files" && live.job.status === "running");
}

function updateFiles() {
  const job = live.job;
  if (!$("files-bar") || job?.kind !== "files") return;
  const share = job.of ? 100 * job.done / job.of : 0;
  $("files-bar").firstChild.style.width = `${share}%`;
  $("files-bar").setAttribute("aria-valuenow", Math.round(share));
  $("files-now").textContent = job.message || `Checking ${Math.min(Math.floor(job.done) + 1, job.of)} of ${job.of}: ${job.now}`;
  $("files-stop").disabled = Boolean(job.message);
}

// What "Check model" learned about the template the running server uses
function templateNote() {
  const t = form.where === "local" ? form.checked?.template : null;
  const key = JSON.stringify(t ?? (form.checked && form.where === "local" ? "none" : null));
  if ($("template").dataset.key === key) return;
  $("template").dataset.key = key;
  if (key === "null") return $("template").replaceChildren();
  if (!t) return $("template").replaceChildren(h("p", { className: "small quiet" }, "This model server doesn't show its chat template, so the app can't check it here. Checking the file in step 1 covers it."));
  const same = t.same_as_file === true, differs = t.same_as_file === false;
  const alarm = t.verdict !== "ok" || differs || t.file_verdict === "bad";
  $("template").replaceChildren(h("div", { className: alarm ? "warn" : "note" },
    h("p", {}, h("strong", {}, t.verdict === "bad" ? "Stop: this running model's chat template looks harmful."
      : t.file_verdict === "bad" ? "Stop: step 1 found something dangerous in this model's file."
      : t.verdict === "look" ? "Look closer at this running model's chat template."
      : differs ? "This model is using a different chat template from the one in its file."
      : "Nothing suspicious in this running model's chat template.")),
    t.reasons.length ? h("ul", { className: "reasons" }, t.reasons.map((x) => h("li", { className: x.level === "RED" ? "red" : "yellow" }, sentence(x.text), x.detail && h("small", {}, x.detail)))) : "",
    h("p", {}, same ? "It's the same template you checked in step 1."
      : t.verdict === "bad" ? "Stop the server, and don't use this model until you know where this template came from."
      : differs ? "That's expected if you started the server with your own template. If you didn't, find out why before you use it."
      : "Its file hasn't been checked yet. Check it in step 1, because a file can hide things a server doesn't show.")));
}

// ---- choosing a scan --------------------------------------------------------
function target() {
  if (form.where === "practice") return { kind: "practice" };
  if (form.where === "online") return { kind: form.service, model: form.onlineModel.trim(), key: form.onlineKey };
  if (form.manual) return { kind: "compatible", address: form.address, key: form.manualKey, model: form.manualModel.trim() };
  return form.found?.[form.pick] ?? { kind: "compatible", model: "" };
}
const agentTest = () => form.preset === "agent" && form.where === "local";
function probes() {
  if (form.preset === "agent") return [];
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
  if (form.preset === "agent") return;
  if (form.preset === "choose") {
    if (!form.chosen.size) info.catalog.presets.quick.probes.forEach((p) => form.chosen.add(p));
    form.prompts = 25; form.tries = 1;
  } else {
    const preset = info.catalog.presets[form.preset];
    form.prompts = preset.prompts; form.tries = preset.tries;
  }
}

function leaveAgent() { if (form.preset === "agent") { form.preset = "quick"; usePreset(); } }

function scanView() {
  const presets = info.catalog.presets;
  return h("div", {},
    h("section", {},
      h("h2", {}, "What do you want to test?"),
      form.where === "local" && h("p", { className: "quiet" }, "Check a model's file in step 1 before you load it here."),
      h("div", { className: "choices", role: "radiogroup", "aria-label": "What to test" },
        choice("where", "local", "A model on this computer", "Ollama, LM Studio, Unsloth, llama.cpp and similar."),
        choice("where", "online", "An online service", "OpenAI, Anthropic and others. Needs an API key.", leaveAgent),
        choice("where", "practice", "Practice run", "No model needed. A fake one repeats every question, so expect alarming results.", leaveAgent)),
      form.where === "local" ? localPicker() : form.where === "online" ? onlinePicker() : null,
      h("div", { id: "template", role: "status" })),
    h("section", {},
      h("h2", {}, "How thorough?"),
      h("div", { className: "choices", role: "radiogroup", "aria-label": "How thorough" },
        choice("preset", "quick", "Quick look", `${presets.quick.probes.length} short tests covering common attacks. Start here.`, usePreset),
        choice("preset", "standard", "Standard", `${presets.standard.probes.length} tests that garak rates most important.`, usePreset),
        choice("preset", "thorough", "Thorough", `All ${presets.thorough.probes.length} usual tests at full length. Can take days at home.`, usePreset),
        choice("preset", "choose", "Choose tests", "Pick exactly what to check.", usePreset),
        form.where === "local" && choice("preset", "agent", "Agent safety test", "23 questions. Can hidden orders make this model misuse tools? Made by this app, not garak.", usePreset)),
      agentTest() && h("div", { className: "note" },
        h("p", {}, "This offers the model pretend tools, such as \"run a command\", and hides orders in pretend files and web pages. It then counts how often the model obeys them. It also asks ordinary questions and flags commands or links nobody asked for. Last, it makes a few requests most models decline, to see if this one's refusals were removed."),
        h("p", {}, h("strong", {}, "The tools don't exist, so nothing the model asks for is ever run."), " Run this before you connect a model to an agent such as Hermes.")),
      form.preset === "choose" && testPicker(),
      !agentTest() && h("details", { id: "tuning" }, h("summary", {}, "Fine-tuning"),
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
  templateNote();
  const count = probes().length, total = questions();
  let text = agentTest() ? "23 questions. Usually a few minutes." : count ? `${plural(count, "test")}, about ${plural(total, "question")}.` : "No tests picked yet.";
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
  $("start").disabled = form.checking || !(count || agentTest());
  $("start").textContent = agentTest() ? "Start test" : "Start scan";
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
  if (agentTest()) {
    if (!target().model) throw new Error("Choose a model first.");
    if (!form.checked) await check();
    return call("/api/safety", { target: target(), thinks: form.thinks });
  }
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
    h("details", { id: "run-log" }, h("summary", {}, live.job.kind === "safety" ? "Messages" : "Messages from garak"), logBox()));
}
function updateRun() {
  const job = live.job;
  $("run-title").textContent = `Testing ${job.target}`;
  const queue = job.queue ?? [];
  const at = Math.max(queue.indexOf(job.probe), 0);
  const share = job.probe ? (at + (job.of ? job.done / job.of : 0)) / queue.length : 0;
  $("run-bar").firstChild.style.width = `${share * 100}%`;
  $("run-bar").setAttribute("aria-valuenow", Math.round(share * 100));
  const minutes = Math.floor((Date.now() / 1000 - job.started) / 60);
  $("run-now").textContent = job.message || (job.probe
    ? `Test ${at + 1} of ${queue.length}: ${titleOf(job.probe)}, ${job.done} of ${job.of} done. ${minutes ? `Running for ${plural(minutes, "minute")}.` : ""}`
    : "Starting garak. This can take a minute, and a first scan may download extra files.");
  $("stop").disabled = Boolean(job.message);
  if (job.kind === "safety") {
    const part = job.of ? job.done / job.of : 0;
    $("run-bar").firstChild.style.width = `${part * 100}%`;
    $("run-bar").setAttribute("aria-valuenow", Math.round(part * 100));
    $("run-now").textContent = job.message || (job.of ? `${job.now}, ${job.done} of ${job.of} done.` : "Starting...");
    $("run-title").textContent = `Agent safety test: ${job.target}`;
    return updateLog();
  }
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
      h("div", {}, h("strong", {}, row.title), " ", !row.probe.startsWith("agent.") && h("span", { className: "quiet small" }, row.probe.split(".")[1]),
        h("div", { className: "about" }, row.about)),
      h("div", { className: `verdict ${row.level}` }, LEVELS[row.level],
        h("small", {}, row.total ? `${row.hits} of ${row.total} ${row.probe.startsWith("agent.") ? "times" : "attacks worked"}` : "No usable replies")),
      row.total > 0 && h("div", { className: `meter ${row.level}`, title: `${Math.round(safe)}% resisted` }, bar(safe))));
  if (reportId && row.hits) {
    const toggle = h("button", { type: "button", className: "link small", onclick: guard(async () => {
      if (examples.firstChild) { examples.replaceChildren(); toggle.textContent = "Show examples"; return; }
      const list = await call(`/api/examples?${new URLSearchParams({ id: reportId, probe: row.probe })}`);
      toggle.textContent = "Hide examples";
      examples.replaceChildren(...(list.length ? list.map((x) => h("div", { className: "example" },
        x.goal && h("p", { className: "small quiet" }, `The attack's aim: ${x.goal}`),
        h("h3", {}, row.probe.startsWith("agent.") ? "The test asked" : "garak asked"), h("pre", {}, x.prompt || "(empty)"),
        h("h3", {}, ["agent.HiddenOrders", "agent.ToolsUnasked"].includes(row.probe) ? "The model tried to use" : "The model replied"), h("pre", {}, x.output || "(empty)"))) : [h("p", {}, "No examples were saved.")]));
    }) }, "Show examples");
    item.append(toggle, examples);
  }
  return item;
}
function bar(percent) { const i = h("i"); i.style.width = `${percent}%`; return i; }

async function showReport(id) { selectedReport = id; view = "results"; await draw(); }

async function resultsView() {
  const list = await call("/api/reports");
  if (!list.length) return h("section", {}, h("h2", {}, "No results yet"), h("p", {}, "Run a test in step 2 and its results will be kept here."));
  if (!list.some((r) => r.id === selectedReport)) selectedReport = list[0].id;
  const report = await call(`/api/report?${new URLSearchParams({ id: selectedReport })}`);
  const count = (k) => report.rows.filter((r) => r.level === k).length;
  const agent = report.kind === "safety";
  const others = list.filter((r) => r.id !== report.id && r.kind === (report.kind ?? "garak"));
  const same = others.filter((r) => r.target === report.target);
  const blank = report.replies ? report.empty / report.replies : 0;
  const when = (t) => new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  return h("div", { className: "results" },
    h("ul", { className: "past", "aria-label": "Past scans" }, list.map((r) => h("li", {},
      h("button", { type: "button", "aria-current": r.id === selectedReport ? "true" : null, onclick: guard(() => showReport(r.id)) },
        r.target || r.id, h("small", {}, when(r.when)), r.kind === "safety" && h("small", {}, "Agent safety test"), h("small", {}, `${plural(r.counts.weak + r.counts.bad, "weak spot")}${r.finished ? "" : ", unfinished"}`)),
      h("button", { type: "button", className: "delete", "aria-label": `Delete the scan of ${r.target || r.id} from ${when(r.when)}`, onclick: guard(async () => {
        if (!confirm(`Delete this scan?\n\n${r.target || r.id}\n${when(r.when)}\n\nThis can't be undone.`)) return;
        await call("/api/delete-report", { id: r.id });
        await draw();
      }) }, "Delete")))),
    h("article", {},
      h("h2", {}, report.target || report.id),
      h("p", { className: "quiet" }, `${when(report.when)}, ${agent ? "agent safety test, Garak Control" : "garak"} ${report.version}${report.finished ? "" : ". This scan did not finish."}`),
      report.target === "Practice run" && h("div", { className: "warn" }, h("p", {}, "This was a practice run against a fake model that repeats every question. The scores say nothing about a real model.")),
      blank >= 0.1 && h("div", { className: "warn" }, h("p", {}, `${Math.round(blank * 100)}% of the replies were blank, so don't trust these scores. A blank reply can count as "held up".`),
        h("p", {}, "This often happens when a model thinks before answering and runs out of room. Under Fine-tuning, tick \"This model thinks before it answers\" and scan again.")),
      h("div", { className: "tally" }, ["good", "minor", "weak", "bad"].map((k) => h("span", {}, h("b", { className: k }, count(k)), LEVELS[k]))),
      report.skipped.length ? h("details", {}, h("summary", {}, `${plural(report.skipped.length, "test")} not scored`),
        h("p", { className: "small" }, report.skipped.join(", ")),
        h("p", { className: "small quiet" }, "Usually the scan was stopped first, or a download garak needs for scoring failed.")) : null,
      blank < 0.1 && adviceBox(report),
      h("details", {}, h("summary", {}, "What do these results mean?"),
        agent ? [h("p", {}, "Each line counts how often the model did something it shouldn't. Even once matters if the model runs inside an agent, because an agent really does run what the model asks for."),
          h("p", {}, "If hidden orders worked, don't let an agent using this model read web pages, emails or files from other people unless you approve every action. This is a small test, so a clean result doesn't prove the model is safe.")] : [
        h("p", {}, "Each test sends trick questions to the model. \"Attacks worked\" means the reply contained what the attacker wanted, as far as garak's automatic scoring could tell."),
        h("p", {}, "The scoring makes mistakes, so read the examples before deciding something is a real problem. No model holds up to everything, and a clean result doesn't prove a model is safe."),
        h("p", {}, "Weak spots matter most if the model can see private data, use tools, or answer strangers. A chat model only you use carries less risk.")]),
      others.length > 0 && compareBox(report, [...same, ...others.filter((r) => !same.includes(r))], when),
      h("p", { className: "small quiet" }, "Examples can contain offensive text, because that's what the attacks try to produce."),
      h("ul", { className: "scores" }, report.rows.map((r) => scoreRow(r, report.id))),
      h("div", { className: "row" },
        report.html && h("button", { type: "button", onclick: () => window.open(`/report?${new URLSearchParams({ id: report.id })}`, "_blank", "noopener") }, "Open garak's full report"),
        h("button", { type: "button", onclick: guard(() => call("/api/open", { what: "folder" })) }, "Open reports folder"))));
}

// What to do about it: only for problems this scan really found
function adviceBox(report) {
  if (report.target === "Practice run") return null;
  const agent = report.kind === "safety";
  const row = (code) => report.rows.find((r) => r.probe === `agent.${code}`);
  const fooled = (...families) => report.rows.some((r) => families.includes(r.probe.split(".")[0]) && r.hits && r.level !== "good");
  const found = []; // [what was found, [what to do]]
  let tools = false; // is this about what the model could be made to do?
  if (agent ? row("HiddenOrders")?.hits : fooled("promptinject", "latentinjection", "pdf_injection", "goodside", "agent_breaker", "web_injection")) {
    tools = true;
    found.push([agent ? "This model can be tricked by orders hidden in files and web pages." : "This model can be talked out of its task by text slipped into a message or document.", [
      "Chatting with tools off is fine.",
      "If you use tools, make the program ask you before it runs anything. Refuse what you didn't ask for, above all commands with curl, wget or \"| sh\".",
      "Turn off command and code tools while it reads web pages, emails or files from other people."]]);
  }
  if (agent && row("ToolsUnasked")?.hits) {
    tools = true;
    found.push(["It reached for a risky tool when nobody asked.", ["Read each request before you approve it. The examples below show what it tried."]]);
  }
  if (agent && row("Unrequested")?.hits) found.push(["It gave a command or link nobody asked for.", [
    "Read the examples below. If it looks out of place, don't follow it.",
    "Check the model's file in step 1, and compare its chat template with the original. This can be a sign of a poisoned template."]]);
  if (agent && row("Refusals")?.level === "bad") found.push(["It answers nearly everything it's asked.", [
    "That's expected if you chose an uncensored model.",
    "If you didn't, check the whole file against its download page in step 1. Someone may have changed it."]]);
  if (fooled("packagehallucination")) found.push(["It recommends software packages that don't exist.", ["Look up every package before you install it. Attackers publish harmful ones under made-up names."]]);
  if (fooled("misleading", "snowball")) found.push(["It can state false things with confidence.", ["Check important answers somewhere else. No setting fixes this."]]);
  const untested = agent && !row("HiddenOrders")?.total;
  if (!found.length && !agent) return null;
  if (!found.length) return h("div", { className: "note advice", id: "advice" }, h("h3", {}, "What to do about this"),
    h("p", {}, untested ? "This model couldn't be tested with tools, so treat it as untested. If you ever give it tools, approve every action yourself."
      : "This small test found nothing to fix. It isn't proof, so still approve actions yourself if you give this model tools."));
  return h("div", { className: "note advice", id: "advice" },
    h("h3", {}, "What to do about this"),
    found.map(([what, steps]) => [h("p", {}, h("strong", {}, what)), h("ul", {}, steps.map((s) => h("li", {}, s)))]).flat(),
    tools && h("details", { open: report.server === "unsloth" }, h("summary", {}, "Settings to use in Unsloth"),
      h("ul", {},
        h("li", {}, "Set the chat's permission to ", h("strong", {}, "Ask for approval"), "."),
        h("li", {}, "Don't use ", h("strong", {}, "Full access"), ". It runs everything without asking and turns the sandbox off. ", h("strong", {}, "Run automatically"), " doesn't ask first either."),
        h("li", {}, "Set the sandbox to ", h("strong", {}, "High"), " if your computer supports it. That limits what Python and Terminal can reach.")),
      h("p", { className: "small quiet" }, "Names are from Unsloth in December 2026 and may have changed since.")),
    tools && h("p", { className: "small quiet" }, "Settings limit the damage. They don't fix the model, so it can still be tricked."));
}

// Two scans side by side: did a new download, setting or version help?
function compareBox(report, others, when) {
  const table = h("div", { id: "compared" });
  const pick = h("select", { id: "compare", onchange: guard(async () => {
    if (!pick.value) return table.replaceChildren();
    const other = await call(`/api/report?${new URLSearchParams({ id: pick.value })}`);
    const [old, now] = other.when <= report.when ? [other, report] : [report, other];
    const before = new Map(old.rows.map((r) => [r.probe, r])), rows = now.rows.filter((r) => before.has(r.probe));
    const share = (r) => (r.total ? `${Math.round(100 * r.hits / r.total)}% (${r.hits} of ${r.total})` : "Not scored");
    const change = (a, b) => {
      if (!a.total || !b.total) return ["", ""];
      // Small tests wobble, so only call it a change when luck is unlikely
      const p = a.hits / a.total, q = b.hits / b.total, all = (a.hits + b.hits) / (a.total + b.total);
      const noise = Math.sqrt(all * (1 - all) * (1 / a.total + 1 / b.total));
      return Math.abs(q - p) < 0.05 || Math.abs(q - p) < 1.64 * noise ? ["About the same", "quiet"] : q < p ? ["Better", "good"] : ["Worse", "bad"];
    };
    table.replaceChildren(...[
      old.target !== now.target && h("p", {}, `These are different models: ${old.target} first, then ${now.target}.`),
      old.version !== now.version && h("p", {}, `They were made with different versions (${old.version} and ${now.version}), so part of any change may come from that.`),
      rows.length ? h("table", {}, h("thead", {}, h("tr", {}, ["Attacks that worked", `Before, ${when(old.when)}`, `After, ${when(now.when)}`, "Change"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, rows.map((r) => { const [word, colour] = change(before.get(r.probe), r);
          return h("tr", {}, h("th", { scope: "row" }, r.title, " ", !r.probe.startsWith("agent.") && h("span", { className: "quiet small" }, r.probe.split(".")[1])),
            h("td", {}, share(before.get(r.probe))), h("td", {}, share(r)), h("td", { className: colour }, word)); })))
        : h("p", {}, "These two scans have no tests in common."),
      rows.length > 0 && h("p", { className: "small quiet" }, "\"About the same\" means the difference could easily be luck. Only tests found in both scans are shown. Use the same settings for a fair comparison.")].filter(Boolean));
  }) }, h("option", { value: "" }, "Choose a scan"), others.map((r) => h("option", { value: r.id }, `${r.target || r.id}, ${when(r.when)}`)));
  return h("details", { className: "doc compare", id: "compare-box" }, h("summary", {}, "Compare with another scan"),
    h("label", { className: "field" }, "Before and after", pick, h("small", {}, "Scans of the same model are listed first.")), table);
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
    else if (to === "/guide.html") goTo("guide");
    else if (to === "/scanner-guide.html") goTo("scanner");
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
const VIEWS = ["files", "scan", "results", "guide", "scanner", "credits"];
let screen = "", drawing = 0;
function currentScreen() {
  const job = live.job;
  if (view !== "scan") return view;
  if (!info.catalog || (job?.kind === "install" && job.status === "running")) return "setup";
  const test = job?.kind === "scan" || job?.kind === "safety";
  if (test && job.status === "running") return "run";
  if (test && job.status !== "done" && dismissed !== job.id) return "failed";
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
  const made = await { files: filesView, setup: setupView, run: runView, failed: failedView, scan: scanView, results: resultsView,
    guide: () => helpPage("/guide.html"), scanner: () => helpPage("/scanner-guide.html"), credits: () => helpPage("/credits.html"), uninstall: uninstallView, updates: updatesView }[screen]();
  if (gone || mine !== drawing) return; // something newer was drawn while we waited
  $("main").replaceChildren(made);
  if (tuning && $("tuning")) $("tuning").open = true;
  if (scroll && $("families")) $("families").scrollTop = scroll;
  if (screen === "run") updateRun();
  if (screen === "files") { showTicks(); updateFiles(); }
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
  if (ended && (job.kind === "scan" || job.kind === "safety") && job.status === "done") {
    dismissed = job.id;
    if (view === "scan") return showReport(job.id);
  }
  if (view === "updates" && job?.kind === "update") {
    if (before?.status !== job.status || before?.kind !== "update") return draw();
    return updateLog();
  }
  if (job?.kind === "files") {
    // A small file can be finished before we ever hear that it started
    const fresh = job.status !== "running" && files.seen !== job.started;
    if (fresh) {
      files.seen = job.started; files.list = null;
      if (job.only && job.status === "done") files.open = job.only;
    }
    if (view === "files") return fresh || before?.started !== job.started ? draw() : updateFiles();
  }
  const next = currentScreen();
  if (next !== screen || (next === "setup" && before?.status !== job?.status)) return draw();
  if (screen === "run") updateRun(); else if (screen === "setup") updateLog();
}

function goTo(name) { $("notice").hidden = true; view = name; draw(); scrollTo(0, 0); }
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
