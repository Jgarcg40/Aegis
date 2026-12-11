import { $, ICON, VIEW_TITLES, api, authModeLabel, cardTarget, cardTitle, closeStreams, el, heroShield, state, toast } from "./lib.js";
import { ctfChip, fmtRunWhen, paintLiveChip, sshBit, sshChip, statusBadge } from "./runinfo.js";
import { loadingBox, renderRunDetail } from "./rundetail.js";
import { precargarConsola } from "./console.js";
import { renderLanzar } from "./lanzar.js";
import { openReport, openRun, renderHistorial } from "./historial.js";
import { renderCuentas } from "./cuentas.js";
import { codeBox } from "./modals.js";

export function navActive(view) {
  for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("active", b.dataset.view === view);
}
export function paintTopbar() {
  const host = $("#page-title");
  if (!host) return;
  host.replaceChildren();
  if (state.view === "operar" && state.viewRun) {
    const backView = state._runBack === "historial" ? "historial" : "operar";
    const backLabel = backView === "historial" ? "Historial" : "Operar";
    host.appendChild(el("button", { class: "crumb-link", onclick: () => setView(backView) }, backLabel));
    host.appendChild(el("span", { class: "crumb-sep" }, "/"));
    host.appendChild(el("span", { class: "crumb-cur", id: "crumb-run" }, state._runLabel || "Run"));
  } else {
    host.appendChild(document.createTextNode(VIEW_TITLES[state.view] || state.view));
  }
}
export function setView(v, opts) {
  opts = opts || {};
  if (!opts.fromRoute) { const h = "#/" + v; if (location.hash !== h) history.pushState(null, "", h); }
  state.view = v;
  state.viewRun = null;
  state.routeTab = null;
  navActive(v);
  paintTopbar();
  closeStreams();
  render();
}
export function parseHash() {
  const parts = (location.hash || "").replace(/^#\/?/, "").split("/").filter(Boolean);
  if (!parts.length) return { view: "operar" };
  if (parts[0] === "run" && parts[1]) {
    // El id va luego en rutas de la API: solo el formato de un id de run (nada de «../»)
    let id = "";
    try { id = decodeURIComponent(parts[1]); } catch { id = ""; }
    if (/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id) && !id.includes("..")) return { view: "operar", runId: id, tab: parts[2] || null };
    return { view: "historial" };
  }
  if (parts[0] === "modelos") return { view: "cuentas" };
  if (["operar", "lanzar", "historial", "cuentas"].includes(parts[0])) return { view: parts[0] };
  return { view: "operar" };
}
export function applyRoute() {
  const r = parseHash();
  if (r.runId) openRun(r.runId, { tab: r.tab, fromRoute: true });
  else setView(r.view, { fromRoute: true });
}
window.addEventListener("popstate", applyRoute);
for (const b of document.querySelectorAll("#nav button")) b.addEventListener("click", () => setView(b.dataset.view));

export async function render() {
  const gen = (state.renderGen = (state.renderGen || 0) + 1);
  const view = $("#view");
  const nueva = state.viewRun ? "run" : state.view;
  if (view.dataset.view !== nueva) view.scrollTop = 0;   // otra vista: se empieza por arriba
  view.dataset.view = nueva;
  try {
    if (state.view === "operar") await renderOperar(view, gen);
    else if (state.view === "lanzar") await renderLanzar(view, gen);
    else if (state.view === "historial") await renderHistorial(view, gen);
    else if (state.view === "cuentas") await renderCuentas(view, gen);
  } catch (e) {
    if (state.renderGen !== gen) return;
    view.innerHTML = "";
    view.appendChild(el("div", { class: "empty" }, el("div", { class: "em-title" }, "Error"), e.message));
  }
  if (state.renderGen === gen) vigilarTitulo(view);
}

// Mantiene siempre visible el título de sección en #topbar (consistencia en Operar, Lanzar, Historial y Modelos)
function vigilarTitulo() {
  const bar = $("#topbar");
  if (bar) bar.classList.remove("titulo-oculto");
}

export function dropCatalog() { state.catalog = null; state.catalogTs = 0; }

export const HARNESS_CHOICES = [
  { id: "opencode", label: "OpenCode — Grok, ChatGPT, gateway, local" },
  { id: "codex", label: "Codex CLI — tu login de ChatGPT" },
  { id: "claude", label: "Claude Code — tu login de Claude.ai" },
  { id: "cursor", label: "Cursor Agent — modelos de tu cuenta Cursor" },
];

export function harnessReady(cat, h) {
  const hs = ((cat && cat.harnesses) || {})[h] || {};
  if (h === "opencode") return !!(cat && (cat.opencode || hs.available || hs.binary));
  return !!(hs.available || hs.binary);
}
export function dropRuns() { state.runsTs = 0; }
export function runsFresh() { return Array.isArray(state.runs) && Date.now() - (state.runsTs || 0) < 4000; }
export function catalogFresh() { return state.catalog && Date.now() - (state.catalogTs || 0) < 20000; }
export function rememberRuns(runs) {
  if (!Array.isArray(runs)) return state.runs || [];
  state.runs = runs;
  state.runsTs = Date.now();
  return state.runs;
}
export async function loadRuns() {
  if (runsFresh()) return state.runs;
  try {
    return rememberRuns(await api.get("/api/runs"));
  } catch {
    return state.runs || [];
  }
}
export function queueIsStarting(it) {
  if (!it || (it.state !== "launching" && it.state !== "running")) return false;
  if (!it.run_id) return true;
  const r = (state.runs || []).find((x) => x.run_id === it.run_id);
  if (r && (r.status === "ended" || !r.live)) return false;
  return true;
}
export function operarFace() {
  if (state.viewRun) return "run:" + state.viewRun;
  if (state.followLive && !state.liveId) return "launching";
  if (state.liveId) return "live:" + state.liveId;
  if (state.launchError) return "failed:" + (state.launchError.qid || "");
  if ((state.queue || []).some(queueIsStarting)) return "launching";
  return "idle";
}
export function syncOperarFromHeader() {
  if (state.view !== "operar") return;
  if (state.viewRun) return;
  const face = operarFace();
  if (face === state.operarFace) return;
  closeStreams();
  render();
}
export function listedLive(runs) {
  return (runs || []).find((r) => r.live && r.status !== "ended") || null;
}
export function isFreshLaunch(r) {
  if (!r || r.status === "ended") return false;
  if (state.expectQid) {
    const it = (state.queue || []).find((x) => x.qid === state.expectQid);
    if (it && it.run_id) return r.run_id === it.run_id;
    if (it) return false;
  }
  if (!state.followLive || !state.launchAt) return !!r.live;
  const t = Date.parse(r.started_at || "");
  return Number.isFinite(t) && t >= state.launchAt - 15000;
}
export function launchTarget(runs) {
  if (state.expectQid) {
    const it = (state.queue || []).find((x) => x.qid === state.expectQid);
    if (it && it.run_id) {
      const hit = (runs || []).find((x) => x.run_id === it.run_id && x.status !== "ended");
      if (hit) return hit;
    }
    if (it && !it.run_id) return null;
  }
  return (runs || []).find((r) => r.live && isFreshLaunch(r)) || null;
}
export function stopLiveWatch() {
  if (!state.liveWatch) return;
  clearInterval(state.liveWatch);
  state.liveWatch = null;
}
export function rememberLaunch(item) {
  state.followLive = true;
  state.launchAt = Date.now();
  state.expectQid = (item && item.qid) || "";
  state.launchError = null;
  state.viewRun = null;
  if (item && item.qid && !(state.queue || []).some((x) => x.qid === item.qid)) {
    state.queue = (state.queue || []).concat([item]);
  }
}
export function watchUntilLive() {
  stopLiveWatch();
  const started = Date.now();
  const tick = async () => {
    dropRuns();
    await refreshHeader({ force: true });
    let live = launchTarget(state.runs || []);
    if (!live) {
      const listed = listedLive(state.runs || []);
      const waiting = !!(state.expectQid && (state.queue || []).some((x) => x.qid === state.expectQid && !x.run_id));
      const t = listed ? Date.parse(listed.started_at || "") : NaN;
      const fresh = Number.isFinite(t) && state.launchAt && t >= state.launchAt - 15000;
      if (listed && fresh && (!waiting || Date.now() - started > 4000)) live = listed;
    }
    if (live) {
      state.liveId = live.run_id;
      stopLiveWatch();
      state.followLive = false;
      state.launchAt = 0;
      state.expectQid = "";
      if (state.view === "operar" && !state.viewRun) {
        closeStreams();
        render();
      }
      return;
    }
    const failed = state.expectQid && (state.queue || []).find((x) => x.qid === state.expectQid && x.state === "failed");
    if (failed) {
      failLaunch(failed);
      return;
    }
    if (Date.now() - started > 200000) {
      failLaunch({ qid: state.expectQid, error: "Han pasado más de 3 minutos y el run no ha arrancado ni ha dejado un error. Mira el Historial o data/web/launch-*.log en el host." });
    }
  };
  tick();
  state.liveWatch = setInterval(tick, 750);
}
export function failLaunch(item) {
  stopLiveWatch();
  state.followLive = false;
  state.launchAt = 0;
  state.expectQid = "";
  state.launchError = item;
  const first = String(item.error || "").split("\n").find((l) => l.trim()) || "error desconocido";
  toast("No se pudo lanzar: " + first, "err");
  if (state.view === "operar" && !state.viewRun) {
    closeStreams();
    render();
  }
}
export async function loadCatalog(force) {
  if (!force && catalogFresh()) return state.catalog;
  const cat = await api.get("/api/models");
  state.catalog = cat;
  state.catalogTs = Date.now();
  return cat;
}

export let _headerInflight = null;
export let _headerSeq = 0;
export async function refreshHeader(opts) {
  const forceDoctor = !!(opts && opts.refreshDoctor);
  const force = !!(opts && opts.force);
  if (_headerInflight && !forceDoctor && !force) return _headerInflight;
  const job = _refreshHeader(opts || {});
  _headerInflight = job;
  try {
    const result = await job;
    if (_headerInflight && _headerInflight !== job) return await _headerInflight;
    return result;
  } finally {
    if (_headerInflight === job) _headerInflight = null;
  }
}
export async function _refreshHeader(opts) {
  const seq = ++_headerSeq;
  const forceDoctor = !!(opts && opts.refreshDoctor);
  const doctorUrl = forceDoctor ? "/api/doctor?refresh=1" : "/api/doctor";
  const [doctor, runs, q] = await Promise.all([
    api.get(doctorUrl).catch(() => state.doctor),
    api.get("/api/runs").catch(() => undefined),
    api.get("/api/queue").catch(() => undefined),
  ]);
  if (seq !== _headerSeq) return;
  if (doctor) state.doctor = doctor;
  if (Array.isArray(runs)) rememberRuns(runs);
  if (Array.isArray(q)) state.queue = q;
  const listedRuns = Array.isArray(runs) ? runs : (state.runs || []);
  const followed = state.followLive ? launchTarget(listedRuns) : null;
  const listed = listedLive(listedRuns);
  if (followed) state.liveId = followed.run_id;
  else if (!state.followLive) state.liveId = listed ? listed.run_id : null;
  const live = followed || listed;

  const d = state.doctor || {};
  const mini = $("#doctor-mini");
  mini.innerHTML = "";
  // Texto + punto: el estado no va solo en color.
  const line = (ok, label, extra, title) => {
    const st = extra || (ok ? "ok" : "no");
    return el("div", { class: "dline", title: title || "" },
      el("span", { class: "dot " + (ok ? "ok" : "bad"), "aria-hidden": "true" }),
      el("span", { class: "dname" }, label),
      el("span", { class: "dstate " + (ok ? "ok" : "bad") }, st),
    );
  };
  const cx = d.codex || {};
  const cl = d.claude || {};
  const cu = d.cursor || {};
  mini.appendChild(line(d.image_ok, "Imagen sandbox", d.image_ok ? "lista" : "falta", `Imagen '${d.image || "aegis-runner:latest"}' construida con Docker (make image): SO + herramientas del agente. Si está lista, Docker está activo.`));
  mini.appendChild(line(!!d.opencode, "OpenCode", d.opencode ? "listo" : "falta", "Binario de OpenCode en el host (el harness/cerebro que corre en el sandbox)."));
  mini.appendChild(line(!!cx.logged_in, "Codex", cx.logged_in ? authModeLabel(cx.auth_mode) : (cx.binary ? "sin sesión" : "ausente"), "Codex CLI en el host (harness). Inicia sesión con ChatGPT en Modelos. Ausente = no hay binario; instálalo y refresca Modelos."));
  mini.appendChild(line(!!cl.logged_in, "Claude Code", cl.logged_in ? authModeLabel(cl.auth_mode) : (cl.expired ? "caducado" : (cl.binary ? "sin sesión" : "ausente")), "Claude Code nativo en el host (harness). Inicia sesión en Modelos o con claude auth login. Caducado = hay que iniciar sesión otra vez."));
  mini.appendChild(line(!!cu.logged_in, "Cursor", cu.logged_in ? "suscripción" : (cu.binary ? "sin sesión" : "ausente"), "Cursor Agent en el host. Inicia sesión con la suscripción en Modelos (agent login)."));
  const readyCount = [d.image_ok, d.opencode, cx.logged_in, cl.logged_in, cu.logged_in].filter(Boolean).length;
  const sum = $("#doctor-sum");
  if (sum) {
    sum.textContent = `${readyCount}/5 listos`;
    sum.className = "doctor-sum " + (readyCount === 5 ? "ok" : "warn");
  }

  const warn = $("#warnings");
  warn.innerHTML = "";
  if (d && d.docker_ok && !d.image_ok) warn.appendChild(el("div", { class: "warnbadge" }, "Falta imagen (make image)"));

  paintLiveChip(live);

  renderQueueWidget(Array.isArray(q) ? q : (state.queue || []));
  if (!(opts && opts.skipSync)) syncOperarFromHeader();
}

function closeQueuePopover() {
  if (!state.queueOpen) return;
  state.queueOpen = false;
  const w = $("#queue-widget");
  if (w) {
    w.classList.remove("open");
    const head = w.querySelector(".qw-head");
    if (head) head.setAttribute("aria-expanded", "false");
  }
}
document.addEventListener("click", (e) => {
  if (!state.queueOpen) return;
  const w = $("#queue-widget");
  if (w && w.contains(e.target)) return;
  closeQueuePopover();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && state.queueOpen) {
    closeQueuePopover();
    const head = $("#queue-widget .qw-head");
    if (head) head.focus();
  }
});

let _queueSig = "";
export function renderQueueWidget(q) {
  const w = $("#queue-widget");
  if (!w) return;
  // Cola = waiting. El run vivo no entra.
  const waiting = (q || []).filter((it) => (it.state === "queued" || it.state === "launching") && !(state.liveId && it.run_id === state.liveId));
  if (!waiting.length) state.queueOpen = false;
  const open = Boolean(waiting.length && state.queueOpen);
  const sig = JSON.stringify(waiting.map((it) => [it.qid, it.state, it.title, it.target, it.harness, it.mode, it.model, it.backup_model, it.ctf, it.ssh_host, it.ssh_user]));
  if (sig === _queueSig && w.firstChild) {
    w.classList.toggle("open", open);
    const h = w.querySelector(".qw-head");
    if (h) h.setAttribute("aria-expanded", open ? "true" : "false");
    return;
  }
  _queueSig = sig;
  const active = document.activeElement;
  const focusKind = active && w.contains(active)
    ? (active.classList.contains("qw-head") ? "head" : (active.dataset && active.dataset.qid ? "qid:" + active.dataset.qid : ""))
    : "";
  w.innerHTML = "";
  w.className = "queue-widget" + (waiting.length ? "" : " qw-idle") + (open ? " open" : "");
  const head = el("button", {
    type: "button",
    class: "qw-head",
    "aria-expanded": open ? "true" : "false",
    "aria-controls": "qw-list",
    "aria-disabled": waiting.length ? null : "true",
    title: "Runs en cola",
    onclick: () => {
      if (!waiting.length) return;
      state.queueOpen = !state.queueOpen;
      w.classList.toggle("open", state.queueOpen);
      head.setAttribute("aria-expanded", state.queueOpen ? "true" : "false");
    },
  },
    el("span", { class: "qw-title" }, "Cola"),
    el("span", { class: "qw-count" + (waiting.length ? " hot" : "") }, String(waiting.length)),
  );
  w.appendChild(head);
  if (!waiting.length) {
    if (focusKind) head.focus({ preventScroll: true });
    return;
  }
  const list = el("div", { class: "qw-list", id: "qw-list", role: "list" });
  for (const it of waiting) {
    list.appendChild(el("div", { class: "qw-item", role: "listitem" },
      el("div", { class: "qi-main" },
        el("div", { class: "qi-t" }, it.title || it.target),
        el("div", { class: "qi-sub" }, `${it.ctf ? "CTF · " : ""}${it.title ? it.target + " · " : ""}${it.harness || "opencode"} · ${it.mode} · ${(it.model || "").split("/").pop()}${it.backup_model ? ` → respaldo ${(it.backup_model || "").split("/").pop()}` : ""}${sshBit(it)}`),
      ),
      el("button", {
        type: "button",
        class: "qi-x",
        "data-qid": String(it.qid || ""),
        title: "Quitar de la cola",
        "aria-label": "Quitar de la cola",
        onclick: async (e) => {
          e.stopPropagation();
          try { await api.del(`/api/queue/${it.qid}`); refreshHeader(); }
          catch (err) { toast(err.message || "No se pudo quitar", "err"); }
        },
      }, "\u00d7"),
    ));
  }
  w.appendChild(list);
  if (focusKind === "head") head.focus({ preventScroll: true });
  else if (focusKind.startsWith("qid:")) {
    const qid = focusKind.slice(4);
    const same = [...w.querySelectorAll(".qi-x")].find((b) => b.dataset.qid === qid);
    (same || head).focus({ preventScroll: true });
  }
}

export async function renderOperar(view, gen) {
  const had = runsFresh();
  if (!had) { view.innerHTML = ""; view.appendChild(loadingBox()); }
  const runs = await loadRuns();
  if (gen && state.renderGen !== gen) return;
  let target;
  const wantId = state.followLive ? "" : (state.viewRun || state.liveId);
  if (state.followLive) {
    target = launchTarget(runs);
  } else {
    target = wantId ? runs.find((r) => r.run_id === wantId) : runs.find((r) => r.live && r.status !== "ended");
    if (target && !state.viewRun && target.status === "ended" && !target.live) {
      target = runs.find((r) => r.live && r.status !== "ended") || null;
    }
  }
  let detalle = null;   // si ya se pidió el detalle, no se vuelve a pedir
  if (wantId && !target) {
    target = detalle = await api.get(`/api/runs/${wantId}`).catch(() => null);
    if (gen && state.renderGen !== gen) return;
  }
  if (target) {
    const rid = target.run_id;
    const consolaVacia = !((state.consoleCache || {})[rid] || {}).items?.length;
    if ((state.routeTab || "consola") === "consola" && consolaVacia) precargarConsola(rid);
    if (state.operarFace !== "run:" + rid && state.operarFace !== "live:" + rid) {
      view.innerHTML = "";
      view.appendChild(loadingBox("cargando run\u2026"));
    }
    let detailOk = Boolean(detalle);
    const detail = detalle || await api.get(`/api/runs/${rid}`).then((d) => { detailOk = true; return d; }).catch(() => target);
    if (gen && state.renderGen !== gen) return;
    state.operarFace = state.viewRun ? "run:" + target.run_id : "live:" + target.run_id;
    view.innerHTML = "";
    renderRunDetail(view, detail);
    if (!detailOk && detail && detail.live) {
      setTimeout(() => {
        if (state.view === "operar" && (!state.viewRun || state.viewRun === rid)) renderOperar(view);
      }, 3000);
    }
    return;
  }
  state.operarFace = operarFace();
  view.innerHTML = "";
  if (state.operarFace === "launching") {
    renderOperarLaunching(view);
    return;
  }
  if (state.operarFace.startsWith("failed:")) {
    renderOperarLaunchFailed(view, state.launchError || {});
    return;
  }
  renderOperarIdle(view, runs);
}

export function renderOperarLaunching(view) {
  view.appendChild(el("div", { class: "hero" },
    el("div", { class: "hero-shield", html: heroShield }),
    el("h1", {}, "Arrancando el sandbox…"),
    el("p", {}, "El engagement ya está en marcha. En unos segundos verás la consola aquí, sin recargar."),
    el("div", { class: "wait-bar narrow" }, el("div", { class: "wait-bar-fill" })),
  ));
}

export function renderOperarLaunchFailed(view, item) {
  const dismiss = () => { state.launchError = null; render(); };
  const what = item.title || item.target || "";
  view.appendChild(el("div", { class: "hero launch-fail" },
    el("div", { class: "hero-shield", html: heroShield }),
    el("h1", {}, "No se pudo lanzar"),
    el("p", {}, what ? `El run de ${what} no llegó a arrancar. Esto es lo que dijo:` : "El run no llegó a arrancar. Esto es lo que dijo:"),
    codeBox(String(item.error || "sin detalle"), { label: "Detalle del error", wrap: true, tone: "crit", className: "launch-err" }),
    el("div", { class: "hero-actions" },
      el("button", { type: "button", class: "btn icon", html: ICON.play + "<span>Volver a Lanzar</span>", onclick: () => { state.launchError = null; setView("lanzar"); } }),
      item.run_id ? el("button", { type: "button", class: "btn ghost", onclick: () => { state.launchError = null; openRun(item.run_id); } }, "Ver el run") : null,
      el("button", { type: "button", class: "btn ghost", onclick: dismiss }, "Cerrar"),
    ),
  ));
}

export function renderOperarIdle(view, runs) {
  const hero = el("div", { class: "hero" },
    el("div", { class: "hero-shield", html: heroShield }),
    el("h1", {}, "Sin engagement activo"),
    el("p", {}, "No hay ningún run en marcha. Lanza un engagement autorizado para desplegar el sandbox y el agente. Aquí verás la consola en vivo, los comandos, la red y las evidencias."),
    el("div", { class: "hero-actions" },
      el("button", { type: "button", class: "btn icon", html: ICON.play + "<span>Lanzar engagement</span>", onclick: () => setView("lanzar") }),
      el("button", { type: "button", class: "btn ghost", onclick: () => setView("historial") }, "Ver historial"),
    ),
  );
  view.appendChild(hero);

  view.appendChild(el("div", { class: "section-title" }, el("h2", {}, "Runs recientes")));
  if (!runs.length) { view.appendChild(el("div", { class: "empty" }, "Todavía no hay runs.")); return; }
  const grid = el("div", { class: "recent-grid" });
  for (const r of runs.slice(0, 6)) {
    const s = r._stats || {};
    const sev = s.findings_by_severity || {};
    const tgt = cardTarget(r);
    const shortMod = (r.model || "").split("/").pop();
    const shortBak = r.backup_model ? (r.backup_model || "").split("/").pop() : "";
    const card = el("div", {
      class: "run-card",
      role: "link",
      tabindex: "0",
      "aria-label": "Abrir " + cardTitle(r),
      title: r.run_id,
      onclick: () => openRun(r.run_id),
    },
      el("div", { class: "rc-top" },
        el("div", { class: "rc-name" },
          el("span", { class: "rc-title" }, cardTitle(r)),
          ctfChip(r, { compact: true }),
          sshChip(r, { compact: true }),
        ),
        statusBadge(r),
      ),
      el("div", { class: "rc-target" }, tgt || "(sin objetivo)"),
      el("div", { class: "rc-meta metaline" },
        el("span", { class: "mi" }, fmtRunWhen(r)),
        el("span", { class: "mi" }, r.harness || "opencode"),
        el("span", { class: "mi" }, r.mode || "?"),
        shortMod ? el("span", { class: "mi" }, el("span", { class: "mi-v accent" }, shortMod)) : null,
        shortBak ? el("span", { class: "mi", title: "Respaldo: " + shortBak }, "→ " + shortBak) : null,
      ),
      el("div", { class: "rc-foot" },
        el("div", { class: "sev-row" }, ...sevMini(sev)),
        el("button", { type: "button", class: "btn quiet small", onclick: (e) => { e.stopPropagation(); openReport(r.run_id); } }, "Informe"),
      ),
    );
    grid.appendChild(card);
  }
  view.appendChild(grid);
}

export function sevMini(sev) {
  const out = [];
  for (const k of ["critical", "high", "medium", "low"]) {
    if (sev[k]) out.push(el("span", { class: "sev " + k }, k[0].toUpperCase(), el("b", {}, String(sev[k]))));
  }
  if (!out.length) out.push(el("span", { class: "rc-none" }, "sin hallazgos"));
  return out;
}
