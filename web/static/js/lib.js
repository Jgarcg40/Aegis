export const $ = (sel, root = document) => root.querySelector(sel);
export const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "html") n.innerHTML = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v);
  }
  // Teclado en nodos con onclick (no en celdas ni overlays).
  if (typeof attrs.onclick === "function") {
    const t = n.tagName;
    const native = t === "A" || t === "BUTTON" || t === "INPUT" || t === "SELECT" || t === "TEXTAREA" || t === "LABEL";
    const skip = t === "TD" || t === "TH" || /(^|\s)modal-bg(\s|$)/.test(n.className || "");
    if (!native && !skip) {
      if (!n.hasAttribute("tabindex")) n.setAttribute("tabindex", "0");
      if (!n.hasAttribute("role")) n.setAttribute("role", "button");
      n.addEventListener("keydown", (e) => {
        if ((e.key === "Enter" || e.key === " ") && e.target === n) { e.preventDefault(); n.click(); }
      });
    }
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    n.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return n;
};
export const esc = (s) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

// CSI del PTY: redibuja pantalla, no concatena.
export function ansiScreen(rows = 28, cols = 100) {
  let grid = Array.from({ length: rows }, () => Array(cols).fill(" "));
  let r = 0, c = 0;
  const clamp = () => { r = Math.max(0, Math.min(rows - 1, r)); c = Math.max(0, Math.min(cols - 1, c)); };
  const eraseEOL = () => { for (let x = c; x < cols; x++) grid[r][x] = " "; };
  const eraseLine = () => { for (let x = 0; x < cols; x++) grid[r][x] = " "; };
  const eraseEOS = () => { eraseEOL(); for (let y = r + 1; y < rows; y++) for (let x = 0; x < cols; x++) grid[y][x] = " "; };
  const eraseAll = () => { grid = Array.from({ length: rows }, () => Array(cols).fill(" ")); r = 0; c = 0; };
  const put = (ch) => {
    if (ch === "\n") { r++; c = 0; if (r >= rows) { grid.shift(); grid.push(Array(cols).fill(" ")); r = rows - 1; } return; }
    if (ch === "\r") { c = 0; return; }
    if (ch === "\b") { c = Math.max(0, c - 1); return; }
    if (ch === "\t") { c = Math.min(cols - 1, c + (8 - (c % 8))); return; }
    if (ch === "\x07") return;
    grid[r][c] = ch;
    c++;
    if (c >= cols) { c = 0; r++; if (r >= rows) { grid.shift(); grid.push(Array(cols).fill(" ")); r = rows - 1; } }
  };
  const csi = (params, inter, cmd) => {
    const n = (i, d) => { const v = parseInt(params[i], 10); return Number.isFinite(v) && v > 0 ? v : d; };
    if (inter === "?") return;
    if (cmd === "A") { r -= n(0, 1); clamp(); return; }
    if (cmd === "B") { r += n(0, 1); clamp(); return; }
    if (cmd === "C") { c += n(0, 1); clamp(); return; }
    if (cmd === "D") { c -= n(0, 1); clamp(); return; }
    if (cmd === "H" || cmd === "f") { r = n(0, 1) - 1; c = n(1, 1) - 1; clamp(); return; }
    if (cmd === "G") { c = n(0, 1) - 1; clamp(); return; }
    if (cmd === "J") { const m = parseInt(params[0], 10) || 0; if (m === 2 || m === 3) eraseAll(); else eraseEOS(); return; }
    if (cmd === "K") { const m = parseInt(params[0], 10) || 0; if (m === 2) eraseLine(); else eraseEOL(); return; }
    if (cmd === "m" || cmd === "h" || cmd === "l" || cmd === "n" || cmd === "s" || cmd === "u") return;
  };
  const apply = (raw) => {
    let i = 0;
    const s = String(raw);
    while (i < s.length) {
      const ch = s[i];
      if (ch === "\x1b") {
        const n1 = s[i + 1];
        if (n1 === "[") {
          i += 2;
          let inter = "";
          if (s[i] === "?") { inter = "?"; i++; }
          let p = "";
          while (i < s.length && /[0-9;]/.test(s[i])) p += s[i++];
          const cmd = s[i++] || "";
          csi(p.split(";"), inter, cmd);
          continue;
        }
        if (n1 === "]") {
          i += 2;
          while (i < s.length && s[i] !== "\x07" && !(s[i] === "\x1b" && s[i + 1] === "\\")) i++;
          if (s[i] === "\x07") i++;
          else if (s[i] === "\x1b") i += 2;
          continue;
        }
        i += n1 ? 2 : 1;
        continue;
      }
      put(ch);
      i++;
    }
  };
  const render = () => grid.map((row) => row.join("").replace(/\s+$/, "")).join("\n").replace(/\n+$/, "");
  return { apply, render };
}

// AEGIS_WEB_TOKEN: ?token= → localStorage. Header en fetch; query en SSE (EventSource no lleva headers).
export const TOKEN = (() => {
  try {
    const q = new URL(location.href).searchParams.get("token");
    if (q) {
      localStorage.setItem("aegis_token", q);
      // Fuera de la barra de direcciones (y del historial) en cuanto se ha guardado
      const u = new URL(location.href);
      u.searchParams.delete("token");
      history.replaceState(history.state, "", u.pathname + u.search + u.hash);
      return q;
    }
    return localStorage.getItem("aegis_token") || "";
  } catch { return ""; }
})();
export const authHeaders = (h = {}) => (TOKEN ? { ...h, "X-Aegis-Token": TOKEN } : h);
export const withTok = (url) => (TOKEN ? url + (url.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(TOKEN) : url);
export const evtSource = (url) => new EventSource(withTok(url));
export function evidencePath(rel) {
  return String(rel || "").split("/").filter((p) => p !== "").map(encodeURIComponent).join("/");
}
export function evidenceUrl(runId, rel, query) {
  let url = `/api/runs/${runId}/files/${evidencePath(rel)}`;
  if (query) url += query;
  return url;
}
export function evidenceIsFile(rel) {
  const s = String(rel || "").trim().replace(/^\.\//, "");
  if (!s || s.length > 200 || /[\n\r]/.test(s)) return false;
  if (/\s=>\s/.test(s) || /\s\([^)]+\)\s/.test(s)) return false;
  if (/^(nxc|netexec|crackmapexec|cme|smbclient|curl|nmap|ldapsearch|impacket)\b/i.test(s)) return false;
  const base = s.split("/").pop() || "";
  if (s.includes(" ") && !/\.[A-Za-z0-9]{1,8}$/.test(base)) return false;
  return s.includes("/") || /\.[A-Za-z0-9]{1,8}$/.test(s);
}

// Con AEGIS_WEB_TOKEN puesto, la API responde 401 sin token: en vez de fallar en silencio (la web
// parecía rota), se pide una vez y se guarda en este navegador. El servidor nunca lo entrega.
let _pidiendoToken = false;
async function pedirToken() {
  if (_pidiendoToken) return;
  _pidiendoToken = true;
  const { openPrompt } = await import("./modals.js");
  const t = await openPrompt({
    title: "Token de Aegis",
    message: "Esta instancia pide el token de acceso (AEGIS_WEB_TOKEN). Se guarda solo en este navegador.",
    password: true, okLabel: "Entrar", cancelLabel: "Ahora no", maxlength: 512,
  });
  if (t && t.trim()) {
    try { localStorage.setItem("aegis_token", t.trim()); } catch {}
    location.reload();
    return;
  }
  // «Ahora no»: no se vuelve a preguntar hasta recargar (si no, el refresco lo reabre cada 5 s)
  toast("Sin token la web no puede leer datos. Recarga la página para introducirlo.", "err");
}
export async function pedir(p, init) {
  const r = await fetch(p, init);
  if (r.status === 401) pedirToken();
  return r;
}

export const _getInflight = new Map();
export const api = {
  async get(p) {
    const hit = _getInflight.get(p);
    if (hit) return hit;
    const job = (async () => {
      const r = await pedir(p, { headers: authHeaders() });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.status);
      return r.json();
    })();
    _getInflight.set(p, job);
    try { return await job; }
    finally { if (_getInflight.get(p) === job) _getInflight.delete(p); }
  },
  async getText(p) { const r = await pedir(p, { headers: authHeaders() }); if (!r.ok) throw new Error(r.status); return r.text(); },
  async post(p, body, opts = {}) {
    const r = await pedir(p, { method: "POST", headers: authHeaders({ "Content-Type": "application/json" }), body: JSON.stringify(body || {}), signal: opts.signal });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.status);
    return j;
  },
  async upload(p, file, name) {
    const r = await pedir(p, { method: "POST", headers: authHeaders({ "X-Aegis-Name": encodeURIComponent(name || file.name) }), body: file });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.status);
    return j;
  },
  async del(p, body) {
    const headers = body ? authHeaders({ "Content-Type": "application/json" }) : authHeaders();
    const r = await pedir(p, { method: "DELETE", headers, body: body ? JSON.stringify(body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.status);
    return j;
  },
  async patch(p, body) { const r = await pedir(p, { method: "PATCH", headers: authHeaders({ "Content-Type": "application/json" }), body: JSON.stringify(body || {}) }); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.status); return j; },
};

export const ICON = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.2-2.8 7.7-7 9-4.2-1.3-7-4.8-7-9V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>',
  play: '<svg viewBox="0 0 24 24" class="ic"><path d="M7 5l12 7-12 7z"/></svg>',
  pause: '<svg viewBox="0 0 24 24" class="ic"><path d="M8 5v14M16 5v14"/></svg>',
  stop: '<svg viewBox="0 0 24 24" class="ic"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>',
  doc: '<svg viewBox="0 0 24 24" class="ic"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/></svg>',
  download: '<svg viewBox="0 0 24 24" class="ic"><path d="M12 4v11M7 11l5 5 5-5M5 20h14"/></svg>',
  copy: '<svg viewBox="0 0 24 24" class="ic"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5h10"/></svg>',
  check: '<svg viewBox="0 0 24 24" class="ic"><path d="M5 13l4 4L19 7"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" class="ic"><path d="M20 11a8 8 0 1 0-2 5"/><path d="M20 5v6h-6"/></svg>',
  plus: '<svg viewBox="0 0 24 24" class="ic"><path d="M12 5v14M5 12h14"/></svg>',
  trash: '<svg viewBox="0 0 24 24" class="ic"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg>',
  edit: '<svg viewBox="0 0 24 24" class="ic"><path d="M4 20h4l10-10-4-4L4 16v4z"/><path d="M13 7l4 4"/></svg>',
  terminal: '<svg viewBox="0 0 24 24" class="fic"><path d="M4 5h16v14H4z"/><path d="M8 10l3 2-3 2M13 14h4"/></svg>',
  code: '<svg viewBox="0 0 24 24" class="fic"><path d="M9 8l-4 4 4 4M15 8l4 4-4 4"/></svg>',
  file: '<svg viewBox="0 0 24 24" class="fic"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/></svg>',
  flag: '<svg viewBox="0 0 24 24" class="fic"><path d="M5 21V4M5 4h11l-2 4 2 4H5"/></svg>',
  net: '<svg viewBox="0 0 24 24" class="ic"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></svg>',
};
export const heroShield = '<svg viewBox="0 0 24 24"><defs><linearGradient id="ashield" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#e59a3f"/><stop offset="1" stop-color="#b4d15f"/></linearGradient></defs><path d="M12 2l7 3v6c0 4.5-3 8.3-7 9-4-.7-7-4.5-7-9V5l7-3z" fill="none" stroke="url(#ashield)" stroke-width="1.4"/><path d="M9 12l2 2 4-4" fill="none" stroke="url(#ashield)" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>';

export const state = { view: "operar", catalog: null, catalogTs: 0, doctor: null, liveId: null, runs: null, runsTs: 0, queue: [], operarFace: "", liveWatch: null, es: {}, tabCleanup: null, viewRun: null, followLive: false, launchAt: 0, expectQid: "", launchError: null };
export const VIEW_TITLES = { operar: "Operar", lanzar: "Lanzar engagement", historial: "Historial", cuentas: "Modelos" };
export const KPI_HELP = {
  tiempo: "Tiempo en marcha del agente. No cuenta pausas ni el cierre (revisión, corrección e informe).",
  tokens: "Tokens de entrada + salida consumidos por el modelo.",
  hyps: "Hipótesis del cuaderno: vivas / total.",
  findings: "Hallazgos: P=demostrados, S=sospechados.",
  cmds: "Comandos que ha ejecutado el agente.",
  conscience: "Auditor interno: revisa cada turno y decide SIGUE / AVISA / SALVAGUARDA.",
  cuentas: "Cuentas identificadas (login, SSH…).",
  flags: "Flags capturadas frente al contrato CTF.",
  sev: "Reparto de hallazgos por severidad (C/H/M/L/I).",
};

export const runTitle = (r) => String((r && r.title) || "").trim() || (r && r.run_id) || "";
export function runTargetValues(r) {
  return ((r && r.targets) || []).map((t) => String((t && t.value) || "").trim()).filter(Boolean);
}
export function cardTitle(r) {
  let title = String((r && r.title) || "").trim();
  for (const t of runTargetValues(r)) {
    const esc = t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    title = title.replace(new RegExp(`(?:^|[\\s,;|/]+)${esc}(?=$|[\\s,;|/])`, "gi"), " ");
  }
  title = title.replace(/\s+/g, " ").trim();
  return title;
}
// Host:puerto si se conoce; si no, solo el host (como target_str en internal/targets.py)
export function targetStr(t) {
  if (!t || typeof t !== "object") return "";
  const raw = String(t.raw || "").trim();
  if (raw) return raw;
  const v = String(t.value || "").trim();
  return v && t.port ? `${v}:${t.port}` : v;
}
export function cardTarget(r) {
  return ((r && r.targets) || []).map(targetStr).filter(Boolean).join(", ");
}

// Interruptores (.toggle) y tarjetas de elección (.seg-card) son divs con clic: se les da rol,
// foco y teclado (Espacio o Intro), y su aria-checked sigue a la clase on/active
export function accesibles(root) {
  const marcar = (n, cls) => n.setAttribute("aria-checked", n.classList.contains(cls) ? "true" : "false");
  const pares = [[".toggle", "switch", "on"], [".seg-card", "radio", "active"]];
  for (const [sel, rol, cls] of pares) {
    root.querySelectorAll(sel).forEach((n) => {
      if (n.dataset.accesible) return;
      n.dataset.accesible = "1";
      const conTeclado = n.getAttribute("role") === "button";   // el() ya le puso Intro y Espacio
      n.setAttribute("role", rol);
      n.tabIndex = 0;
      const nombre = n.querySelector(".tg-label, .sc-name");
      if (nombre) n.setAttribute("aria-label", nombre.textContent.trim());
      marcar(n, cls);
      new MutationObserver(() => {
        marcar(n, cls);
        n.setAttribute("aria-disabled", n.classList.contains("locked") ? "true" : "false");
      }).observe(n, { attributes: true, attributeFilter: ["class"] });
      if (!conTeclado) n.addEventListener("keydown", (e) => {
        if (e.target !== n || (e.key !== " " && e.key !== "Enter")) return;
        e.preventDefault();
        n.click();
      });
    });
  }
  root.querySelectorAll(".segmented").forEach((g) => g.setAttribute("role", "radiogroup"));
}

export function toast(msg, kind = "") {
  const t = el("div", { class: "toast " + kind }, msg);
  $("#toast-root").appendChild(t);
  setTimeout(() => { t.style.opacity = "0"; t.style.transform = "translateX(20px)"; setTimeout(() => t.remove(), 300); }, 3200);
}

export async function copyToClipboard(text, okMsg = "Copiado") {
  const raw = String(text ?? "");
  if (!raw.trim()) return false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(raw);
    } else {
      const ta = el("textarea", { style: "position:fixed;left:-9999px;top:0" });
      ta.value = raw;
      document.body.appendChild(ta);
      ta.select();
      const copied = document.execCommand("copy");
      ta.remove();
      if (!copied) throw new Error("copy failed");
    }
    if (okMsg) toast(okMsg, "ok");
    return true;
  } catch {
    toast("No se pudo copiar", "err");
    return false;
  }
}

export function copyBtn(textOrFn, opts = {}) {
  const label = opts.label ?? "";
  const ok = opts.ok ?? "Copiado";
  const title = opts.title || (label ? label : "Copiar");
  const extraClass = opts.className ? " " + opts.className : "";
  const iconOnly = !label;
  const cls = "copy-btn" + (iconOnly ? " icon-only" : "") + extraClass;
  const btn = el("button", {
    type: "button",
    class: cls,
    title,
    "aria-label": title,
  });
  const setIdle = () => {
    btn.classList.remove("copied");
    btn.innerHTML = ICON.copy + (label ? `<span>${esc(label)}</span>` : "");
  };
  setIdle();
  let timer = null;
  btn.addEventListener("click", async (e) => {
    e.stopPropagation();
    const raw = typeof textOrFn === "function" ? await textOrFn() : textOrFn;
    if (!raw || !String(raw).trim()) return;
    const done = await copyToClipboard(raw, ok);
    if (!done) return;
    btn.classList.add("copied");
    btn.innerHTML = ICON.check + (label ? "<span>Copiado</span>" : "");
    if (timer) clearTimeout(timer);
    timer = setTimeout(setIdle, 1600);
  });
  return btn;
}

export function closeStreams() {
  if (state.tabCleanup) { try { state.tabCleanup(); } catch {} state.tabCleanup = null; }
  for (const k of Object.keys(state.es)) { try { state.es[k].close(); } catch {} delete state.es[k]; }
}

// Modo de sesión de un harness tal como lo da su CLI, en español.
const AUTH_MODE_ES = {
  "subscription": "suscripción", "claude.ai": "suscripción", "claudeai": "suscripción", "oauth": "suscripción",
  "oauth_token": "suscripción", "chatgpt": "suscripción", "api-key": "clave de API", "api_key": "clave de API",
  "apikey": "clave de API", "expired": "caducado", "none": "sin sesión",
};
export function authModeLabel(mode, fallback = "suscripción") {
  const m = String(mode || "").trim();
  return m ? (AUTH_MODE_ES[m.toLowerCase()] || m) : fallback;
}
export function fmtDur(s) { s = Math.max(0, Number(s || 0)); const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = Math.floor(s % 60); return (h ? `${h}h ` : "") + `${m}m ${String(sec).padStart(2,"0")}s`; }
export function fmtDurShort(s) {
  s = Math.max(0, Number(s || 0));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  if (h && m) return `${h}h ${m}m`;
  if (h) return `${h}h`;
  return `${m}m`;
}
// Transcurrido / máximo (si hay timeout): "12m 03s / 30m 00s". Sin máximo, solo el transcurrido.
export function fmtDurMax(s, max) { const t = fmtDur(s); const m = Number(max || 0); return m > 0 ? t + " / " + fmtDur(m) : t; }
export function fmtBytes(n) { n = Number(n || 0); if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024).toFixed(1) + " KB"; return (n / 1048576).toFixed(1) + " MB"; }
export function fmtTs(ts) {
  if (ts == null || ts === "") return "";
  try {
    let d;
    if (typeof ts === "number" || (typeof ts === "string" && /^\d+(\.\d+)?$/.test(String(ts).trim()))) {
      const n = Number(ts);
      d = new Date(n < 1e12 ? n * 1000 : n);
    } else {
      d = new Date(String(ts).replace(/(\.\d{3})\d+Z$/, "$1Z"));
    }
    if (isNaN(d.getTime())) return "";
    return d.toLocaleTimeString("es-ES", { hour12: false });
  } catch { return ""; }
}
export function num(n) {
  const x = Math.round(Number(n || 0));
  return x.toLocaleString("es-ES").replace(/\./g, "\u202f");
}
export function toolArgs(args) {
  if (args == null || args === "" || args === "{}" || args === "[]") return "—";
  if (typeof args === "object") {
    const d = args.command || args.cmd || args.filePath || args.path || args.pattern || args.url || args.query || "";
    if (d) return String(d);
    const keys = Object.keys(args);
    if (!keys.length) return "—";
    try { const s = JSON.stringify(args); return s.length > 280 ? s.slice(0, 280) + "…" : s; } catch { return "—"; }
  }
  const s = String(args);
  return (!s || s === "{}" || s === "[]") ? "—" : (s.length > 280 ? s.slice(0, 280) + "…" : s);
}
