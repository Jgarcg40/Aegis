import { $, api, authHeaders, el, evtSource, fmtTs, pedir, state } from "./lib.js";

export const CONSOLE_GUTTER = { "c-agent": "agente", "c-conscience": "conciencia", "c-guard": "guarda", "c-sys": "sys", "c-find": "hallazgo", "c-err": "err", "c-cmd": "cmd", "c-out": "out" };

export function stripAnsi(s) {
  return String(s)
    .replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\r/g, "");
}

export function stripAgentMd(s) {
  let t = String(s || "");
  t = t.replace(/\*\*([^*]+)\*\*/g, "$1");
  t = t.replace(/__([^_]+)__/g, "$1");
  t = t.replace(/`([^`\n]+)`/g, "$1");
  t = t.replace(/\*\*/g, "");
  return t;
}

// Nombre corto del modelo para etiquetar cada línea del agente: quita el proveedor
// (xai/…) y el prefijo claude-. p.ej. claude-opus-4-8 → opus-4-8, xai/grok-4.6 → grok-4.6.
export function shortModel(m) {
  return String(m || "").split("/").pop().replace(/^claude-/, "");
}

export const CONSOLE_FIND_SPEECH_RE = /FLAG\{|CTF\{|HTB\{|(?:user|root|proof|local)\.txt\s*=|findings\/F-\d+/i;
export const CONSOLE_FIND_CMD_RE = /^\$\s+(?:read|write|writefile)\s+\S*(?:findings\/F-\d+|(?:user|root|proof|local)\.txt)/i;

export function consoleFindCls(cls, text) {
  if (cls === "c-guard" || cls === "c-err" || cls === "c-conscience" || cls === "c-sys") return cls;
  const t = String(text || "");
  if (cls === "c-cmd") return CONSOLE_FIND_CMD_RE.test(t) ? "c-find" : cls;
  return CONSOLE_FIND_SPEECH_RE.test(t) ? "c-find" : cls;
}

export function classifyRaw(line) {
  const t = line.trim();
  if (/^\[aegis\] — conciencia:/i.test(t) || /^(SIGUE \(|AVISA \(|SALVAGUARDA\.|CONCIENCIA \()/i.test(t)) return "c-conscience";
  if (/salvaguarda/i.test(t)) return "c-guard";
  if (/^\[(aegis|opencode|runner|sandbox)\b/i.test(t)) return "c-sys";
  if (/(^|\s)(fatal|traceback|exception|segfault|permission denied|connection refused|no route to host)\b/i.test(t) || /\berror\b/i.test(t)) return "c-err";
  return consoleFindCls("c-agent", t);
}

export const CONSOLE_CYBER_RE = /safeguards flagged|cyber-related safeguards|api_refusal_category|intentionally broad|legitimate cybersecurity|this request triggered|model_refusal|capabilities faster|trusted access for cyber|chatgpt\.com\/cyber|offensive exploitation/i;
export const CONSOLE_PROMPT_LEAK_RE = /^(STEER \(obligatorio\)|Target y avance en |Este es un laboratorio de ciberseguridad autorizado|Lab autorizado del operador|Instrucción del operador \(obligatoria\)|Sesión nueva\.( Sigue| No abras)|SALVAGUARDA\.|No abras (STATE\.md|BRIEF\.md|john)|No leas findings\/\*\.json|No reescribas RESUME\.md|Narra en castellano\. No pares|YA HAY ACCESO al objetivo|El vector de entrada YA cumplió|Empieza ahora\. No preguntes|Sigue solo RESUME\.md|Si hay hold=, es usuario y vía|No rehagas ids cubiertos|DOCUMENTA el impacto en findings)/i;
export const CONSOLE_ARGV_RE = /^\[aegis\] (claude --print --|claude print exit=|codex exec --|foothold detectado →|foothold presente →|de-escala salvaguarda →|— conciencia: salvaguarda)|--dangerously-skip-permissions|--dangerously-bypass-approvals/i;
export const CONSOLE_PROVIDER_BLOCK_RE = /^\s*(?:\S+Z\s+)?ActionRequiredError:[^\n]*(?:request blocked|usage guidelines|usage policy|less sensitive prompt)/i;
export const CONSOLE_CYBER_SHORT = "SALVAGUARDA · cyber — el modelo cortó este turno.";
export const CONSOLE_BLOCK_SHORT = "SALVAGUARDA · el proveedor bloqueó la petición.";

export function polishConsoleRow(r) {
  if (!r) return null;
  const t = String(r.text || "").trim();
  if (!t) return null;
  if (CONSOLE_PROVIDER_BLOCK_RE.test(t)) return { ...r, cls: "c-guard", text: CONSOLE_BLOCK_SHORT };
  if (CONSOLE_CYBER_RE.test(t)) return { ...r, cls: "c-guard", text: CONSOLE_CYBER_SHORT };
  if (CONSOLE_PROMPT_LEAK_RE.test(t) || CONSOLE_ARGV_RE.test(t)) return null;
  if (/salvaguarda/i.test(t) && r.cls === "c-sys") return { ...r, cls: "c-guard" };
  const find = consoleFindCls(r.cls, t);
  return find === r.cls ? r : { ...r, cls: find };
}

export function polishConsoleRows(row) {
  if (!row) return null;
  const out = [];
  for (const r of (Array.isArray(row) ? row : [row])) {
    const p = polishConsoleRow(r);
    if (!p) continue;
    const prev = out[out.length - 1];
    if (prev && prev.cls === p.cls && prev.text === p.text) continue;
    out.push(p);
  }
  if (!out.length) return null;
  return out.length === 1 ? out[0] : out;
}

export function consoleLegend() {
  const items = [
    ["k-agent", "agente"],
    ["k-conscience", "conciencia"],
    ["k-guard", "salvaguarda"],
    ["k-cmd", "comando"],
    ["k-sys", "sistema"],
    ["k-find", "hallazgo"],
    ["k-err", "error"],
  ];
  return el("div", { class: "console-legend" },
    ...items.map(([k, t]) => el("span", { class: "cl-item" }, el("i", { class: "cl-dot " + k, "aria-hidden": "true" }), t)),
  );
}

export function evTime(ev) {
  if (!ev) return "";
  return normalizeConsoleTs(ev.timestamp || ev.timestamp_ms || ev.ts || ev.time);
}

export function claudeToolDetail(inp) {
  inp = inp || {};
  return inp.command || inp.file_path || inp.filePath || inp.path || inp.pattern || inp.url || inp.description || "";
}

export function formatOpevent(ev) {
  if (ev && ev.cls && ev.text != null && !ev.type) {
    return { cls: ev.cls, text: ev.text, ts: ev.ts || ev.timestamp || evTime(ev), model: ev.model || "" };
  }
  const type = ev.type || "";
  const part = ev.part || {};
  const ts = evTime(ev);
  if (type === "aegis_conscience" || type === "aegis_claimcheck") {
    const text = String(ev.text || "").trim();
    if (!text) return null;
    return { cls: "c-conscience", text, ts: ev.timestamp || ts };
  }
  if (type === "step_start" || type === "step_finish") return null;
  if (type === "assistant" && ev.message) {
    const rows = [];
    const model = String(ev.message.model || "");
    const list = Array.isArray(ev.message.content) ? ev.message.content : [];
    for (const b of list) {
      if (!b || typeof b !== "object") continue;
      if (b.type === "text" && String(b.text || "").trim()) {
        const text = stripAgentMd(String(b.text).trim());
        rows.push({ cls: classifyRaw(text), text, ts, model });
      }
      if (b.type === "tool_use") {
        const name = b.name || "tool";
        const detail = claudeToolDetail(b.input);
        rows.push({ cls: "c-cmd", text: `$ ${name}${detail ? "  " + String(detail).slice(0, 360) : ""}`, ts });
      }
    }
    return rows.length ? rows : null;
  }
  if (type === "system" && ev.subtype === "init") {
    return { cls: "c-sys", text: `agente listo · ${ev.model || "modelo"}`, ts: ev.timestamp || ts };
  }
  if (type === "result" && ev.is_error) {
    const text = String(ev.result || ev.error || "").trim();
    if (!text || /interrupted by user|request interrupted/i.test(text)) return null;
    return { cls: "c-err", text, ts: ev.timestamp || ts };
  }
  if (type === "rate_limit_event") {
    const info = ev.rate_limit_info || {};
    if (String(info.status || "").startsWith("allowed")) return null;
    if (info.status) {
      return { cls: "c-err", text: `cuota Claude: ${info.status}`, ts: ev.timestamp || ts };
    }
    return null;
  }
  if (type === "text" || part.type === "text") {
    const text = stripAgentMd(String(part.text || "").trim());
    if (!text) return null;
    const model = String(ev.model || part.model || (ev.message && ev.message.model) || "");
    return { cls: classifyRaw(text), text, ts, model };
  }
  if (type === "tool_use" || part.type === "tool") {
    const st = part.state || {};
    if (st.status === "pending" || st.status === "running") return null;
    const tool = part.tool || "tool";
    const inp = st.input || part.input || {};
    const detail = inp.command || inp.filePath || inp.path || inp.pattern || inp.url || st.title || "";
    const err = st.error || st.status === "error";
    const tail = err ? ` — ${st.error || "error"}` : "";
    return { cls: err ? "c-err" : "c-cmd", text: `$ ${tool}${detail ? "  " + String(detail).slice(0, 360) : ""}${tail}`, ts };
  }
  if (type === "tool_call") {
    if (ev.subtype !== "completed") return null;
    const tool = ev.tool_call && typeof ev.tool_call === "object" ? ev.tool_call : {};
    const call = tool.shellToolCall && typeof tool.shellToolCall === "object" ? tool.shellToolCall : null;
    const args = call && call.args && typeof call.args === "object" ? call.args : {};
    const cmd = String(args.command || "").trim();
    if (!cmd) return null;
    const result = call.result && typeof call.result === "object" ? call.result : {};
    const body = (result.success && typeof result.success === "object" && result.success)
      || (result.failure && typeof result.failure === "object" && result.failure)
      || {};
    const code = body.exitCode;
    const failed = Number.isInteger(code) && code !== 0;
    const tail = failed ? ` — exit ${code}` : "";
    return { cls: failed ? "c-err" : "c-cmd", text: `$ bash  ${cmd.slice(0, 360)}${tail}`, ts };
  }
  if (type === "thread.started" || type === "turn.started" || type === "turn.completed") return null;
  if (type === "item.started" || type === "item.updated" || type === "item.completed") {
    return formatCodexItem(ev, ts);
  }
  if (type === "error" || ev.error) return { cls: "c-err", text: String(ev.error || ev.message || "error"), ts };
  return null;
}

export function formatCodexItem(ev, ts) {
  const item = ev && ev.item && typeof ev.item === "object" ? ev.item : {};
  const kind = String(item.type || "");
  const typ = String(ev && ev.type || "");
  if (typ === "item.started" || typ === "item.updated") return null;
  if (kind === "agent_message") {
    const text = stripAgentMd(String(item.text || "").trim());
    if (!text) return null;
    return { cls: classifyRaw(text), text, ts };
  }
  if (kind === "command_execution") {
    const cmd = String(item.command || "").trim();
    if (!cmd) return null;
    const status = String(item.status || "");
    const code = item.exit_code;
    const failed = status === "failed" || status === "error" || (Number.isInteger(code) && code !== 0);
    const tail = failed ? (Number.isInteger(code) ? ` — exit ${code}` : " — error") : "";
    return { cls: failed ? "c-err" : "c-cmd", text: `$ bash${cmd ? "  " + cmd.slice(0, 360) : ""}${tail}`, ts };
  }
  return null;
}

export let _consoleLastTs = "";
// Modelo activo del turno en curso. Lo fija la línea de turno "[aegis] T{N}: <modelo>"
// (y el arranque "harness=… model=…"), que el orquestador imprime para TODOS los
// harness. Sirve para etiquetar las líneas "agente" que no traen modelo propio
// (p. ej. Grok/OpenCode, que narra en texto plano "[agente] …" sin JSON con model).
export let _consoleCurModel = "";

// Extrae el modelo activo de una línea de turno/arranque del orquestador.
export function _modelFromAegisLine(t) {
  let m = t.match(/^\[aegis\]\s+T\d+:\s*(\S+)/i);
  if (m) return m[1];
  m = t.match(/^\[aegis\]\s+harness=\S*\s+model=(\S+)/i);
  if (m) return m[1];
  return "";
}

// Estampa el modelo del turno en filas "agente" sin modelo propio (y usa el de las
// filas que sí lo traen —Claude, JSON— para mantener el estado al día).
export function _stampConsoleModel(r) {
  if (!r) return;
  if (r.model) { _consoleCurModel = r.model; return; }
  if (r.cls === "c-agent" && _consoleCurModel) r.model = _consoleCurModel;
}

export function formatConsoleLine(raw) {
  let t = stripAnsi(String(raw || ""));
  let ts = "";
  const iso = t.match(/^(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s*/);
  if (iso) {
    ts = iso[1];
    t = t.slice(iso[0].length);
  }
  t = t.trim();
  if (!t) return null;
  if (CONSOLE_PROVIDER_BLOCK_RE.test(t)) {
    ts = ts || _consoleLastTs;
    if (ts) _consoleLastTs = ts;
    return { cls: "c-guard", text: CONSOLE_BLOCK_SHORT, ts };
  }
  if (CONSOLE_CYBER_RE.test(t)) {
    ts = ts || _consoleLastTs;
    if (ts) _consoleLastTs = ts;
    return { cls: "c-guard", text: CONSOLE_CYBER_SHORT, ts };
  }
  // Actualiza el modelo activo del turno con las líneas del orquestador (todos
  // los harness). Va antes del parseo para que las filas siguientes ya lo tengan.
  const cur = _modelFromAegisLine(t);
  if (cur) _consoleCurModel = cur;
  const i = t.indexOf("{");
  const j = t.lastIndexOf("}");
  if (i >= 0 && j > i) {
    try {
      const row = formatOpevent(JSON.parse(t.slice(i, j + 1)));
      if (!row) return null;
      const out = Array.isArray(row) ? row : [row];
      for (const r of out) {
        r.ts = r.ts || ts || _consoleLastTs;
        if (r.ts) _consoleLastTs = r.ts;
        // Snapshot compactado: la línea T{N} viene en r.text, no en el raw.
        const fromText = _modelFromAegisLine(String(r.text || ""));
        if (fromText) _consoleCurModel = fromText;
        _stampConsoleModel(r);
      }
      return polishConsoleRows(out.length === 1 ? out[0] : out);
    } catch { return null; }
  }
  if (t.startsWith("{")) return null;
  if (/aegis-entrypoint:|unexpected EOF|syntax error/i.test(t)) {
    ts = ts || _consoleLastTs;
    if (ts) _consoleLastTs = ts;
    return { cls: "c-err", text: t, ts };
  }
  ts = ts || _consoleLastTs;
  if (ts) _consoleLastTs = ts;
  const cls = classifyRaw(t);
  const row = { cls, text: cls === "c-agent" ? stripAgentMd(t) : t, ts };
  _stampConsoleModel(row);
  return polishConsoleRows(row);
}

export function utf8len(s) { return new TextEncoder().encode(String(s)).length; }

export function normalizeConsoleTs(ts) {
  if (ts == null || ts === "") return "";
  if (typeof ts === "number" && Number.isFinite(ts)) {
    const ms = ts < 1e12 ? ts * 1000 : ts;
    return new Date(ms).toISOString();
  }
  const s = String(ts).trim();
  if (/^\d{10,13}$/.test(s)) {
    const n = Number(s);
    const ms = n < 1e12 ? n * 1000 : n;
    return new Date(ms).toISOString();
  }
  return s;
}

export function consoleTsMs(ts) {
  const iso = normalizeConsoleTs(ts);
  const n = Date.parse(iso || "");
  return Number.isFinite(n) ? n : 0;
}

export function sortConsoleItems(items) {
  return items
    .map((it, i) => ({ it, i }))
    .sort((a, b) => {
      const d = consoleTsMs(a.it.ts) - consoleTsMs(b.it.ts);
      return d || a.i - b.i;
    })
    .map((x) => x.it);
}

export function dedupeConscience(items) {
  const out = [];
  for (const it of items) {
    const prev = out[out.length - 1];
    if (
      prev && prev.cls === "c-conscience" && it.cls === "c-conscience"
      && consoleTsMs(prev.ts) === consoleTsMs(it.ts)
    ) {
      if ((it.text || "").length > (prev.text || "").length) out[out.length - 1] = it;
      continue;
    }
    out.push(it);
  }
  return out;
}

// La consola se pide a la vez que el detalle del run (antes iba detrás y la caja salía negra)
export function precargarConsola(runId) {
  // Dos render seguidos del mismo run comparten la misma petición
  if (state.consolaPre && state.consolaPre.runId === runId) return state.consolaPre.p;
  const p = pedir(`/api/runs/${runId}/console?snapshot=1&plain=1`, { headers: authHeaders() })
    .then(async (r) => ({ ok: r.ok, raw: r.ok ? await r.text() : "", bytes: r.headers.get("X-Aegis-Bytes") }))
    .catch(() => null);
  state.consolaPre = { runId, p };
  return p;
}

async function snapshotConsola(runId, signal) {
  const pre = state.consolaPre;
  if (pre && pre.runId === runId) {
    state.consolaPre = null;
    const hit = await pre.p;
    if (hit) return hit;
  }
  const r = await pedir(`/api/runs/${runId}/console?snapshot=1&plain=1`, { headers: authHeaders(), signal });
  return { ok: r.ok, raw: r.ok ? await r.text() : "", bytes: r.headers.get("X-Aegis-Bytes") };
}

export function tabConsole(panel, runId, isLive) {
  const cache = (state.consoleCache = state.consoleCache || {});
  const buf = cache[runId] || (cache[runId] = { items: [], bytes: 0, ver: 0 });
  if (buf.ver !== 13) { buf.items = []; buf.bytes = 0; buf.ver = 13; }
  _consoleLastTs = "";
  const ROW = 30;
  const OVER = 16;
  const box = el("div", { class: "console" });
  const virt = el("div", { class: "console-virt" });
  box.appendChild(virt);
  const head = el("div", { class: "console-head" },
    consoleLegend(),
    el("span", {
      class: "cl-info",
      tabindex: "0",
      role: "note",
      title: "Cronología con hora, sin el JSON interno. Desplázate para ver todo el run. La salida de cada comando está en Comandos.",
      "aria-label": "Cronología con hora, sin el JSON interno. Desplázate para ver todo el run. La salida de cada comando está en Comandos.",
    }, "?"),
  );
  panel.appendChild(el("div", { class: "console-wrap" }, head, box));

  const atBottom = () => box.scrollTop + box.clientHeight >= box.scrollHeight - 2;
  let follow = true;
  let paintRaf = 0;
  let measuring = false;
  const isSpeech = (cls) => cls === "c-agent" || cls === "c-conscience" || cls === "c-guard" || cls === "c-find";
  const rowH = (item) => {
    if (item._h) return item._h;
    if (!isSpeech(item.cls)) return ROW;
    let lines = 0;
    for (const part of String(item.text || "").split("\n")) {
      lines += Math.max(1, Math.ceil((part.length || 1) / 64));
    }
    return Math.max(ROW, 12 + lines * 18);
  };
  const offsetsOf = (items) => {
    const off = new Array(items.length + 1);
    off[0] = 0;
    for (let i = 0; i < items.length; i++) off[i + 1] = off[i] + rowH(items[i]);
    return off;
  };
  const idxAt = (off, y) => {
    let lo = 0, hi = off.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (off[mid + 1] <= y) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  };
  const paintLine = (item, i, top) => {
    const speech = isSpeech(item.cls);
    const line = el("span", {
      class: "ln " + item.cls + (speech ? " ln-speech" : ""),
      style: speech ? ("top:" + top + "px") : ("top:" + top + "px;height:" + ROW + "px"),
      "data-i": String(i),
    });
    line.appendChild(el("span", { class: "c-ts" }, item.ts ? fmtTs(item.ts) : ""));
    line.appendChild(el("span", { class: "gt" }, CONSOLE_GUTTER[item.cls] || ""));
    const tx = el("span", { class: "c-tx", title: speech ? "" : item.text });
    // Chip con el modelo que produjo la línea, junto a la etiqueta "agente".
    if (item.cls === "c-agent" && item.model) {
      tx.appendChild(el("span", { class: "c-model", title: String(item.model) }, shortModel(item.model)));
    }
    tx.appendChild(document.createTextNode(item.text));
    line.appendChild(tx);
    return line;
  };
  const paintWindow = (stick) => {
    const n = buf.items.length;
    const off = offsetsOf(buf.items);
    virt.style.height = Math.max(off[n] || 1, 1) + "px";
    const view = box.clientHeight || 400;
    const y = box.scrollTop;
    const start = Math.max(0, idxAt(off, y) - OVER);
    const end = Math.min(n, idxAt(off, y + view) + 1 + OVER);
    const frag = document.createDocumentFragment();
    for (let i = start; i < end; i++) {
      frag.appendChild(paintLine(buf.items[i], i, off[i], off[i + 1] - off[i]));
    }
    virt.replaceChildren(frag);
    if (stick && follow) box.scrollTop = off[n] || virt.scrollHeight;
    if (measuring) return;
    measuring = true;
    requestAnimationFrame(() => {
      measuring = false;
      let changed = false;
      for (const node of virt.children) {
        const i = Number(node.dataset.i);
        const item = buf.items[i];
        if (!item || !isSpeech(item.cls)) continue;
        const h = node.offsetHeight;
        if (h && Math.abs((item._h || 0) - h) > 3) {
          item._h = h;
          changed = true;
        }
      }
      if (changed) paintWindow(false);
    });
  };
  const relayout = () => {
    buf.items = dedupeConscience(sortConsoleItems(buf.items));
    paintWindow(true);
  };
  box.addEventListener("wheel", (e) => {
    if (e.deltaY < 0) follow = false;
  }, { passive: true });
  box.addEventListener("scroll", () => {
    follow = atBottom();
    if (paintRaf) return;
    paintRaf = requestAnimationFrame(() => {
      paintRaf = 0;
      paintWindow(false);
    });
  }, { passive: true });
  let ro = null;
  if (typeof ResizeObserver !== "undefined") {
    ro = new ResizeObserver(() => paintWindow(follow));
    ro.observe(box);
  }
  paintWindow(true);

  const push = (cls, text, ts) => {
    const stamp = ts || _consoleLastTs || new Date().toISOString();
    _consoleLastTs = stamp;
    buf.items.push({ cls, text, ts: stamp });
    paintWindow(true);
  };
  const emit = (chunk, countBytes, quiet) => {
    for (const l of String(chunk).split("\n")) {
      if (countBytes) buf.bytes += utf8len(l) + 1;
      const row = formatConsoleLine(l);
      if (!row) continue;
      for (const r of (Array.isArray(row) ? row : [row])) {
        const stamp = r.ts || _consoleLastTs || new Date().toISOString();
        if (r.ts) _consoleLastTs = stamp;
        const last = buf.items[buf.items.length - 1];
        if (last && last.text === CONSOLE_CYBER_SHORT && r.text === CONSOLE_CYBER_SHORT) continue;
        buf.items.push({ cls: r.cls, text: r.text, ts: stamp, model: r.model || "" });
      }
    }
    if (!quiet) paintWindow(true);
  };

  let alive = true;
  const ac = new AbortController();
  (async () => {
    if (!buf.items.length) {
      push("c-sys", "cargando consola\u2026", "");
      buf.items[buf.items.length - 1]._carga = true;
      const quitarAviso = () => { buf.items = buf.items.filter((x) => !x._carga); };
      try {
        const r = await snapshotConsola(runId, ac.signal);
        if (!alive) return;
        const raw = r.raw || "";
        quitarAviso();
        buf.bytes = Number(r.bytes || utf8len(raw)) || utf8len(raw);
        if (raw.trim()) { emit(raw, false, true); relayout(); }
        else push("c-sys", isLive ? "esperando salida del agente\u2026" : "este run no dejó consola", "");
      } catch {
        if (!alive) return;
        quitarAviso();
        if (!buf.items.length) push("c-sys", isLive ? "esperando salida del agente\u2026" : "este run no dejó consola", "");
      }
    }
    if (!alive || !isLive) return;
    buf.watching = true;
    let backoff = 800;  // ms; sube con cada fallo hasta 15s y se resetea al recibir datos
    const openES = () => {
      if (!alive || !buf.watching) return;
      const cES = evtSource(`/api/runs/${runId}/console?from=${buf.bytes || 0}`);
      state.es.console = cES;
      cES.addEventListener("line", (e) => { backoff = 800; emit(e.data, true); });
      cES.addEventListener("end", () => { buf.watching = false; push("c-sys", "\u2500\u2500 fin de consola", ""); });
      cES.onerror = () => {
        try { cES.close(); } catch {}
        if (state.es.console === cES) delete state.es.console;
        if (alive && buf.watching) { setTimeout(openES, backoff); backoff = Math.min(backoff * 2, 15000); }
      };
    };
    openES();
  })();
  return () => {
    alive = false;
    buf.watching = false;
    buf.items = buf.items.filter((x) => !x._carga);   // si no, la próxima vez no se pediría
    if (paintRaf) { cancelAnimationFrame(paintRaf); paintRaf = 0; }
    if (ro) { try { ro.disconnect(); } catch {} ro = null; }
    try { ac.abort(); } catch {}
    if (state.es.console) { try { state.es.console.close(); } catch {} delete state.es.console; }
  };
}
