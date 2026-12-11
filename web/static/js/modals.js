import { $, ICON, api, copyBtn, copyToClipboard, el, esc, state, toast } from "./lib.js";
import { refreshHeader, setView } from "./shell.js";
import { cerrarMenuFila, openRun } from "./historial.js";

// Aspa local (cierre de modal, flag pendiente): no se toca ICON de lib.js
const IC_X = '<svg viewBox="0 0 24 24" class="ic"><path d="M6 6l12 12M18 6L6 18"/></svg>';

// Botón de cierre de la cabecera de un modal: sigue siendo el primer <button> (recibe el foco)
function closeButton(onClick) {
  return el("button", { type: "button", class: "btn quiet small icon-only modal-close", "aria-label": "Cerrar", title: "Cerrar (Esc)", html: IC_X, onclick: onClick });
}

export function showReportWait(msg) {
  const root = $("#modal-root");
  root.innerHTML = "";
  root.appendChild(el("div", { class: "modal-bg wait-bg" },
    el("div", { class: "modal confirm wait-card" },
      el("div", { class: "modal-head" }, el("h2", {}, "Generando informe")),
      el("div", { class: "modal-body" },
        el("p", { class: "confirm-msg" }, msg || "Cerrando el run y redactando el informe. No cierres esta pestaña."),
        el("div", { class: "wait-bar" }, el("div", { class: "wait-bar-fill" }))))));
}

export function hideReportWait() {
  const root = $("#modal-root");
  if (root) root.innerHTML = "";
}

export async function abortRunWithReport(runId, opts) {
  const force = !!(opts && opts.force);
  showReportWait(force
    ? "Cortando: se tira el contenedor y se arma el informe con lo que hay en disco."
    : "Cierre: el agente revisa, corrige e informa. Para al terminar.");
  try {
    const out = await api.post(`/api/runs/${runId}/abort`, {}, { signal: AbortSignal.timeout(force ? 12000 : 180000) });
    hideReportWait();
    if (out && out.closing) {
      toast("Cierre: un pase de revisión e informe. Cancelar otra vez corta ya.", "ok");
      await refreshHeader();
      openRun(runId);
      return;
    }
    toast(force ? "Cortado. Informe en historial." : "Informe listo. Run en historial.", "ok");
    state.viewRun = null;
    await refreshHeader();
    setView("historial");
  } catch (e) {
    hideReportWait();
    const msg = String(e && (e.message || e.name) || "");
    if (force && (e.name === "TimeoutError" || e.name === "AbortError" || /abort|timeout|timed out/i.test(msg))) {
      toast("Cortado. El contenedor se tira en segundo plano.", "ok");
      state.viewRun = null;
      await refreshHeader();
      setView("historial");
      return;
    }
    toast(e.message || "No se pudo cancelar", "err");
  }
}

// Un modal nuevo cierra el que hubiera (con su listener de teclado); el Tab no sale del diálogo
function cerrarAnterior(root) {
  cerrarMenuFila();
  if (typeof root._close === "function") { try { root._close(); } catch {} }
}
function atrapar(dlg, e) {
  if (e.key !== "Tab") return;
  const foco = [...dlg.querySelectorAll('button, [href], input, select, textarea, summary, [tabindex]:not([tabindex="-1"])')].filter((n) => !n.disabled && n.offsetParent !== null);
  if (!foco.length) return;
  const primero = foco[0], ultimo = foco[foco.length - 1];
  if (e.shiftKey && document.activeElement === primero) { e.preventDefault(); ultimo.focus(); }
  else if (!e.shiftKey && document.activeElement === ultimo) { e.preventDefault(); primero.focus(); }
}

// opts: wide (modal ancho y alto fijo), flush (cuerpo sin relleno), className (clases extra en .modal)
export function openModal(title, bodyNode, onClose, opts = {}) {
  const o = opts || {};
  const root = $("#modal-root");
  cerrarAnterior(root);
  const prev = document.activeElement;
  const close = () => {
    if (root._close !== close) return;
    root._close = null;
    window.removeEventListener("keydown", onKey);
    window.removeEventListener("hashchange", close);
    root.innerHTML = "";
    if (onClose) { try { onClose(); } catch {} }
    if (prev && typeof prev.focus === "function") { try { prev.focus(); } catch {} }
  };
  const onKey = (e) => { if (e.key === "Escape") { e.preventDefault(); close(); } else atrapar(dlg, e); };
  const cls = ["modal", o.wide ? "wide" : "", String(o.className || "").trim()].filter(Boolean).join(" ");
  const dlg = el("div", { class: cls, role: "dialog", "aria-modal": "true", "aria-label": title, tabindex: "-1" },
    el("div", { class: "modal-head" }, el("h2", { title }, title), closeButton(close)),
    el("div", { class: "modal-body" + (o.flush ? " flush" : "") }, bodyNode));
  const bg = el("div", { class: "modal-bg", onclick: (e) => { if (e.target === bg) close(); } }, dlg);
  root.innerHTML = "";
  root.appendChild(bg);
  root._close = close;
  window.addEventListener("keydown", onKey);
  window.addEventListener("hashchange", close);
  const closer = dlg.querySelector(".modal-head button");
  setTimeout(() => { try { (closer || dlg).focus(); } catch {} }, 0);
  return { close };
}
export function closeModal() {
  const root = $("#modal-root");
  if (typeof root._close === "function") root._close();
  else root.innerHTML = "";
}

export function openConfirm(opts) {
  const o = opts || {};
  const title = o.title || "Confirmar";
  const okLabel = o.okLabel || "Aceptar";
  const cancelLabel = o.cancelLabel || "Cancelar";
  const danger = !!o.danger;
  return new Promise((resolve) => {
    const root = $("#modal-root");
    cerrarAnterior(root);
    let done = false;
    let dlg = null;
    const onKey = (e) => {
      if (e.key === "Escape") finish(false);
      else if (e.key === "Enter") {
        // Intro sobre un botón hace lo de ese botón (también «Cancelar»); fuera de ellos acepta, salvo si es peligroso
        if (document.activeElement && document.activeElement.tagName === "BUTTON") return;
        e.preventDefault();
        if (!danger) finish(true);
      } else if (dlg) atrapar(dlg, e);
    };
    function finish(val) {
      if (done) return;
      done = true;
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("hashchange", cancelar);
      if (root._close === cancelar) root._close = null;
      root.innerHTML = "";
      resolve(val);
    }
    const cancelar = () => finish(false);
    const okBtn = el("button", { type: "button", class: "btn small icon" + (danger ? " danger" : "") });
    okBtn.innerHTML = (danger ? ICON.trash : "") + `<span>${esc(okLabel)}</span>`;
    okBtn.addEventListener("click", () => finish(true));
    const cancelBtn = el("button", { type: "button", class: "btn ghost small", onclick: () => finish(false) }, cancelLabel);
    dlg = el("div", { class: "modal confirm", role: "alertdialog", "aria-modal": "true", "aria-label": title },
      el("div", { class: "modal-head" }, el("h2", {}, title), closeButton(() => finish(false))),
      el("div", { class: "modal-body" },
        el("div", { class: "confirm-msg" }, o.message || ""),
        el("div", { class: "confirm-actions" }, cancelBtn, okBtn)));
    const bg = el("div", { class: "modal-bg", onclick: (e) => { if (e.target === bg) finish(false); } }, dlg);
    root.innerHTML = ""; root.appendChild(bg);
    root._close = cancelar;
    window.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", cancelar);
    setTimeout(() => (danger ? cancelBtn : okBtn).focus(), 0);
  });
}

export function openPrompt(opts) {
  const o = opts || {};
  const title = o.title || "Nombre";
  const okLabel = o.okLabel || "Guardar";
  const cancelLabel = o.cancelLabel || "Cancelar";
  return new Promise((resolve) => {
    const root = $("#modal-root");
    cerrarAnterior(root);
    let done = false;
    let dlg = null;
    const inp = el("input", { type: o.password ? "password" : "text", class: "prompt-in", maxlength: String(o.maxlength || 80), value: o.value || "", placeholder: o.placeholder || "" });
    inp.value = o.value || "";
    const onKey = (e) => {
      if (e.key === "Escape") finish(null);
      else if (e.key === "Enter") {
        if (document.activeElement && document.activeElement.tagName === "BUTTON") return;
        e.preventDefault(); finish(inp.value);
      } else if (dlg) atrapar(dlg, e);
    };
    function finish(val) {
      if (done) return;
      done = true;
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("hashchange", cancelar);
      if (root._close === cancelar) root._close = null;
      root.innerHTML = "";
      resolve(val);
    }
    const cancelar = () => finish(null);
    const okBtn = el("button", { type: "button", class: "btn small" }, okLabel);
    okBtn.addEventListener("click", () => finish(inp.value));
    const cancelBtn = el("button", { type: "button", class: "btn ghost small", onclick: () => finish(null) }, cancelLabel);
    dlg = el("div", { class: "modal confirm", role: "dialog", "aria-modal": "true", "aria-label": title },
      el("div", { class: "modal-head" }, el("h2", {}, title), closeButton(() => finish(null))),
      el("div", { class: "modal-body" },
        o.message ? el("div", { class: "confirm-msg" }, o.message) : "",
        inp,
        el("div", { class: "confirm-actions" }, cancelBtn, okBtn)));
    const bg = el("div", { class: "modal-bg", onclick: (e) => { if (e.target === bg) finish(null); } }, dlg);
    inp.setAttribute("aria-label", title);
    root.innerHTML = ""; root.appendChild(bg);
    root._close = cancelar;
    window.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", cancelar);
    setTimeout(() => { inp.focus(); inp.select(); }, 0);
  });
}

export async function renameRun(runId, current) {
  const next = await openPrompt({
    title: "Renombrar run",
    message: "Nombre visible en el historial. Déjalo vacío para volver al id.",
    value: current || "",
    placeholder: "Lab-01 · Auditoría · Red-norte",
    okLabel: "Guardar",
  });
  if (next == null) return null;
  try {
    const r = await api.patch(`/api/runs/${runId}`, { title: next });
    toast("Run renombrado", "ok");
    return r.title || "";
  } catch (e) {
    toast(e.message, "err");
    return null;
  }
}

// Bloque de código con cabecera (etiqueta, meta, acciones) y botón Copiar. Única forma de enseñar
// comandos, salidas, pruebas y código. Devuelve div.codebox.
export function codeBox(text, opts = {}) {
  const o = opts || {};
  const label = o.label ?? "";
  const meta = o.meta ?? "";
  const copyOk = o.copyOk || "Copiado";
  const copyTitle = o.copyTitle || "Copiar";
  const actions = (Array.isArray(o.actions) ? o.actions : [o.actions]).filter((n) => n instanceof Node);
  const s = text == null ? "" : String(text);
  const empty = !s.trim();
  const cls = ["codebox", o.wrap ? "wrap" : "", o.tall ? "tall" : "", o.tone ? "tone-" + String(o.tone).replace(/[^a-z0-9-]/gi, "") : "", String(o.className || "").trim()].filter(Boolean).join(" ");
  const box = el("div", { class: cls });
  const tools = [...actions];
  if (o.copy !== false && !empty) {
    const payload = o.copyText != null ? o.copyText : s;
    tools.push(copyBtn(payload, { label: "Copiar", ok: copyOk, title: copyTitle }));
  }
  if (label || meta || tools.length) {
    box.appendChild(el("div", { class: "codebox-head" },
      label ? el("span", { class: "codebox-lab", title: String(label) }, String(label)) : null,
      meta ? el("span", { class: "codebox-meta" }, String(meta)) : null,
      tools.length ? el("div", { class: "codebox-actions" }, ...tools) : null,
    ));
  }
  box.appendChild(el("pre", { class: "codebox-body" + (empty ? " is-empty" : "") }, empty ? "(vacío)" : s));
  return box;
}

// Alias de etiqueta de lenguaje en los bloques de código del markdown
const LANG_ALIAS = { sh: "bash", shell: "bash", zsh: "bash", console: "bash", py: "python", js: "javascript", ps1: "powershell", pwsh: "powershell", yml: "yaml" };
// Celdas de tabla que salen como badge (texto completo de la celda, sin * ni `)
const CELL_BADGE = {
  "crítica": "sev critical", "critica": "sev critical", "crítico": "sev critical", "critico": "sev critical", "critical": "sev critical",
  "alta": "sev high", "alto": "sev high", "high": "sev high",
  "media": "sev medium", "medio": "sev medium", "medium": "sev medium",
  "baja": "sev low", "bajo": "sev low", "low": "sev low",
  "info": "sev info", "informativa": "sev info", "informativo": "sev info",
  "demostrado": "badge proven", "demostrada": "badge proven", "confirmado": "badge proven", "confirmada": "badge proven", "proven": "badge proven",
  "sospechoso": "badge suspected", "sospechosa": "badge suspected", "sospechado": "badge suspected", "sospechada": "badge suspected", "suspected": "badge suspected",
  "descartado": "badge refuted", "descartada": "badge refuted", "refuted": "badge refuted", "discarded": "badge refuted",
};
// Escapa también comillas (para lo que vaya dentro de atributos)
const escAttr = (s) => esc(s).replace(/"/g, "&quot;").replace(/'/g, "&#39;");

// opts.plain = true → HTML clásico (sin cabeceras de código, sin botones ni badges): para
// documentos exportados que no llevan nuestros estilos ni scripts.
export function miniMarkdown(md, opts = {}) {
  const plain = !!(opts && opts.plain);
  const lines = String(md ?? "").split("\n");
  let html = "", valla = "", listTag = "";
  let para = [];
  // href: http(s)/mailto/relativo/ancla. Sin comillas ni espacios. Bloquea javascript:/data:/vbscript:.
  const safeUrl = (u) => {
    const t = String(u).trim().replace(/[\x00-\x1f\x7f]/g, "");
    if (/^\s*(javascript|data|vbscript):/i.test(t)) return "";
    if (!(/^(https?:|mailto:)/i.test(t) || /^[/#.]/.test(t))) return "";
    return t.replace(/["'<>`\s]/g, "");
  };
  const headingId = (txt) => {
    const fm = txt.match(/\b(F-\d+)\b/i);
    if (fm) return fm[1].toLowerCase();
    const base = plain ? txt.toLowerCase() : txt.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
    return base.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64);
  };
  const usedIds = new Set();
  // Ids únicos dentro del documento (el índice lateral los necesita); reserva cada ID final emitido
  const uniqueId = (id) => {
    if (plain) return id;
    const b = id || "sec";
    let cand = id ? b : "sec-1";
    let n = id ? 2 : 2;
    while (usedIds.has(cand)) {
      cand = `${b}-${n++}`;
    }
    usedIds.add(cand);
    return cand;
  };
  const inline = (s) => {
    const slots = [];
    let out = esc(s).replace(/`([^`]+)`/g, (_, c) => {
      slots.push(`<code>${c}</code>`);
      return `\x00C${slots.length - 1}\x00`;
    });
    out = out
      .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
      .replace(/(^|[^*])\*([^*\n]+)\*/g, "$1<i>$2</i>")
      .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (m, text, url) => {
        const href = safeUrl(url);
        if (!href) return text;
        return href.startsWith("#") ? `<a href="${href}">${text}</a>` : `<a href="${href}" target="_blank" rel="noopener noreferrer">${text}</a>`;
      });
    return out.replace(/\x00C(\d+)\x00/g, (_, idx) => slots[Number(idx)] || "");
  };
  const cellHtml = (c) => {
    if (plain) return inline(c);
    const bare = String(c).replace(/[*`]/g, "").trim();
    const cls = CELL_BADGE[bare.toLowerCase()];
    return cls ? `<span class="${cls}">${esc(bare)}</span>` : inline(c);
  };
  const flushPara = () => {
    if (para.length) { html += `<p>${inline(para.join(" "))}</p>`; para = []; }
  };
  const closeList = () => { if (listTag) { html += `</${listTag}>`; listTag = ""; } };
  const openList = (tag, cls) => {
    flushPara();
    if (listTag && listTag !== tag) closeList();
    if (!listTag) { html += cls ? `<${tag} class="${cls}">` : `<${tag}>`; listTag = tag; }
  };
  const openCode = (lang) => {
    if (plain) return lang ? `<pre><code class="lang-${lang}">` : "<pre><code>";
    const shown = lang ? (LANG_ALIAS[lang.toLowerCase()] || lang.toLowerCase()) : "texto";
    return `<div class="codebox md-code"><div class="codebox-head"><span class="codebox-lab">${escAttr(shown)}</span>`
      + `<div class="codebox-actions"><button type="button" class="copy-btn" data-md-copy title="Copiar" aria-label="Copiar el bloque de código">${ICON.copy}<span>Copiar</span></button></div></div>`
      + `<pre class="codebox-body">` + (lang ? `<code class="lang-${lang}">` : "<code>");
  };
  const closeCode = () => (plain ? "</code></pre>" : "</code></pre></div>");
  const isSep = (s) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(s) && s.includes("-");
  const cells = (s) => s.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].replace(/\r$/, "");
    const s = raw.trimStart();
    const fm = s.match(/^(`{3,})(.*)$/);
    if (fm) {
      if (!valla) {
        flushPara(); closeList();
        valla = fm[1];
        const lang = (fm[2] || "").trim().split(/\s+/)[0].replace(/[^a-zA-Z0-9_+-]/g, "");
        html += openCode(lang);
        continue;
      } else if (/^`+$/.test(s.trim()) && s.trim().length >= valla.length) {
        html += closeCode();
        valla = "";
        continue;
      }
    }
    if (valla) { html += esc(raw) + "\n"; continue; }
    // Línea en blanco = fin de párrafo (no cierra la lista).
    if (raw.trim() === "") { flushPara(); continue; }
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(raw)) { flushPara(); closeList(); html += "<hr>"; continue; }
    if (raw.includes("|") && i + 1 < lines.length && isSep(lines[i + 1])) {
      flushPara();
      closeList();
      const head = cells(raw);
      let t = (plain ? "" : '<div class="md-table-wrap">') + '<table class="md-table"><thead><tr>' + head.map((h) => `<th>${inline(h)}</th>`).join("") + "</tr></thead><tbody>";
      i += 2;
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "") {
        t += "<tr>" + cells(lines[i].replace(/\r$/, "")).map((c) => `<td>${cellHtml(c)}</td>`).join("") + "</tr>";
        i++;
      }
      i--;
      html += t + "</tbody></table>" + (plain ? "" : "</div>");
      continue;
    }
    const h = raw.match(/^(#{1,6})\s+(.*)$/);
    if (h) {
      flushPara(); closeList();
      const hid = uniqueId(headingId(h[2]));
      html += `<h${h[1].length}${hid ? ` id="${escAttr(hid)}"` : ""}>${inline(h[2])}</h${h[1].length}>`;
      continue;
    }
    const bq = raw.match(/^\s*>\s?(.*)$/);
    if (bq) {
      flushPara(); closeList();
      if (plain) { html += `<blockquote>${inline(bq[1])}</blockquote>`; continue; }
      // Citas consecutivas en un solo <blockquote>; cada línea, un <p>
      const parts = [];
      let j = i;
      while (j < lines.length) {
        const m = lines[j].replace(/\r$/, "").match(/^\s*>\s?(.*)$/);
        if (!m) break;
        if (m[1].trim()) parts.push(`<p>${inline(m[1])}</p>`);
        j++;
      }
      i = j - 1;
      html += `<blockquote>${parts.join("")}</blockquote>`;
      continue;
    }
    const task = raw.match(/^\s*[-*]\s+\[([ xX])\]\s+(.*)$/);
    if (task) {
      openList("ul", "md-tasks");
      const done = task[1].toLowerCase() === "x";
      html += `<li class="${done ? "done" : ""}"><span class="chk">${done ? "\u2611" : "\u2610"}</span> ${inline(task[2])}</li>`;
      continue;
    }
    const ol = raw.match(/^\s*\d+[.)]\s+(.*)$/);
    if (ol) { openList("ol", ""); html += `<li>${inline(ol[1])}</li>`; continue; }
    if (/^\s*[-*]\s+/.test(raw)) { openList("ul", ""); html += `<li>${inline(raw.replace(/^\s*[-*]\s+/, ""))}</li>`; continue; }
    closeList();
    para.push(raw.trim());
  }
  if (valla) html += closeCode();
  flushPara();
  closeList();
  return html;
}

// Delegación global (una vez, al cargar el módulo): sin JS en línea, cumple la CSP.
// 1) Copiar un bloque de código del markdown. 2) Anclas internas (#f-003, índice) con
// desplazamiento suave SIN tocar location.hash (el hash es la ruta de la app).
if (!window.__aegisMdDelegation) {
  window.__aegisMdDelegation = true;
  document.addEventListener("click", async (e) => {
    const t = e.target instanceof Element ? e.target : null;
    if (!t) return;
    const btn = t.closest("[data-md-copy]");
    if (btn) {
      e.preventDefault();
      e.stopPropagation();
      const body = btn.closest(".codebox")?.querySelector(".codebox-body");
      if (!body || !(await copyToClipboard(body.textContent, "Código copiado"))) return;
      btn.classList.add("copied");
      btn.innerHTML = ICON.check + "<span>Copiado</span>";
      clearTimeout(btn._t);
      btn._t = setTimeout(() => { btn.classList.remove("copied"); btn.innerHTML = ICON.copy + "<span>Copiar</span>"; }, 1600);
      return;
    }
    const a = t.closest('.report a[href^="#"], .md-view a[href^="#"], .report-toc a[href^="#"]');
    if (a) {
      e.preventDefault();
      let id = "";
      try { id = decodeURIComponent(String(a.getAttribute("href") || "").slice(1)); } catch { id = ""; }
      if (!id) return;
      const scope = a.closest(".report-layout, .modal-body, .tabpanel");
      const sel = `[id="${window.CSS && CSS.escape ? CSS.escape(id) : id.replace(/["\\]/g, "")}"]`;
      const target = scope ? scope.querySelector(sel) : document.querySelector(sel);
      if (target) target.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    }
  });
}
