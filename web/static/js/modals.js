import { $, ICON, api, el, esc, state, toast } from "./lib.js";
import { refreshHeader, setView } from "./shell.js";
import { cerrarMenuFila, openRun } from "./historial.js";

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
  const foco = [...dlg.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter((n) => !n.disabled && n.offsetParent !== null);
  if (!foco.length) return;
  const primero = foco[0], ultimo = foco[foco.length - 1];
  if (e.shiftKey && document.activeElement === primero) { e.preventDefault(); ultimo.focus(); }
  else if (!e.shiftKey && document.activeElement === ultimo) { e.preventDefault(); primero.focus(); }
}

export function openModal(title, bodyNode, onClose) {
  const root = $("#modal-root");
  cerrarAnterior(root);
  const prev = document.activeElement;
  const close = () => {
    if (root._close !== close) return;
    root._close = null;
    window.removeEventListener("keydown", onKey);
    root.innerHTML = "";
    if (onClose) onClose();
    if (prev && typeof prev.focus === "function") { try { prev.focus(); } catch {} }
  };
  const onKey = (e) => { if (e.key === "Escape") { e.preventDefault(); close(); } else atrapar(dlg, e); };
  const dlg = el("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title, tabindex: "-1" },
    el("div", { class: "modal-head" }, el("h2", {}, title), el("button", { class: "btn ghost small", onclick: close }, "Cerrar")),
    el("div", { class: "modal-body" }, bodyNode));
  const bg = el("div", { class: "modal-bg", onclick: (e) => { if (e.target === bg) close(); } }, dlg);
  root.innerHTML = "";
  root.appendChild(bg);
  root._close = close;
  window.addEventListener("keydown", onKey);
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
      if (root._close === cancelar) root._close = null;
      root.innerHTML = "";
      resolve(val);
    }
    const cancelar = () => finish(false);
    const okBtn = el("button", { type: "button", class: "btn small icon" + (danger ? " danger" : ""), html: (danger ? ICON.trash : "") + `<span>${okLabel}</span>` });
    okBtn.addEventListener("click", () => finish(true));
    const cancelBtn = el("button", { type: "button", class: "btn ghost small", onclick: () => finish(false) }, cancelLabel);
    dlg = el("div", { class: "modal confirm", role: "alertdialog", "aria-modal": "true", "aria-label": title },
      el("div", { class: "modal-head" }, el("h2", {}, title), el("button", { class: "btn ghost small", onclick: () => finish(false) }, "Cerrar")),
      el("div", { class: "modal-body" },
        el("div", { class: "confirm-msg" }, o.message || ""),
        el("div", { class: "confirm-actions" }, cancelBtn, okBtn)));
    const bg = el("div", { class: "modal-bg", onclick: (e) => { if (e.target === bg) finish(false); } }, dlg);
    root.innerHTML = ""; root.appendChild(bg);
    root._close = cancelar;
    window.addEventListener("keydown", onKey);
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
      if (root._close === cancelar) root._close = null;
      root.innerHTML = "";
      resolve(val);
    }
    const cancelar = () => finish(null);
    const okBtn = el("button", { class: "btn small" }, okLabel);
    okBtn.addEventListener("click", () => finish(inp.value));
    const cancelBtn = el("button", { class: "btn ghost small", onclick: () => finish(null) }, cancelLabel);
    dlg = el("div", { class: "modal confirm", role: "dialog", "aria-modal": "true", "aria-label": title },
      el("div", { class: "modal-head" }, el("h2", {}, title), el("button", { class: "btn ghost small", onclick: () => finish(null) }, "Cerrar")),
      el("div", { class: "modal-body" },
        o.message ? el("div", { class: "confirm-msg" }, o.message) : "",
        inp,
        el("div", { class: "confirm-actions" }, cancelBtn, okBtn)));
    const bg = el("div", { class: "modal-bg", onclick: (e) => { if (e.target === bg) finish(null); } }, dlg);
    inp.setAttribute("aria-label", title);
    root.innerHTML = ""; root.appendChild(bg);
    root._close = cancelar;
    window.addEventListener("keydown", onKey);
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

export function miniMarkdown(md) {
  const lines = String(md).split("\n");
  let html = "", inCode = false, listTag = "";
  let para = [];
  // href: http(s)/mailto/relativo/ancla. Sin comillas (esc() no las escapa). Bloquea javascript:/data:.
  const safeUrl = (u) => {
    const t = String(u).trim();
    if (!(/^(https?:|mailto:)/i.test(t) || /^[/#.]/.test(t))) return "";
    return t.replace(/["'\s]/g, "");
  };
  const inline = (s) => esc(s)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/(^|[^*])\*([^*\n]+)\*/g, "$1<i>$2</i>")
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (m, text, url) => {
      const href = safeUrl(url);
      return href ? `<a href="${href}" target="_blank" rel="noopener">${text}</a>` : text;
    });
  const flushPara = () => {
    if (para.length) { html += `<p>${inline(para.join(" "))}</p>`; para = []; }
  };
  const closeList = () => { if (listTag) { html += `</${listTag}>`; listTag = ""; } };
  const openList = (tag, cls) => {
    flushPara();
    if (listTag && listTag !== tag) closeList();
    if (!listTag) { html += cls ? `<${tag} class="${cls}">` : `<${tag}>`; listTag = tag; }
  };
  const isSep = (s) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(s) && s.includes("-");
  const cells = (s) => s.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (raw.startsWith("```")) { flushPara(); if (inCode) { html += "</code></pre>"; inCode = false; } else { closeList(); html += "<pre><code>"; inCode = true; } continue; }
    if (inCode) { html += esc(raw) + "\n"; continue; }
    // Línea en blanco = fin de párrafo (no cierra la lista).
    if (raw.trim() === "") { flushPara(); continue; }
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(raw)) { flushPara(); closeList(); html += "<hr>"; continue; }
    if (raw.includes("|") && i + 1 < lines.length && isSep(lines[i + 1])) {
      flushPara();
      closeList();
      const head = cells(raw);
      let t = '<table class="md-table"><thead><tr>' + head.map((h) => `<th>${inline(h)}</th>`).join("") + "</tr></thead><tbody>";
      i += 2;
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "") {
        t += "<tr>" + cells(lines[i]).map((c) => `<td>${inline(c)}</td>`).join("") + "</tr>";
        i++;
      }
      i--;
      html += t + "</tbody></table>";
      continue;
    }
    const h = raw.match(/^(#{1,6})\s+(.*)$/);
    if (h) { flushPara(); closeList(); html += `<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`; continue; }
    const bq = raw.match(/^\s*>\s?(.*)$/);
    if (bq) { flushPara(); closeList(); html += `<blockquote>${inline(bq[1])}</blockquote>`; continue; }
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
  if (inCode) html += "</code></pre>";
  flushPara();
  closeList();
  return html;
}
