import { $, ICON, api, authHeaders, closeStreams, el, esc, pedir, runTitle, state, targetStr, toast } from "./lib.js";
import { loadRuns, navActive, paintTopbar, refreshHeader, render, runsFresh } from "./shell.js";
import { canContinue, canDeleteRun, canResume, ctfChip, deleteRuns, fmtRunWhen, isCtf, noteMark, operatorNote, reasonLabel, resumeEndedRun, sshChip, sshLabel } from "./runinfo.js";
import { loadingBox } from "./rundetail.js";
import { miniMarkdown, openModal, renameRun } from "./modals.js";
import { reportView } from "./tabs-core.js";

export let _rowMenuClose = null;
// Al cambiar de vista o abrir un diálogo, el menú de fila (que vive en <body>) se cierra
export function cerrarMenuFila() { if (_rowMenuClose) _rowMenuClose(); }
window.addEventListener("hashchange", cerrarMenuFila);
window.addEventListener("popstate", cerrarMenuFila);

export function rowMenu(items, opts) {
  opts = opts || {};
  const list = (items || []).filter(Boolean);
  const label = opts.label || "";
  const wrap = el("div", { class: "rowmenu" });
  const btn = el("button", { type: "button", class: "btn ghost small rowmenu-btn" + (label ? " icon" : ""), title: opts.title || label || "Más acciones", "aria-haspopup": "true", "aria-expanded": "false" });
  if (label) {
    if (opts.icon && Object.values(ICON).includes(opts.icon)) {
      btn.insertAdjacentHTML("beforeend", opts.icon);
    }
    btn.appendChild(el("span", {}, label));
  } else {
    btn.textContent = "···";
  }
  const pop = el("div", { class: "rowmenu-pop hidden", role: "menu" });
  const place = () => {
    const r = btn.getBoundingClientRect();
    const gap = 4;
    const margin = 8;
    const pw = pop.offsetWidth;
    const ph = pop.offsetHeight;
    let top = r.bottom + gap;
    if (top + ph > window.innerHeight - margin && r.top - gap - ph >= margin) top = r.top - gap - ph;
    let left = r.right - pw;
    if (left < margin) left = margin;
    if (left + pw > window.innerWidth - margin) left = Math.max(margin, window.innerWidth - margin - pw);
    pop.style.top = `${Math.round(top)}px`;
    pop.style.left = `${Math.round(left)}px`;
  };
  const close = () => {
    if (_rowMenuClose === close) _rowMenuClose = null;
    pop.classList.add("hidden");
    btn.setAttribute("aria-expanded", "false");
    if (wrap.isConnected) wrap.appendChild(pop);
    else pop.remove();
    document.removeEventListener("click", onDoc);
    document.removeEventListener("keydown", onKey);
    window.removeEventListener("scroll", onMove, true);
    window.removeEventListener("resize", onMove);
  };
  const onDoc = (e) => { if (!wrap.contains(e.target) && !pop.contains(e.target)) close(); };
  const onKey = (e) => { if (e.key === "Escape") { close(); btn.focus(); } };
  const onMove = () => { if (!wrap.isConnected) { close(); return; } place(); };
  for (const it of list) {
    pop.appendChild(el("button", { type: "button", class: "rowmenu-item" + (it.danger ? " danger" : ""), role: "menuitem", onclick: (e) => { e.stopPropagation(); close(); it.onClick(e); } }, it.label));
  }
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (pop.classList.contains("hidden")) {
      if (_rowMenuClose && _rowMenuClose !== close) _rowMenuClose();
      document.body.appendChild(pop);
      pop.classList.remove("hidden");
      btn.setAttribute("aria-expanded", "true");
      place();
      _rowMenuClose = close;
      setTimeout(() => {
        document.addEventListener("click", onDoc);
        document.addEventListener("keydown", onKey);
        window.addEventListener("scroll", onMove, true);
        window.addEventListener("resize", onMove);
      }, 0);
    } else close();
  });
  wrap.appendChild(btn); wrap.appendChild(pop);
  return wrap;
}

export async function renderHistorial(view, gen) {
  if (!runsFresh()) { view.innerHTML = ""; view.appendChild(loadingBox()); }
  const runs = await loadRuns();
  if (gen && state.renderGen !== gen) return;
  const listOf = () => (Array.isArray(state.runs) ? state.runs : runs);
  view.innerHTML = "";
  view.appendChild(el("div", { class: "page-head" }, el("div", {}, el("h1", {}, "Historial"), el("p", { class: "sub" }, "Todos los engagements. Haz clic en un run para abrir su detalle."))));
  const search = el("input", { type: "text", "aria-label": "Buscar runs", placeholder: "Buscar por título, id, objetivo, modo, modelo o estado…" });
  const count = el("span", { class: "toolbar-count muted" }, "");
  const clearBtn = el("button", { type: "button", class: "btn ghost small hidden", title: "Limpiar búsqueda", onclick: () => { search.value = ""; draw(); search.focus(); } }, "Limpiar");
  const pickBtn = el("button", { type: "button", class: "btn ghost small", title: "Elegir varios runs para borrar" }, "Seleccionar");
  const bulkBtn = el("button", { type: "button", class: "btn small danger icon hidden", html: ICON.trash + "<span>Borrar</span>" });
  view.appendChild(el("div", { class: "toolbar" }, search, clearBtn, count, el("div", { class: "toolbar-end" }, pickBtn, bulkBtn)));
  const container = el("div", { class: "table-wrap" });
  view.appendChild(container);
  const selected = new Set();
  let picking = false;

  const deletable = (list) => list.filter(canDeleteRun);

  const paintBulk = () => {
    pickBtn.textContent = picking ? "Listo" : "Seleccionar";
    pickBtn.classList.toggle("on", picking);
    pickBtn.setAttribute("aria-pressed", picking ? "true" : "false");
    const n = selected.size;
    bulkBtn.classList.toggle("hidden", !picking || n === 0);
    const lab = bulkBtn.querySelector("span");
    if (lab) lab.textContent = n ? ("Borrar " + n) : "Borrar";
  };

  pickBtn.onclick = () => {
    picking = !picking;
    if (!picking) selected.clear();
    draw();
  };

  bulkBtn.onclick = async () => {
    const ids = [...selected];
    if (!ids.length) return;
    const labels = ids.map((id) => {
      const hit = listOf().find((r) => r.run_id === id);
      return hit ? (runTitle(hit) || id) : id;
    });
    try {
      const out = await deleteRuns(ids, labels);
      if (!out) return;
      for (const id of (out.deleted || [])) selected.delete(id);
      await renderHistorial($("#view"));
    } catch (err) { toast(err.message, "err"); }
  };

  const draw = () => {
    const q = search.value.toLowerCase().trim();
    const list = listOf();
    const filtered = list.filter((r) => !q || JSON.stringify([r.title, r.run_id, r.mode, r.model, r.backup_model, r.harness, r.status, r.reason, r.started_at, r.operator_note, r.ctf ? "ctf" : "auditoria", r.ssh_host ? "ssh " + sshLabel(r) : "", (r.ctf_flags || []).join(" "), (r.targets || []).map(targetStr)]).toLowerCase().includes(q));
    clearBtn.classList.toggle("hidden", !q);
    count.textContent = q ? `${filtered.length} de ${list.length}` : `${list.length} runs`;
    paintBulk();
    container.innerHTML = "";
    if (!filtered.length) { container.appendChild(el("div", { class: "empty" }, "Sin resultados.")); return; }
    const pickable = deletable(filtered);
    const heads = ["Run", "Fecha", "Estado", "Modo", "Tipo", "Modelo", "Objetivo", "Hallazgos", ""].map((h) => el("th", {}, h));
    if (picking) {
      const allBox = el("input", { type: "checkbox", "aria-label": "Seleccionar todos los visibles" });
      allBox.checked = pickable.length > 0 && pickable.every((r) => selected.has(r.run_id));
      allBox.indeterminate = pickable.some((r) => selected.has(r.run_id)) && !allBox.checked;
      allBox.addEventListener("click", (e) => e.stopPropagation());
      allBox.addEventListener("change", () => {
        if (allBox.checked) pickable.forEach((r) => selected.add(r.run_id));
        else pickable.forEach((r) => selected.delete(r.run_id));
        draw();
      });
      heads.unshift(el("th", { class: "cell-check" }, allBox));
    }
    const tbl = el("table", { class: "rtable" + (picking ? " picking" : "") }, el("thead", {}, el("tr", {}, ...heads)));
    const tb = el("tbody", {});
    for (const r of filtered) {
      const s = r._stats || {};
      const fp = Number(s.findings_proven || 0);
      const fs = Number(s.findings_suspected || 0);
      const fsumTitle = `${fp} ${fp === 1 ? "demostrado" : "demostrados"} · ${fs} ${fs === 1 ? "sospechoso" : "sospechosos"}`;
      const fsum = el("span", { class: "fsum", title: fsumTitle },
        el("span", { class: "fsum-p" + (fp ? "" : " zero") }, String(fp)),
        el("span", { class: "fsum-s" + (fs ? "" : " zero") }, String(fs)),
      );
      const targets = (r.targets || []).map(targetStr).join(", ");
      const prompt = noteMark(operatorNote(r));
      const est = r.reason || r.status || "";
      const okDel = canDeleteRun(r);
      let checkCell = false;
      if (picking) {
        const box = el("input", {
          type: "checkbox",
          "aria-label": "Seleccionar " + (runTitle(r) || r.run_id),
          disabled: okDel ? null : "disabled",
          title: okDel ? "Seleccionar para borrar" : "El run vivo no se puede borrar",
        });
        box.checked = selected.has(r.run_id);
        box.addEventListener("click", (e) => e.stopPropagation());
        box.addEventListener("change", () => {
          if (!okDel) return;
          if (box.checked) selected.add(r.run_id);
          else selected.delete(r.run_id);
          draw();
        });
        checkCell = el("td", { class: "cell-check", onclick: (e) => e.stopPropagation() }, box);
      }
      tb.appendChild(el("tr", { class: "clickable" + (picking && selected.has(r.run_id) ? " picked" : ""), title: "Abrir run", onclick: () => openRun(r.run_id) },
        checkCell,
        el("td", { class: "cell-name" }, el("div", { class: "run-label" }, runTitle(r))),
        (() => {
          // Día y hora en dos líneas: la tabla cabe a 1440 px sin que el ··· se salga
          const [dia, hora] = String(fmtRunWhen(r)).split(/,\s*/);
          return el("td", { class: "cell-when", title: fmtRunWhen(r) }, dia, hora ? el("br") : "", hora || "");
        })(),
        el("td", {}, el("span", { class: "tag st-" + est }, r.reason ? reasonLabel(r.reason) : (r.status || "?"))),
        el("td", {}, r.mode || ""),
        el("td", { class: "cell-tipo" },
          el("div", { class: "tipo-stack" },
            isCtf(r) ? ctfChip(r, { compact: true }) : el("span", { class: "chip" }, "auditoría"),
            sshChip(r, { compact: true }),
          ),
        ),
        (() => {
          const modelo = (r.model || "").split("/").pop() + (r.backup_model ? " → " + (r.backup_model || "").split("/").pop() : "");
          return el("td", { class: "cell-modelo", title: modelo }, modelo);
        })(),
        el("td", { class: "cell-target", title: targets }, targets),
        el("td", {}, fsum),
        el("td", { class: "row-actions", onclick: (e) => e.stopPropagation() },
          prompt || "",
          el("button", { type: "button", class: "btn quiet small", onclick: () => openReport(r.run_id) }, "Informe"),
          rowMenu([
            { label: "Renombrar", onClick: async () => { const next = await renameRun(r.run_id, r.title || ""); if (next !== null) { r.title = next; draw(); refreshHeader(); } } },
            canContinue(r) ? { label: "Continuar", onClick: async () => { try { await api.post(`/api/runs/${r.run_id}/unpause`); toast("Run reanudado", "ok"); await refreshHeader(); await renderHistorial($("#view")); } catch (err) { toast(err.message, "err"); } } } : null,
            canResume(r) ? { label: "Retomar", onClick: async () => { try { await resumeEndedRun(r); } catch (err) { toast(err.message, "err"); } } } : null,
            okDel ? { label: "Borrar", danger: true, onClick: async () => { try { const out = await deleteRuns([r.run_id], [runTitle(r) || r.run_id]); if (out) await renderHistorial($("#view")); } catch (err) { toast(err.message, "err"); } } } : null,
          ]),
        ),
      ));
    }
    tbl.appendChild(tb);
    // En el móvil cada fila es una ficha: cada celda lleva el nombre de su columna
    const nombres = [...tbl.querySelectorAll("thead th")].map((th) => th.textContent.trim());
    tb.querySelectorAll("tr").forEach((tr) => [...tr.children].forEach((td, i) => { if (nombres[i]) td.dataset.label = nombres[i]; }));
    container.appendChild(tbl);
  };
  search.addEventListener("input", draw);
  draw();
}

export function openRun(runId, opts) {
  opts = opts || {};
  const tab = opts.tab || null;
  if (!opts.fromRoute) {
    state._runBack = opts.from || (state.view === "historial" ? "historial" : "operar");
    const h = "#/run/" + encodeURIComponent(runId) + (tab ? "/" + tab : "");
    if (location.hash !== h) history.pushState(null, "", h);
  } else if (!state._runBack) {
    state._runBack = (state.liveId && state.liveId === runId) ? "operar" : "historial";
  }
  state.view = "operar";
  state.viewRun = runId;
  state.routeTab = tab;
  state._runLabel = "";
  navActive(state._runBack === "historial" ? "historial" : "operar");
  paintTopbar();
  closeStreams();
  render();
}

export function reportHtmlDoc(runId, md) {
  const body = miniMarkdown(md, { plain: true });
  const css = [
    ":root{color-scheme:light}",
    "*{box-sizing:border-box}",
    "body{margin:0;background:#f4f2ec;color:#20242a;font:15px/1.7 'Source Sans 3',system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}",
    ".sheet{max-width:820px;margin:0 auto;padding:32px 28px 64px}",
    ".bar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:22px;padding-bottom:12px;border-bottom:2px solid #b8742e}",
    ".bar .who{font:700 18px/1.2 'Archivo Narrow','Arial Narrow',sans-serif;letter-spacing:.14em;text-transform:uppercase;color:#b8742e}",
    ".bar .rid{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:#6a6f77}",
    ".bar button{font:600 13px/1 'Source Sans 3',sans-serif;background:#b8742e;color:#fff;border:0;border-radius:6px;padding:9px 14px;cursor:pointer}",
    "h1,h2,h3,h4{font-family:'Archivo Narrow','Arial Narrow',sans-serif;line-height:1.25;margin:22px 0 10px}",
    "h1{font-size:24px}h2{font-size:19px;border-bottom:1px solid #d8d2c4;padding-bottom:5px}h3{font-size:16px}h4{font-size:12.5px;text-transform:uppercase;letter-spacing:.08em;color:#6a6f77}",
    "p{margin:10px 0}ul,ol{margin:10px 0;padding-left:24px}li{margin:5px 0}",
    "code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.86em;background:#ece7db;color:#7a3d12;border:1px solid #ddd6c7;border-radius:4px;padding:.5px 5px;overflow-wrap:anywhere;word-break:break-word}",
    "pre{background:#1b1e17;color:#e9e6dc;border-radius:6px;padding:14px 16px;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.5}",
    "pre code{background:none;border:0;color:inherit;padding:0}",
    "table{border-collapse:collapse;width:100%;margin:14px 0;font-size:13.5px}",
    "th,td{border:1px solid #d8d2c4;padding:7px 11px;text-align:left;vertical-align:top}th{background:#ece7db}",
    "a{color:#b8742e}blockquote{margin:12px 0;padding:8px 14px;border-left:3px solid #d8d2c4;background:#ece7db;color:#4a4f57}",
    "hr{border:0;border-top:1px solid #d8d2c4;margin:22px 0}",
    "@media print{body{background:#fff}.sheet{max-width:none;padding:0}.bar button{display:none}.bar{border-color:#333}pre{border:1px solid #ccc}}",
  ].join("");
  return "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">"
    + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    + `<title>Aegis · Informe ${esc(runId)}</title><style>${css}</style></head>`
    + "<body><div class=\"sheet\"><div class=\"bar\">"
    + `<span class="who">Aegis</span><span class="rid">${esc(runId)}</span>`
    + `</div><main>${body}</main></div></body></html>`;
}

export async function _fetchReportMd(runId) {
  try {
    const rep = await api.get(`/api/runs/${runId}/report`);
    return (rep && rep.markdown) || "";
  } catch { return null; }
}
export function _downloadBlob(text, mime, filename) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
async function _downloadEndpoint(url, filename, okMsg, errMsg, loadingMsg) {
  if (loadingMsg) toast(loadingMsg);
  try {
    const r = await pedir(url, { headers: authHeaders() });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      toast(j.error || errMsg, "err");
      return;
    }
    const blob = await r.blob();
    const obj = URL.createObjectURL(blob);
    const a = el("a", { href: obj, download: filename });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(obj), 5000);
    toast(okMsg, "ok");
  } catch { toast(errMsg, "err"); }
}
export async function downloadReport(runId) {
  return _downloadEndpoint(`/api/runs/${runId}/report.html`, `aegis-${runId}-informe.html`, "Informe HTML exportado", "No se pudo exportar HTML");
}
export async function downloadReportMd(runId) {
  return _downloadEndpoint(`/api/runs/${runId}/report.md`, `aegis-${runId}-informe.md`, "Markdown exportado", "No se pudo exportar Markdown");
}
export async function downloadPdf(runId) {
  return _downloadEndpoint(`/api/runs/${runId}/report.pdf`, `aegis-${runId}-informe.pdf`, "PDF descargado", "No se pudo generar el PDF", "Generando PDF…");
}
export async function downloadReportZip(runId) {
  return _downloadEndpoint(`/api/runs/${runId}/report.zip`, `aegis-${runId}-paquete.zip`, "Paquete reproducible (.zip) descargado", "No se pudo generar el paquete ZIP", "Empaquetando informe y evidencias…");
}
export function exportMenu(runId) {
  return rowMenu([
    { label: "Paquete reproducible (.zip)", onClick: () => downloadReportZip(runId) },
    { label: "PDF", onClick: () => downloadPdf(runId) },
    { label: "HTML", onClick: () => downloadReport(runId) },
    { label: "Markdown (.md)", onClick: () => downloadReportMd(runId) },
  ], { label: "Exportar", icon: ICON.download, title: "Exportar informe" });
}
export function attachExport(reportEl, runId) {
  const actions = el("div", { class: "report-actions" }, exportMenu(runId));
  const h = reportEl.querySelector("h1, h2, h3");
  if (h) { h.classList.add("with-actions"); h.appendChild(actions); }
  else { reportEl.prepend(actions); }
}

export async function openReport(runId) {
  const rep = await api.get(`/api/runs/${runId}/report`).catch(() => ({ markdown: "" }));
  if (!rep.markdown) { openModal(`Informe · ${runId}`, el("div", { class: "empty" }, "Todavía no hay informe.")); return; }
  const view = reportView(rep.markdown, runId, { modal: true });
  openModal(`Informe · ${runId}`, view.node, view.destroy, { wide: true, flush: true });
}
