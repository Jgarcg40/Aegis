import { ICON, api, authHeaders, copyBtn, el, evidenceIsFile, evidenceUrl, fmtTs, pedir, state, toast, withTok } from "./lib.js";
import { isFlagPath } from "./runinfo.js";
import { loadingBox } from "./rundetail.js";
import { downloadPdf, downloadReport, downloadReportMd, downloadReportZip } from "./historial.js";
import { codeBox, miniMarkdown, openModal } from "./modals.js";
import { openFile } from "./tabs-ops.js";

// ─── Utilidades de panel ─────────────────────────────────────────────────────

// Estado abierto/cerrado de un <details> fuera del DOM: sobrevive a repintados y refrescos
export function keepOpen(details, key, defaultOpen = false) {
  const map = (state.uiOpen = state.uiOpen || {});
  details.open = key in map ? map[key] : defaultOpen;
  details.addEventListener("toggle", () => { map[key] = details.open; });
  return details;
}

// Repinta sin que salte el desplazamiento de #view
function keepScroll(fn) {
  const sc = document.getElementById("view");
  const top = sc ? sc.scrollTop : 0;
  fn();
  if (sc && sc.scrollTop !== top) sc.scrollTop = top;
}

const tabsec = (text, n, end) => el("h3", { class: "tabsec" }, text,
  n != null ? el("span", { class: "tabsec-n" }, String(n)) : null,
  end ? el("div", { class: "tabsec-end" }, end) : null);
const mi = (k, v, vCls) => el("span", { class: "mi" }, el("span", { class: "mi-k" }, k), el("span", { class: "mi-v" + (vCls ? " " + vCls : "") }, String(v)));
const plural = (n, one, many) => n + " " + (n === 1 ? one : many);

// Compatibilidad: el antiguo «Cuaderno» vive ahora en Estado
export function tabNotebook(panel, run) {
  return tabState(panel, run.run_id, run);
}

// ─── Findings ────────────────────────────────────────────────────────────────

export const KIND_LABEL = { flag: "flag", vuln: "vuln", cve: "CVE", misconfig: "misconfig", info: "info" };
export const SEV_LABEL = { critical: "crítica", high: "alta", medium: "media", low: "baja", info: "info" };
export const STATUS_LABEL = { proven: "demostrado", suspected: "sospechoso", refuted: "descartado" };
export function findingStatus(f) {
  const s = String((f && f.status) || "").toLowerCase();
  if (s === "proven") return "proven";
  if (["refuted", "discarded", "void", "descartado", "false_positive"].includes(s)) return "refuted";
  return "suspected";
}
function findingSev(f, kind) {
  if (kind === "flag") return "info";
  const s = String((f && f.severity) || "info").toLowerCase();
  return SEV_LABEL[s] ? s : "info";
}

export function findingKind(f) {
  const k = String(f.kind || "").toLowerCase();
  if (KIND_LABEL[k]) return k;
  const blob = [f.id, f.title, f.summary, f.asset, f.impact].join(" ");
  if (/(?:user|root|local|flag)(?:_proof)?\.txt|\bproof\.txt\b|FLAG\{|CTF\{/i.test(blob)) return "flag";
  if (/\bCVE-\d{4}-\d{4,}\b/i.test(blob)) return "cve";
  if (/misconfig|default.?cred|anonymous/i.test(blob)) return "misconfig";
  return "vuln";
}
export function findingProse(f) {
  let explain = String(f.explain || f.summary || f.description || f.finding || "").trim();
  let proof = String(f.proof || f.reproduction || "").trim();
  const where = String(f.asset || f.vhost || f.host || "").trim();
  const ident = [f.product, f.version].filter(Boolean).join(" ").trim();
  const notes = (f.cve_notes && typeof f.cve_notes === "object" && !Array.isArray(f.cve_notes))
    ? Object.entries(f.cve_notes).map(([k, v]) => k + ": " + v).join("\n")
    : "";
  const leaks = Array.isArray(f.leaks) ? f.leaks.filter(Boolean).join("\n") : "";
  if (!explain) {
    const bits = [];
    if (ident) bits.push(ident + (where ? " en " + where : ""));
    if (notes) bits.push(notes);
    if (leaks) bits.push(leaks);
    explain = bits.join("\n\n").trim();
  }
  if (!proof && notes && !explain.includes(notes)) proof = notes;
  return { explain, proof, notes, leaks, where };
}

export function findingRow(runId, f, ctf) {
  const kind = findingKind(f);
  const kindLabel = (kind === "flag" && !ctf) ? "info" : kind;
  const sev = findingSev(f, kind);
  const st = findingStatus(f);
  const draft = !!f.draft;
  const prose = findingProse(f);
  const blurb = draft ? "El modelo del run está escribiendo la ficha." : prose.explain;
  const poc = draft ? "" : pocChip(f);
  const pocVal = poc === "sin PoC externo" ? "en línea" : poc;
  const meta = (!draft && (f.asset || pocVal))
    ? el("div", { class: "frow-meta" },
      f.asset ? el("span", { class: "mi mono", title: "Activo afectado" }, el("span", { class: "mi-k" }, "activo"), el("span", { class: "mi-v" }, String(f.asset))) : null,
      pocVal ? el("span", { class: "mi mono", title: poc === "sin PoC externo" ? "Explotación en línea (sin PoC externo)" : "Origen del PoC" }, el("span", { class: "mi-k" }, "PoC"), el("span", { class: "mi-v" }, pocVal)) : null)
    : null;
  return el("div", {
    class: `frow sev-${sev} st-${st}` + (draft ? " draft" : ""),
    onclick: draft ? undefined : () => openFinding(runId, f, ctf),
    "aria-label": draft ? null : `Abrir ${f.id || "hallazgo"}${f.title ? ": " + f.title : ""}`,
  },
    el("span", { class: "frow-bar", "aria-hidden": "true" }),
    el("div", { class: "frow-main" },
      el("div", { class: "frow-head" },
        el("span", { class: "frow-id" }, f.id || "—"),
        el("span", { class: "frow-title" }, draft ? "Redactando…" : (f.title || "(sin título)")),
      ),
      blurb ? el("div", { class: "frow-sum" }, blurb) : null,
      meta,
    ),
    el("div", { class: "frow-tags" },
      el("span", { class: "sev " + sev }, SEV_LABEL[sev]),
      el("span", { class: "badge " + st }, STATUS_LABEL[st]),
      el("span", { class: "badge kind" }, KIND_LABEL[kindLabel] || kindLabel),
      f.reviewed ? el("span", { class: "badge reviewed", title: "Contrastado con consola y disco" }, "revisado") : null,
    ),
  );
}

const FILTERS = [["all", "Todos"], ["proven", "Demostrados"], ["suspected", "Sospechosos"], ["refuted", "Descartados"]];
const FILTER_EMPTY = { proven: "demostrados", suspected: "sospechosos", refuted: "descartados" };

export function tabFindings(panel, runId, ctf) {
  const seq = state.tabSeq;
  const filters = (state.findingsFilter = state.findingsFilter || {});
  const root = el("div", { class: "findings" });
  let items = null;
  let sig = "";
  const draw = (focusKey) => {
    const shown = (items || []).filter((f) => String(f.kind || "").toLowerCase() !== "flag");
    root.innerHTML = "";
    if (!shown.length) {
      root.appendChild(el("div", { class: "empty" }, ctf
        ? "Las flags van en Contrato CTF. Aquí solo vulnerabilidades, CVE y fallos de configuración."
        : "Aquí aparecerán los hallazgos que se vayan encontrando."));
      return;
    }
    const counts = { all: shown.length, proven: 0, suspected: 0, refuted: 0 };
    for (const f of shown) counts[findingStatus(f)]++;
    const cur = FILTER_EMPTY[filters[runId]] ? filters[runId] : "all";
    const bar = el("div", { class: "filterbar", role: "group", "aria-label": "Filtrar hallazgos" });
    for (const [k, lab] of FILTERS) {
      const off = k === "refuted" && !counts.refuted && cur !== "refuted";
      const b = el("button", { type: "button", class: "filter-chip", "data-filter": k, "aria-pressed": k === cur ? "true" : "false", disabled: off ? "" : null },
        el("span", { class: "fc-lab" }, lab), el("span", { class: "fc-n" }, String(counts[k])));
      b.addEventListener("click", () => {
        if ((filters[runId] || "all") === k) return;
        filters[runId] = k;
        sig = "";
        keepScroll(() => draw(k));
      });
      bar.appendChild(b);
    }
    const activeCount = counts.proven + counts.suspected;
    if (counts.refuted > 0) {
      bar.appendChild(el("span", { class: "filterbar-note", title: "El contador de la pestaña muestra los hallazgos activos (demostrados y sospechosos)" }, `${activeCount} activos · ${counts.refuted} descartados`));
    }
    root.appendChild(bar);
    if (focusKey) { const fb = bar.querySelector(`[data-filter="${focusKey}"]`); if (fb) fb.focus({ preventScroll: true }); }
    const list = shown.filter((f) => cur === "all" || findingStatus(f) === cur);
    if (!list.length) {
      root.appendChild(el("div", { class: "empty small" }, `No hay hallazgos ${FILTER_EMPTY[cur]} en este run.`));
      return;
    }
    const rows = el("div", { class: "frows" });
    for (const f of list) rows.appendChild(findingRow(runId, f, ctf));
    root.appendChild(rows);
  };
  const load = (first) => {
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/findings`).then((list) => {
      if (state.tabSeq !== seq) return;
      const safe = list || [];
      const next = (filters[runId] || "all") + "|" + JSON.stringify(safe);
      if (!first && next === sig) return;
      sig = next;
      items = safe;
      keepScroll(() => {
        if (root.parentNode !== panel) { panel.innerHTML = ""; panel.appendChild(root); }
        draw();
      });
    }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}
// Chips de hallazgo («F-003», «F-001, F-004») que abren su ficha. El texto que no es un id va en span.chip.
export function findingChips(runId, value, ctf = false) {
  const raw = Array.isArray(value) ? value.join(" ") : String(value ?? "");
  const toks = raw.split(/[\s,;]+/).filter(Boolean);
  const out = [];
  let buf = [];
  const flush = () => { if (buf.length) { out.push(el("span", { class: "chip" }, buf.join(" "))); buf = []; } };
  for (const t of toks) {
    if (!/^F-\d+$/i.test(t)) { buf.push(t); continue; }
    flush();
    const id = t.toUpperCase();
    const b = el("button", { type: "button", class: "chip link finding-chip", title: `Abrir el hallazgo ${id}` }, id);
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const items = await api.get(`/api/runs/${runId}/findings`);
        const f = (items || []).find((x) => String((x && x.id) || "").toUpperCase() === id);
        if (f) openFinding(runId, f, ctf);
        else toast(`No encuentro ${id} entre los hallazgos`, "err");
      } catch {
        toast(`No encuentro ${id} entre los hallazgos`, "err");
      }
    });
    out.push(b);
  }
  flush();
  return out;
}

export function captionEvidence(rel, text) {
  const name = String(rel || "").split("/").pop();
  const raw = String(text || "").trim();
  try {
    const j = JSON.parse(raw);
    if (j && typeof j === "object") {
      if (j.preview != null) return `Respuesta del servicio: ${j.preview}`;
      if (j.message) return String(j.message);
      if (j.ok === false && j.error) return `Falló: ${j.error}`;
    }
  } catch {}
  if (/^HTTP\/\d/i.test(raw)) return "Cabeceras HTTP (la prueba útil suele estar en el body o en otro archivo).";
  if (!raw) return name;
  return name;
}

export function pocChip(f) {
  const p = (f && f.poc) || {};
  const origin = String(p.origin || "");
  if (origin === "searchsploit" || origin === "exploitdb") return p.edb ? "EDB " + p.edb : "Exploit-DB";
  if (origin === "github") return "GitHub";
  if (origin === "gitlab") return "GitLab";
  if (origin === "advisory") return "Advisory";
  if (origin === "inline") return "sin PoC externo";
  return "";
}

export function pocBlock(f) {
  const p = (f && f.poc) || {};
  const urls = Array.isArray(p.urls) ? p.urls.filter(Boolean) : [];
  const local = Array.isArray(p.local) ? p.local.filter(Boolean) : [];
  const origin = String(p.origin || "");
  if (!origin && !urls.length && !local.length) return null;
  const box = el("section", { class: "f-block f-card f-poc" }, el("div", { class: "lbl" }, "Origen del PoC"));
  box.appendChild(el("div", { class: "f-explain" }, p.label || (origin === "inline"
    ? "No hay rastro de un PoC en GitHub, Exploit-DB ni searchsploit. La prueba es el comando en línea."
    : (pocChip(f) || origin))));
  if (local.length || urls.length) {
    const list = el("div", { class: "poc-list" });
    for (const path of local) {
      list.appendChild(el("div", { class: "poc-item has-copy" },
        el("code", { class: "poc-path" }, String(path)),
        copyBtn(String(path), { className: "on-hover", title: "Copiar ruta", ok: "Ruta copiada" })));
    }
    for (const u of urls) {
      const s = String(u).trim();
      const web = /^https?:\/\//i.test(s);
      list.appendChild(el("div", { class: "poc-item has-copy" },
        web ? el("a", { href: s, target: "_blank", rel: "noopener noreferrer" }, s) : el("code", { class: "poc-path" }, s),
        copyBtn(s, { className: "on-hover", title: "Copiar enlace", ok: "Enlace copiado" })));
    }
    box.appendChild(list);
  }
  return box;
}

const INLINE_TOK_RE = /\b(F-\d{2,4})\b|((?:php|https?|ftp|ssh|mysql|ldaps?):\/\/[^\s,;)'"<>]+)|((?:\/(?:etc|proc|var|tmp|home|root|opt|usr|srv|run|app|mnt|dev|bin|sbin)|include|findings|backups)\/[A-Za-z0-9._/@:-]+)|\b(CVE-\d{4}-\d{4,})\b|\b([A-Z]{2,}(?:_[A-Z0-9]{2,})+)\b|\b([A-Za-z0-9._-]+\.(?:php|py|sh|txt|conf|cfg|json|xml|yml|yaml|sql|tar\.gz|zip|pdf|log|html|js))\b/g;

function appendInlineProse(parent, text, runId, ctf) {
  const raw = String(text || "");
  INLINE_TOK_RE.lastIndex = 0;
  let last = 0;
  let m;
  while ((m = INLINE_TOK_RE.exec(raw)) !== null) {
    if (m.index > last) parent.appendChild(document.createTextNode(raw.slice(last, m.index)));
    const full = m[0];
    if (m[1]) {
      const id = m[1].toUpperCase();
      const btn = el("button", { type: "button", class: "f-ref", title: `Abrir hallazgo ${id}` }, id);
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        try {
          const items = await api.get(`/api/runs/${runId}/findings`);
          const found = (items || []).find((x) => String((x && x.id) || "").toUpperCase() === id);
          if (found) openFinding(runId, found, ctf);
          else toast(`No encuentro ${id} entre los hallazgos`, "err");
        } catch {
          toast(`No encuentro ${id} entre los hallazgos`, "err");
        }
      });
      parent.appendChild(btn);
    } else {
      parent.appendChild(el("code", { class: "f-inline" }, full));
    }
    last = INLINE_TOK_RE.lastIndex;
  }
  if (last < raw.length) parent.appendChild(document.createTextNode(raw.slice(last)));
}

function splitProseSentences(paragraph) {
  const s = String(paragraph || "").trim();
  if (s.length < 230) return [s];
  const parts = [];
  let buf = "";
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    buf += ch;
    if ((ch === "." || ch === ";" || ch === "!" || ch === "?") && s[i + 1] === " ") {
      const next = s[i + 2] || "";
      const prevWord = buf.slice(Math.max(0, buf.length - 12));
      const isBreak = (ch !== ";" && /[A-ZÁÉÍÓÚÑ0-9]/.test(next) && !/(?:etc|ej|p\.ej|vs|uid|gid|no|v\d)\.$/.test(prevWord.toLowerCase()));
      if (isBreak && buf.trim().length >= 36) {
        parts.push(buf.trim());
        buf = "";
        i += 2;
        continue;
      }
    }
    i++;
  }
  if (buf.trim()) parts.push(buf.trim());
  if (parts.length <= 1) return [s];
  // Agrupar frases en párrafos respirables (cortando antes de frases-resumen o cada ~260 chars)
  const leadRe = /^(?:Probado con|Verificado(?:\s+en)?|L[íi]mites medidos|Impacto demostrado|Nota:|Condici[óo]n:|Remediaci[óo]n:|Con [A-Z_]{3,}|Al pedir|Resultado:)/i;
  const groups = [];
  let cur = "";
  for (const sent of parts) {
    const startsLead = leadRe.test(sent);
    if (!cur) {
      cur = sent;
    } else if (startsLead || cur.length + sent.length > 270) {
      groups.push(cur);
      cur = sent;
    } else {
      cur += " " + sent;
    }
  }
  if (cur) groups.push(cur);
  return groups;
}

function renderProseBody(text, runId, ctf) {
  const wrap = el("div", { class: "f-explain" });
  const blocks = String(text || "").trim().split(/\n{2,}/);
  for (const blk of blocks) {
    const lines = blk.split("\n").map((l) => l.trim()).filter(Boolean);
    if (!lines.length) continue;
    const isList = lines.length >= 2 && lines.every((l) => /^[-*•]\s+/.test(l));
    if (isList) {
      const ul = el("ul", { class: "f-list" });
      for (const l of lines) {
        const li = el("li", {});
        appendInlineProse(li, l.replace(/^[-*•]\s+/, ""), runId, ctf);
        ul.appendChild(li);
      }
      wrap.appendChild(ul);
      continue;
    }
    const joined = lines.join(" ");
    const paras = splitProseSentences(joined);
    for (const para of paras) {
      const leadMatch = para.match(/^((?:Verificado en esta instancia|Verificado|Probado con|L[íi]mites medidos|Impacto demostrado|Nota|Resultado)\s*:)\s*(.+)$/i);
      const p = el("p", { class: "f-para" + (leadMatch ? " is-callout" : "") });
      if (leadMatch) {
        p.appendChild(el("strong", { class: "f-lead" }, leadMatch[1] + " "));
        appendInlineProse(p, leadMatch[2], runId, ctf);
      } else {
        appendInlineProse(p, para, runId, ctf);
      }
      wrap.appendChild(p);
    }
  }
  return wrap;
}

const proseBlock = (label, text, runId, ctf, extraCls = "") =>
  el("section", { class: "f-block f-card" + (extraCls ? " " + extraCls : "") },
    el("div", { class: "lbl" }, label),
    renderProseBody(text, runId, ctf));

export function openFinding(runId, f, ctf) {
  const kind = findingKind(f);
  ctf = !!ctf;
  const kindLabel = (kind === "flag" && !ctf) ? "info" : kind;
  const sev = findingSev(f, kind);
  const st = findingStatus(f);
  const prose = findingProse(f);
  const explain = prose.explain;
  const proof = prose.proof;
  const body = el("div", { class: "finding-detail" },
    el("div", { class: "fd-tags" },
      el("span", { class: "chip" }, f.id || "—"),
      el("span", { class: "sev " + sev }, SEV_LABEL[sev]),
      el("span", { class: "badge " + st }, STATUS_LABEL[st]),
      el("span", { class: "badge kind" }, KIND_LABEL[kindLabel] || kindLabel),
      f.reviewed ? el("span", { class: "badge reviewed", title: "Contrastado con consola y disco" }, "revisado") : null,
      f.asset ? el("span", { class: "chip mono", title: "Activo afectado" }, String(f.asset)) : null,
      pocChip(f) ? el("span", { class: "chip" }, pocChip(f)) : null,
    ),
  );
  const poc = pocBlock(f);
  if (poc) body.appendChild(poc);
  if (explain) body.appendChild(proseBlock("Qué se observó", explain, runId, ctf));
  if (proof) body.appendChild(el("section", { class: "f-block" }, codeBox(proof, { label: "Prueba (comando / pasos)", wrap: true, copyOk: "Prueba copiada" })));
  const cmdArgv = f.command && f.command.argv ? String(f.command.argv).trim() : "";
  const proofNorm = proof.replace(/\s+/g, " ").trim();
  const cmdNorm = cmdArgv.replace(/\s+/g, " ").trim();
  const cmdRedundant = cmdNorm && proofNorm && (proofNorm.includes(cmdNorm) || cmdNorm.includes(proofNorm));
  if (cmdArgv && !cmdRedundant) {
    body.appendChild(el("section", { class: "f-block" },
      codeBox(cmdArgv, { label: "Comando que lo probó", meta: f.command.ts ? fmtTs(f.command.ts) : "", wrap: true, copyOk: "Comando copiado" })));
  }
  if (f.impact) body.appendChild(proseBlock("Impacto", f.impact, runId, ctf, `f-impact sev-${sev}`));
  if (prose.leaks && !explain.includes(prose.leaks.split("\n")[0])) {
    body.appendChild(el("section", { class: "f-block" }, codeBox(prose.leaks, { label: "Fugas", wrap: true, copyOk: "Fugas copiadas" })));
  }
  const ev = (Array.isArray(f.evidence) ? f.evidence : []).filter((x) => x != null && String(x).trim());
  if (ev.length) {
    const sec = el("section", { class: "f-block fd-evidence" },
      el("div", { class: "lbl" }, "Evidencias", el("span", { class: "tabsec-n" }, String(ev.length))));
    ev.forEach((rel, idx) => {
      const isFile = evidenceIsFile(rel);
      const name = isFile ? (String(rel).split("/").pop() || String(rel)) : "Nota del agente";
      const hint = el("span", { class: "fold-hint" });
      const fbody = el("div", { class: "fold-body" });
      const det = el("details", { class: "fold ev-fold" },
        el("summary", { class: "fold-sum" }, el("span", { class: "fold-title plain", title: String(rel) }, name), hint),
        fbody);
      let loaded = false;
      const fill = () => {
        if (loaded) return;
        loaded = true;
        if (!isFile) { fbody.appendChild(codeBox(String(rel), { label: "nota", wrap: true })); return; }
        fbody.appendChild(loadingBox("cargando " + rel + "…"));
        const EV_PREVIEW_LIMIT = 512 * 1024;
        const loadEvidence = async () => {
          const url = evidenceUrl(runId, rel);
          const resp = await pedir(url, { headers: authHeaders() });
          if (!resp.ok) throw new Error(String(resp.status));
          const lenHdr = Number(resp.headers.get("Content-Length") || 0);
          if (lenHdr > EV_PREVIEW_LIMIT) {
            try { await resp.body?.cancel(); } catch {}
            return { tooLarge: true, size: lenHdr, text: "" };
          }
          if (resp.body && typeof resp.body.getReader === "function") {
            const reader = resp.body.getReader();
            const chunks = [];
            let total = 0;
            let truncated = false;
            while (true) {
              const { value, done } = await reader.read();
              if (done) break;
              if (value) {
                total += value.byteLength;
                if (total > EV_PREVIEW_LIMIT) {
                  truncated = true;
                  try { await reader.cancel(); } catch {}
                  break;
                }
                chunks.push(value);
              }
            }
            if (truncated) return { tooLarge: true, size: total, text: "" };
            const merged = new Uint8Array(total);
            let off = 0;
            for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
            return { tooLarge: false, size: total, text: new TextDecoder().decode(merged) };
          }
          const txt = await resp.text();
          return { tooLarge: false, size: txt.length, text: txt };
        };
        loadEvidence().then((res) => {
          const dl = el("a", { class: "btn quiet small icon-only", href: withTok(evidenceUrl(runId, rel, "?download=1")), title: "Descargar", "aria-label": "Descargar " + name, html: ICON.download });
          if (res.tooLarge) {
            hint.textContent = "Archivo grande (> 512 KiB): usa Descargar para verlo completo.";
            fbody.replaceChildren(el("div", { class: "empty small" }, "Evidencia demasiado grande para vista previa directa. ", dl));
            return;
          }
          const full = String(res.text ?? "");
          const clip = full.length > 1200 ? full.slice(0, 1200) + "\n…" : full;
          const flag = kind === "flag" || isFlagPath(rel);
          hint.textContent = captionEvidence(rel, full);
          const open = el("button", { type: "button", class: "btn quiet small", onclick: (e) => { e.stopPropagation(); openFile(runId, { name, rel, size: res.size || full.length }); } }, "Abrir");
          fbody.replaceChildren(codeBox(clip, { label: String(rel), wrap: true, copyText: full, copyOk: flag ? "Flag copiada" : "Evidencia copiada", actions: [open, dl] }));
        }).catch(() => { fbody.replaceChildren(el("div", { class: "empty small" }, "No se pudo leer " + rel)); });
      };
      det.addEventListener("toggle", () => { if (det.open) fill(); });
      if (idx === 0) { det.open = true; fill(); }
      sec.appendChild(det);
    });
    body.appendChild(sec);
  }
  openModal(f.title || f.id || "Hallazgo", body);
}

// ─── Informe ─────────────────────────────────────────────────────────────────

// Vista editorial del informe: barra de descarga fija, índice lateral (≥ 1100 px) con sección
// activa y texto a 78ch. opts.modal = true para el modal de openReport. Devuelve { node, destroy }.
export function reportView(md, runId, opts = {}) {
  const modal = !!(opts && opts.modal);
  const text = String(md ?? "");
  const node = el("div", { class: "report-layout" + (modal ? " in-modal" : "") });
  const dlBtn = (label, title, fn, icon) => el("button", { type: "button", class: "btn small ghost" + (icon ? " icon" : ""), title, onclick: () => fn(runId), html: (icon ? ICON.download : "") + `<span>${label}</span>` });
  const bar = el("div", { class: "report-bar" },
    el("div", { class: "report-bar-id" },
      el("span", { class: "report-bar-title" }, "Informe"),
      el("span", { class: "report-bar-run", title: runId }, runId)),
    el("div", { class: "report-bar-actions" },
      el("span", { class: "report-bar-lab" }, "Descargar"),
      el("div", { class: "btn-group", role: "group", "aria-label": "Descargar el informe" },
        dlBtn(".zip", "Paquete reproducible: informe + evidencias (.zip)", downloadReportZip, true),
        dlBtn("PDF", "Descargar en PDF", downloadPdf),
        dlBtn("HTML", "Descargar en HTML", downloadReport),
        dlBtn(".md", "Descargar en Markdown", downloadReportMd)),
      copyBtn(text, { label: "Copiar MD", title: "Copiar el informe en Markdown", ok: "Markdown copiado" })));
  const article = el("article", { class: "report md-view report-doc", html: miniMarkdown(text) });
  const cols = el("div", { class: "report-cols" });
  const heads = [...article.querySelectorAll("h2[id], h3[id]")];
  let links = [];
  let mq = null, onMq = null, sc = null, raf = 0, destroyed = false;
  if (heads.length >= 3) {
    cols.classList.add("has-toc");
    const nav = el("nav", { class: "toc-list", "aria-label": "Índice del informe" });
    links = heads.map((h) => {
      const txt = h.textContent.trim();
      const a = el("a", { class: "toc-item lvl-" + h.tagName.slice(1), href: "#" + h.id, title: txt }, txt);
      nav.appendChild(a);
      return a;
    });
    const sum = el("summary", { class: "report-toc-sum" }, "En este informe");
    const box = el("details", { class: "report-toc-box" }, sum, nav);
    cols.appendChild(el("aside", { class: "report-toc" }, box));
    mq = window.matchMedia ? matchMedia("(min-width: 1100px)") : null;
    box.open = mq ? mq.matches : true;
    onMq = () => { box.open = mq.matches; };
    if (mq) { if (mq.addEventListener) mq.addEventListener("change", onMq); else if (mq.addListener) mq.addListener(onMq); }
    // En escritorio el índice siempre está abierto
    sum.addEventListener("click", (e) => { if (mq && mq.matches) e.preventDefault(); });
  }
  cols.appendChild(article);
  node.append(bar, cols);

  const spy = () => {
    raf = 0;
    if (destroyed || !sc || !links.length) return;
    const top = sc.getBoundingClientRect().top;
    const barH = bar.getBoundingClientRect().height || 44;
    const tabH = modal ? 0 : (document.querySelector(".tabnav")?.getBoundingClientRect().height || 44);
    const off = tabH + barH + 36;
    let idx = 0;
    if (sc.scrollHeight > sc.clientHeight + 4 && sc.scrollTop + sc.clientHeight >= sc.scrollHeight - 4) {
      idx = heads.length - 1;
    } else {
      for (let i = 0; i < heads.length; i++) {
        if (heads[i].getBoundingClientRect().top - top <= off) idx = i;
        else break;
      }
    }
    links.forEach((a, i) => {
      const on = i === idx;
      if (a.classList.contains("active") === on) return;
      a.classList.toggle("active", on);
      if (!on) { a.removeAttribute("aria-current"); return; }
      a.setAttribute("aria-current", "location");
      // Si el índice tiene desplazamiento propio, el enlace activo queda a la vista (sin mover #view)
      const toc = a.closest(".report-toc");
      if (toc && toc.scrollHeight > toc.clientHeight) {
        const r = a.getBoundingClientRect(), tr = toc.getBoundingClientRect();
        if (r.top < tr.top || r.bottom > tr.bottom) toc.scrollTop += (r.top - tr.top) - toc.clientHeight / 2;
      }
    });
  };
  const onScroll = () => { if (!raf) raf = requestAnimationFrame(spy); };
  if (links.length) {
    let tries = 0;
    const attach = () => {
      if (destroyed) return;
      if (!node.isConnected) {
        if (tries++ < 20) requestAnimationFrame(attach);
        return;
      }
      sc = node.closest(".modal-body") || document.getElementById("view");
      if (!sc) return;
      sc.addEventListener("scroll", onScroll, { passive: true });
      spy();
    };
    requestAnimationFrame(attach);
  }
  const destroy = () => {
    destroyed = true;
    if (sc) sc.removeEventListener("scroll", onScroll);
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
    if (mq && onMq) { if (mq.removeEventListener) mq.removeEventListener("change", onMq); else if (mq.removeListener) mq.removeListener(onMq); }
  };
  return { node, destroy };
}

export function tabReport(panel, runId) {
  const seq = state.tabSeq;
  let alive = true;
  let sig = null;
  let view = null;
  const load = (first) => {
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/report`).then((r) => {
      if (!alive || state.tabSeq !== seq || !panel.isConnected) return;
      const md = (r && r.markdown) || "";
      if (!first && md === sig) return;
      sig = md;
      keepScroll(() => {
        if (view) { view.destroy(); view = null; }
        panel.innerHTML = "";
        if (!md.trim()) { panel.appendChild(el("div", { class: "empty" }, "Todavía no hay informe. Se escribe al cerrar el run y se alinea solo con Findings y Cuentas.")); return; }
        view = reportView(md, runId);
        panel.appendChild(view.node);
      });
    }).catch((e) => { if (first && alive && state.tabSeq === seq && panel.isConnected) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { alive = false; state.tabSoftRefresh = null; if (view) { view.destroy(); view = null; } };
}

// ─── Conciencia ──────────────────────────────────────────────────────────────

export function conscienceClock(ts) {
  if (!ts) return "";
  const n = Number(ts);
  if (!n) return "";
  const d = new Date(n < 1e12 ? n * 1000 : n);
  if (isNaN(d.getTime())) return "";
  return d.toLocaleTimeString("es-ES", { hour: "2-digit", minute: "2-digit" });
}

export function conscienceNext(c) {
  if (!c || !c.next_ts) return "";
  const n = Number(c.next_ts);
  const ms = n < 1e12 ? n * 1000 : n;
  const when = conscienceClock(c.next_ts);
  const left = typeof c.next_in_s === "number" ? c.next_in_s : Math.round((ms - Date.now()) / 1000);
  if (left <= 20) return when ? "ahora (tocaba " + when + ")" : "ahora";
  return when ? "próxima " + when : "";
}

export function conscienceReviews(c) {
  const n = (c && c.reviews) || 0;
  if (!n) return "";
  return n + (n === 1 ? " revisión" : " revisiones");
}

export function conscienceLabel(c, ended) {
  if (!c) return { val: "—", sub: "sin datos" };
  if (c.enabled === false) return { val: "off", sub: "apagada en todo Aegis" };
  if (c.activa === false && (!ended || !c.reviews)) return { val: "apagada", sub: "por el operador" };
  const next = ended ? "" : conscienceNext(c);
  const reviews = conscienceReviews(c);
  const join = (...parts) => parts.filter(Boolean).join("\n");
  if (ended) {
    if (!c.reviews) return { val: "—", sub: "cerró sin revisiones" };
    const when = conscienceClock(c.last_ts);
    const verdict = verdictInfo(c.last_verdict || "ok").lab;
    return { val: verdict, sub: join(reviews, when ? "última " + when : "") };
  }
  if (c.phase === "idle") return { val: "—", sub: c.next_ts ? "cerró antes de la 1ª" : "aún no programa" };
  if (c.phase === "pending") {
    const when = conscienceClock(c.next_ts);
    const fail = c.fail_n ? ("falló " + c.fail_n + "×; reintento") : "primera revisión";
    return { val: c.fail_n ? "reintento" : "pendiente", sub: when ? fail + " a las " + when : fail };
  }
  if (c.phase === "dead") {
    return { val: "reloj muerto", sub: join("aegis watch (el contenedor sigue)", reviews), cls: "conscience-overdue" };
  }
  if (c.phase === "overdue") {
    const why = c.watcher
      ? (c.last_error || (c.fail_n ? "el modelo no contestó (" + c.fail_n + "×)" : "el modelo no contestó"))
      : "el reloj del host no está vivo";
    return { val: "atrasada", sub: join(why, next || (conscienceClock(c.next_ts) ? "tocaba " + conscienceClock(c.next_ts) : "")), cls: "conscience-overdue" };
  }
  if (c.phase === "stuck") return { val: "CORTE", sub: join(reviews, next) };
  if (c.phase === "repeat" || c.last_verdict === "repeat") return { val: "AVISA", sub: join(reviews, next) };
  if (c.reviews) return { val: verdictInfo(c.last_verdict || "ok").lab, sub: join(reviews, next) };
  return { val: "—", sub: next };
}

export function conscienceKpi(c, ended) {
  const info = conscienceLabel(c, ended);
  return ["conscience", "Conciencia", info.val, info.sub, info.cls || ""];
}

// Veredicto de una revisión → etiqueta y tono (§5.3)
function verdictInfo(v) {
  const s = String(v || "").toLowerCase().trim();
  if (s === "ok" || s === "sigue") return { lab: "SIGUE", tone: "ok" };
  if (["nudge", "steer", "repeat", "avisa"].includes(s)) return { lab: "AVISA", tone: "warn" };
  if (s === "refuse") return { lab: "SALVAGUARDA", tone: "warn" };
  if (["cut", "stuck", "corte"].includes(s)) return { lab: "CORTE", tone: "crit" };
  if (s === "pause") return { lab: "PAUSA", tone: "crit" };
  return { lab: s ? s.toUpperCase() : "—", tone: "info" };
}
// Estado actual de la conciencia → etiqueta y tono
function conscienceState(c, ended) {
  const info = conscienceLabel(c, ended);
  const v = String(info.val || "").toLowerCase().trim();
  let lab, tone;
  if (v === "sigue" || v === "ok") { lab = "SIGUE"; tone = "ok"; }
  else if (v === "avisa") { lab = "AVISA"; tone = "warn"; }
  else if (v === "corte") { lab = "CORTE"; tone = "crit"; }
  else if (v === "atrasada" || v === "reloj muerto") { lab = "ATRASADA"; tone = "warn"; }
  else if (v === "pendiente" || v === "reintento") { lab = "PENDIENTE"; tone = "info"; }
  else if (v === "apagada" || v === "off") { lab = "APAGADA"; tone = "refuted"; }
  else if (!v || v === "—") { lab = "SIN DATOS"; tone = "refuted"; }
  else ({ lab, tone } = verdictInfo(v));
  return { lab, tone, sub: String(info.sub || "").replace(/\n/g, " · ") };
}

const CONSCIENCE_KIND_ES = {
  ok: "",
  sigue: "",
  periodic: "revisión periódica",
  review: "revisión",
  stall: "revisión por pausa de avance",
  stalled: "sin avance",
  repeat: "repetición",
  loop: "bucle",
  nudge: "ajuste",
  steer: "indicación",
  refuse: "salvaguarda",
  cut: "corte",
  stuck: "atasco",
  pause: "pausa",
  manual: "manual",
};
function formatConscienceKind(rawKind, verdictLab) {
  const k = String(rawKind || "").trim().toLowerCase();
  if (!k) return "";
  if (Object.prototype.hasOwnProperty.call(CONSCIENCE_KIND_ES, k)) {
    const label = CONSCIENCE_KIND_ES[k];
    if (!label || label.toUpperCase() === verdictLab) return "";
    if (verdictLab === "SIGUE" && (k === "stall" || k === "stalled" || k === "repeat")) return "revisión periódica";
    return label;
  }
  return k.toUpperCase() === verdictLab ? "" : String(rawKind).trim();
}

// Bloque central de Estado: estado actual, línea de tiempo de revisiones y última revisión.
// Devuelve section.estado-conc (tabState mueve sus hijos al bloque ya montado).
export function conscienceCard(c, brief, ended, runId) {
  const st = conscienceState(c, ended);
  const sec = el("section", { class: "estado-conc", "data-block": "conciencia" });
  sec.appendChild(el("div", { class: "conc-head" },
    el("h3", { class: "tabsec" }, "Conciencia"),
    el("span", { class: "badge tone-" + st.tone }, st.lab),
    st.sub ? el("span", { class: "conc-next" }, st.sub) : null));
  const hist = (c && c.history) || [];
  if (hist.length) {
    const ol = el("ol", { class: "timeline" });
    for (const h of hist.slice().reverse()) {
      const v = verdictInfo(h.action || h.verdict);
      const kind = formatConscienceKind(h.kind, v.lab);
      ol.appendChild(el("li", { class: "tl-item tone-" + v.tone },
        el("span", { class: "tl-dot", "aria-hidden": "true" }),
        el("div", { class: "tl-card" },
          el("div", { class: "tl-top" },
            el("span", { class: "badge tone-" + v.tone }, v.lab),
            el("time", { class: "tl-time" }, fmtTs(h.iso || h.ts)),
            kind ? el("span", { class: "tl-kind" }, kind) : null),
          h.what ? el("p", { class: "tl-what" }, String(h.what)) : null)));
    }
    sec.appendChild(ol);
  }
  const cleanBrief = String(brief || "").replace(/^\s*#{0,6}\s*conscienc[eia]+\s*$/gim, "").replace(/^\s+/, "");
  if (cleanBrief.trim()) {
    const det = el("details", { class: "fold conc-brief" },
      el("summary", { class: "fold-sum" }, el("span", { class: "fold-title" }, "Última revisión, completa")),
      el("div", { class: "fold-body" }, el("div", { class: "report md-view", html: miniMarkdown(cleanBrief) })));
    keepOpen(det, `${runId || "run"}:estado:brief`, cleanBrief.length <= 600);
    sec.appendChild(det);
  } else {
    let note;
    if (ended) note = st.sub || "Sin revisiones en este run.";
    else if (c && c.phase === "pending") {
      note = c.fail_n
        ? ("El juez falló" + (c.last_error ? " (" + c.last_error + ")" : "") + ". Reintento automático en unos minutos.")
        : "La primera revisión es a los 20 minutos. El veredicto sale aquí y en la consola (marca cian a la izquierda).";
    } else if (c && (c.phase === "overdue" || c.phase === "dead")) {
      const extra = c.last_error ? " Último error: " + c.last_error + "." : "";
      note = "Debería haber revisado ya." + extra + " Si el reloj del host no está vivo, usa Reenganchar en la cabecera (o aegis watch).";
    } else note = "Todavía no hay revisión. Cuando salte, el veredicto aparece aquí y en la consola.";
    sec.appendChild(el("p", { class: "conc-note" }, note));
  }
  return sec;
}

// ─── Estado ──────────────────────────────────────────────────────────────────

const HYP_STATUS = {
  viva: ["viva", "accent"], live: ["viva", "accent"],
  bloqueada: ["bloqueada", "warn"], blocked: ["bloqueada", "warn"],
  ganada: ["confirmada", "ok"], won: ["confirmada", "ok"], confirmada: ["confirmada", "ok"],
  cerrada: ["cerrada", "info"], closed: ["cerrada", "info"],
  muerta: ["descartada", "refuted"], dead: ["descartada", "refuted"], descartada: ["descartada", "refuted"],
};
const TRIED_MAX = 300;

function buildNow(nb, md, isLive) {
  const next = String(nb.next_move || "").trim();
  const metaKids = [
    nb.phase ? mi("Fase", nb.phase) : null,
    (nb.layer != null && nb.layer !== "") ? mi("Nivel", nb.layer) : null,
    nb.updated ? mi("Actualizado", fmtTs(nb.updated) || nb.updated) : null,
  ].filter(Boolean);
  const topNodes = [];
  if (isLive) {
    topNodes.push(el("div", { class: "next-card" },
      el("div", { class: "next-card-lab" }, "Siguiente paso"),
      el("p", { class: "next-card-text" + (next ? "" : " is-empty") }, next || "El agente todavía no ha indicado su siguiente paso."),
      metaKids.length ? el("div", { class: "next-card-meta metaline" }, ...metaKids) : null));
  } else if (metaKids.length) {
    topNodes.push(el("div", { class: "state-closed-meta metaline" }, ...metaKids));
  }
  const has = !!String(md || "").trim();
  const doc = el("div", { class: "state-doc" },
    el("div", { class: "state-doc-head" },
      el("h3", { class: "tabsec" }, "Estado actual"),
      has ? el("div", { class: "tabsec-end" }, copyBtn(md, { label: "Copiar", ok: "Estado copiado" })) : null),
    has ? el("div", { class: "report md-view state-doc-body", html: miniMarkdown(md) })
      : el("div", { class: "empty small" }, "El agente todavía no ha escrito su estado."));
  topNodes.push(doc);
  return topNodes;
}

function buildDiag(nb) {
  const hyps = nb.hypotheses || [];
  const loops = nb.loops || [];
  const tried = nb.tried || [];
  const nodes = [];
  nodes.push(el("h4", { class: "diag-h" }, "Hipótesis", el("span", { class: "tabsec-n" }, String(hyps.length))));
  if (!hyps.length) nodes.push(el("div", { class: "empty small" }, "Todavía no hay hipótesis registradas."));
  else {
    const list = el("div", { class: "hyp-list" });
    for (const h of hyps) {
      const [lab, tone] = HYP_STATUS[String(h.status || "viva").toLowerCase()] || [String(h.status || "viva"), "info"];
      const fails = Number(h.fails) || 0;
      list.appendChild(el("div", { class: "hyp st-" + lab },
        el("span", { class: "badge tone-" + tone }, lab),
        el("span", { class: "hyp-text" }, h.text || ""),
        fails > 0 ? el("span", { class: "hyp-fails" }, plural(fails, "fallo", "fallos")) : el("span", {})));
    }
    nodes.push(list);
  }
  if (loops.length) {
    nodes.push(el("h4", { class: "diag-h" }, "Avisos de repetición", el("span", { class: "tabsec-n" }, String(loops.length))));
    const list = el("div", { class: "loop-list" });
    for (const l of loops) {
      list.appendChild(el("div", { class: "loop" },
        el("code", { class: "loop-cls" }, l.cls || "?"),
        el("span", { class: "badge tone-warn" }, "×" + (l.count || 0)),
        l.ts ? el("time", { class: "tl-time" }, fmtTs(l.ts)) : null));
    }
    nodes.push(list);
  }
  nodes.push(el("h4", { class: "diag-h" }, "Intentos registrados", el("span", { class: "tabsec-n" }, String(tried.length))));
  if (!tried.length) nodes.push(el("div", { class: "empty small" }, "Todavía no hay intentos registrados."));
  else {
    const rows = tried.slice().reverse().slice(0, TRIED_MAX);
    const tb = el("tbody", {});
    for (const t of rows) {
      const argv = String(t.argv || "");
      tb.appendChild(el("tr", {},
        el("td", { class: "cell-time" }, fmtTs(t.ts)),
        el("td", {}, t.kind || ""),
        el("td", { class: "cell-cmd" }, el("div", { class: "cmd-cell" },
          el("code", { class: "cmd-text" }, argv),
          argv.trim() ? copyBtn(argv, { className: "on-hover", title: "Copiar comando", ok: "Comando copiado" }) : null))));
    }
    nodes.push(el("table", { class: "dtable tried-table" },
      el("thead", {}, el("tr", {}, ...["Hora", "Tipo", "Comando"].map((h) => el("th", {}, h)))), tb));
    if (tried.length > TRIED_MAX) nodes.push(el("p", { class: "hint" }, `Se muestran los ${TRIED_MAX} más recientes de ${tried.length}.`));
  }
  const hint = [plural(hyps.length, "hipótesis", "hipótesis"), plural(loops.length, "aviso de repetición", "avisos de repetición"), plural(tried.length, "intento", "intentos")].join(" · ");
  return { nodes, hint };
}

// Panel unificado: situación actual (arriba), conciencia (centro) y diagnóstico interno plegado (abajo).
// Se monta una vez; cada refresco solo repinta el bloque cuya firma cambió.
export function tabState(panel, runId, run) {
  const seq = state.tabSeq;
  run = run || { run_id: runId };
  const root = el("div", { class: "estado" });
  const now = el("section", { class: "estado-now", "data-block": "now" });
  const conc = el("section", { class: "estado-conc", "data-block": "conciencia" });
  const diagHint = el("span", { class: "fold-hint" });
  const diagBody = el("div", { class: "fold-body" });
  const diag = el("details", { class: "fold estado-diag", "data-block": "diag" },
    el("summary", { class: "fold-sum" }, el("span", { class: "fold-title" }, "Diagnóstico interno"), diagHint),
    diagBody);
  keepOpen(diag, `${runId}:estado:diag`, false);
  root.append(now, conc, diag);
  let md = "";
  let sigNow = null, sigConc = null, sigDiag = null;
  const paint = () => {
    const nb = (run.mission && run.mission.notebook) || {};
    const sN = JSON.stringify([!!run.live, nb.next_move || "", nb.phase || "", nb.layer ?? "", nb.updated || "", md]);
    const consStable = run.conscience ? { ...run.conscience, next_in_s: undefined } : null;
    const sC = JSON.stringify([consStable, run.conscience_md || "", !!run.live]);
    const sD = JSON.stringify([nb.hypotheses || [], nb.loops || [], nb.tried || []]);
    keepScroll(() => {
      if (root.parentNode !== panel) { panel.innerHTML = ""; panel.appendChild(root); }
      if (sN !== sigNow) { sigNow = sN; now.replaceChildren(...buildNow(nb, md, !!run.live)); }
      if (sC !== sigConc) {
        sigConc = sC;
        const card = conscienceCard(run.conscience, run.conscience_md, !run.live, runId);
        conc.replaceChildren(...card.childNodes);
      } else if (conc.firstChild) {
        // Actualiza solo el subtítulo temporal in-place sin desmontar <details> ni perder el foco
        const st = conscienceState(run.conscience, !run.live);
        const headEl = conc.querySelector(".conc-head");
        let nextEl = conc.querySelector(".conc-next");
        if (st.sub) {
          if (!nextEl && headEl) { nextEl = el("span", { class: "conc-next" }); headEl.appendChild(nextEl); }
          if (nextEl && nextEl.textContent !== st.sub) nextEl.textContent = st.sub;
        } else if (nextEl) {
          nextEl.remove();
        }
      }
      if (sD !== sigDiag) {
        sigDiag = sD;
        const d = buildDiag(nb);
        diagHint.textContent = d.hint;
        diagBody.replaceChildren(...d.nodes);
      }
    });
  };
  const load = (first) => {
    if (first) panel.appendChild(loadingBox());
    Promise.all([
      api.get(`/api/runs/${runId}/state`).catch(() => ({ markdown: "" })),
      run.mission ? Promise.resolve(null) : api.get(`/api/runs/${runId}`).catch(() => null),
    ]).then(([st, r]) => {
      if (state.tabSeq !== seq) return;
      md = (st && st.markdown) || "";
      if (r) {
        run.mission = r.mission || run.mission;
        run.conscience = r.conscience || run.conscience;
        if (r.conscience_md != null) run.conscience_md = r.conscience_md;
        if (run.live == null) run.live = r.live;
      }
      paint();
    }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}
