import { $, ICON, KPI_HELP, api, copyBtn, copyToClipboard, el, fmtDur, fmtTs, num, runTitle, state, targetStr, toast } from "./lib.js";
import { refreshHeader, setView } from "./shell.js";
import { canResume, copyPrompt, costCaption, ctfChip, ctfFlagScore, deleteRuns, displayElapsed, fmtRunWhen, isClosing, isCtf, isDocGrace, isSubscriptionRun, numCompact, operatorNote, paintLiveChip, resumeEndedRun, showAccounts, sshChip, statusBadge, timeCaption, tokenCaption } from "./runinfo.js";
import { tabConsole } from "./console.js";
import { conscienceKpi, tabChain, tabCommands, tabFiles, tabFindings, tabIdentities, tabNetwork, tabReport, tabState } from "./tabs.js";
import { openReport } from "./historial.js";
import { abortRunWithReport, openConfirm, renameRun } from "./modals.js";

// Iconos locales (no se toca ICON de lib.js)
const IC_X = '<svg viewBox="0 0 24 24" class="ic"><path d="M6 6l12 12M18 6L6 18"/></svg>';
const IC_SHIELD = ICON.shield.replace("<svg ", '<svg class="ic" ');
const shortModel = (m) => String(m || "?").split("/").pop() || "?";
const SEV_KEYS = ["critical", "high", "medium", "low", "info"];
// Alias de ruta: pestañas que ya no existen
const TAB_ALIAS = { cuaderno: "estado" };

export function renderRunDetail(view, run) {
  const runId = run.run_id;
  const isLive = !!run.live;
  state._ctfView = isCtf(run);
  const wrap = el("div", { class: "run-detail" });
  const head = el("div", { class: "rd-chrome" });
  const missionHost = el("div", { class: "mission-stack" });
  const tabsHost = el("div", { class: "tabs" });
  wrap.appendChild(head); wrap.appendChild(missionHost); wrap.appendChild(tabsHost);
  view.appendChild(wrap);

  let lastLive = !!run.live;
  let lastPaused = !!(run.paused || run.pause_reason);
  let lastClosing = isClosing(run);
  let elapsedBase = Number((run.stats && run.stats.elapsed) || 0);
  let elapsedAt = Date.now();
  let ctl = null;

  // La cabecera se rehace al cambiar pausa, cierre o fase de la conciencia: lo escrito en Steer
  // (texto, cursor y foco) se conserva
  const paintHead = (r) => {
    const antes = head.querySelector("#steer-in");
    const guardado = antes ? { v: antes.value, foco: document.activeElement === antes, a: antes.selectionStart, b: antes.selectionEnd } : null;
    const selAntes = head.querySelector("#steer-model");
    const modelo = selAntes ? selAntes.value : "";
    pintarCabeza(r);
    const ahora = head.querySelector("#steer-in");
    const selAhora = head.querySelector("#steer-model");
    if (selAhora && modelo && [...selAhora.options].some((o) => o.value === modelo)) selAhora.value = modelo;
    if (guardado && ahora && guardado.v) {
      ahora.value = guardado.v;
      if (guardado.foco) { ahora.focus({ preventScroll: true }); try { ahora.setSelectionRange(guardado.a, guardado.b); } catch {} }
    } else if (guardado && ahora && guardado.foco) ahora.focus({ preventScroll: true });
  };

  const accion = (cls, icon, label, fn, title) => el("button", {
    type: "button",
    class: "btn small icon " + cls,
    "aria-label": label,
    title: title || label,
    html: icon + `<span>${label}</span>`,
    onclick: fn,
  });

  const pintarCabeza = (r) => {
    head.innerHTML = "";
    const title = runTitle(r);
    state._runLabel = title;
    const crumb = $("#crumb-run");
    if (crumb) crumb.textContent = state._runLabel;
    const targets = (r.targets || []).map(targetStr).filter(Boolean).join(", ");

    // Nivel 1: Pausar/Reanudar/Retomar y Cancelar · Nivel 2: Conciencia, Reenganchar · Nivel 3: Informe · Nivel 4: iconos
    const controls = el("div", { class: "rd-controls" });
    if (r.live) {
      if (r.paused) {
        controls.appendChild(accion("", ICON.play, "Reanudar", async () => { try { await api.post(`/api/runs/${runId}/unpause`); toast("Run reanudado", "ok"); refreshHeader(); reload(); } catch (e) { toast(e.message, "err"); } }));
      } else {
        controls.appendChild(accion("warnbtn", ICON.pause, "Pausar", async () => { try { await api.post(`/api/runs/${runId}/pause`); toast("Run en pausa", "ok"); refreshHeader(); reload(); } catch (e) { toast(e.message, "err"); } }));
      }
      const closing = isDocGrace(r);
      controls.appendChild(accion("danger", ICON.stop, closing ? "Cortar ya" : "Cancelar", async () => {
        const msg = closing
          ? `Se corta ya el run ${runId}: se destruye el contenedor y se genera el informe con lo que haya en disco.`
          : `Comprobador (cualquier modelo): revisa consola y disco, corrige o borra fichas y cuentas, y redacta el informe. Cierra al terminar (tope 8 min). Cancelar otra vez corta ya.`;
        if (await openConfirm({ title: closing ? "Cortar ya" : "Cancelar run", message: msg, okLabel: closing ? "Sí, cortar ya" : "Sí, cerrar y documentar", cancelLabel: "Volver", danger: true })) {
          await abortRunWithReport(runId, { force: closing });
        }
      }));
      // Encender o apagar la conciencia con el run en marcha (no si está apagada en todo Aegis)
      const cc = r.conscience || {};
      if (cc.enabled !== false) {
        const activa = cc.activa !== false;
        const texto = activa ? "Conciencia: activa" : "Conciencia: apagada";
        const ayuda = activa
          ? "Apagarla: sin revisiones ni cortes por atasco. Siguen el timeout, el respaldo, Steer, Cancelar y la comprobación de hallazgos."
          : "Encenderla: vuelve a revisar el run (la primera revisión, en 12 min).";
        const b = el("button", {
          type: "button",
          class: "btn small ghost icon cc-toggle" + (activa ? "" : " off"),
          "aria-pressed": activa ? "true" : "false",
          "aria-label": texto,
          title: texto + ". " + ayuda,
          html: IC_SHIELD + `<span>Conciencia</span><span class="cc-state">${activa ? "activa" : "apagada"}</span>`,
        });
        b.addEventListener("click", async () => {
          b.setAttribute("disabled", "");
          try {
            await api.post(`/api/runs/${runId}/conscience`, { activa: !activa });
            toast(activa
              ? (r.paused ? "Conciencia apagada. El run sigue en pausa: pulsa Reanudar." : "Conciencia apagada")
              : "Conciencia activada: primera revisión en 12 min", "ok");
            refreshHeader(); reload();
          } catch (e) { toast(e.message, "err"); b.removeAttribute("disabled"); }
        });
        controls.appendChild(b);
      }
      if (r.conscience && r.conscience.phase === "dead") {
        controls.appendChild(accion("warnbtn", ICON.refresh, "Reenganchar", async () => { try { const out = await api.post(`/api/runs/${runId}/watch`); toast(out && out.already ? "El reloj ya estaba vivo" : "Reloj reenganchado", "ok"); refreshHeader(); reload(); } catch (e) { toast(e.message, "err"); } }));
      }
    } else if (canResume(r)) {
      controls.appendChild(accion("", ICON.play, "Retomar", async () => { try { await resumeEndedRun(r); } catch (e) { toast(e.message, "err"); } }));
    }
    controls.appendChild(el("span", { class: "rd-controls-sep", "aria-hidden": "true" }));
    controls.appendChild(accion("ghost", ICON.doc, "Informe", () => openReport(runId)));
    controls.appendChild(el("button", { type: "button", class: "btn small quiet icon-only", title: "Renombrar", "aria-label": "Renombrar run", html: ICON.edit, onclick: async () => { if (await renameRun(runId, r.title || "")) { refreshHeader(); reload(); } } }));
    if (!r.live) {
      controls.appendChild(el("button", { type: "button", class: "btn small quiet danger icon-only", title: "Borrar run", "aria-label": "Borrar run", html: ICON.trash, onclick: async (e) => { e.stopPropagation(); try { const out = await deleteRuns([runId], [runTitle(r) || runId]); if (out && (out.deleted || []).includes(runId)) setView("operar"); } catch (err) { toast(err.message, "err"); } } }));
    }

    const harnessHelp = "Harness: el cerebro que corre en el sandbox (OpenCode / Codex / Claude Code / Cursor)."
      + (r.harness === "codex" ? " Sin estado: vive del disco." : "");
    const pair = (k, v, help, vCls) => el("span", { class: "mi", title: help || null }, el("span", { class: "mi-k" }, k), el("span", { class: "mi-v" + (vCls ? " " + vCls : "") }, v));
    const note = operatorNote(r);
    const chips = [
      ctfChip(r),
      sshChip(r),
      note ? el("button", { type: "button", class: "chip link note-chip", title: note, onclick: (e) => copyPrompt(e, note) }, "Prompt") : null,
      (r.inbox_count > 0) ? el("button", { type: "button", class: "chip link", title: "Archivos que se adjuntaron al lanzar este run. Abre la pestaña Archivos.", onclick: () => { try { if (ctl) ctl.show("archivos"); } catch {} } }, `${r.inbox_count} ${r.inbox_count === 1 ? "anexo" : "anexos"}`) : null,
    ].filter(Boolean);
    const backup = r.backup_model
      ? pair(r.backup_used ? "usando respaldo" : "respaldo",
        (r.backup_harness && r.backup_harness !== r.harness ? r.backup_harness + "/" : "") + shortModel(r.backup_model),
        "Modelo de respaldo: entra si el principal se queda sin crédito o sesión, se cae o lo corta una salvaguarda. Se queda el resto del run.")
      : null;

    head.appendChild(el("div", { class: "rd-head" },
      el("div", { class: "rd-title" }, el("h1", { title }, title), statusBadge(r)),
      controls,
      el("div", { class: "rd-meta metaline" },
        el("span", { class: "mi" }, fmtRunWhen(r)),
        el("button", { type: "button", class: "mi mono rd-id", title: "Copiar el id del run", onclick: () => copyToClipboard(runId, "Id copiado") }, runId),
        targets && targets !== title ? el("span", { class: "mi mono rd-target", title: targets }, targets) : null,
        pair("harness", r.harness || "opencode", harnessHelp),
        pair("modo", r.mode || "?", "Modo de operación: full / assess / recon / net (marca hasta dónde puede llegar el agente)."),
        pair("modelo", shortModel(r.model), r.model || "", "accent"),
        backup,
        chips.length ? el("span", { class: "rd-chips" }, ...chips) : null,
      ),
    ));

    if (r.live) {
      const inp = el("input", { type: "text", id: "steer-in", placeholder: "Escribe una orden para el agente…", "aria-label": "Orden para el agente", autocomplete: "off" });
      const sel = el("select", { class: "steer-sel", id: "steer-model", "aria-label": "Modelo para la orden", title: "Con qué modelo continuar. «auto» respeta el modelo actual; elegir uno lo fija para los turnos siguientes." },
        el("option", { value: "" }, "auto"),
        el("option", { value: "primary" }, shortModel(r.model)),
      );
      if (r.backup_model) sel.appendChild(el("option", { value: "backup" }, "respaldo: " + shortModel(r.backup_model)));
      const send = async () => {
        const t = (inp.value || "").trim();
        if (!t) { inp.focus(); return; }
        try {
          await api.post(`/api/runs/${runId}/steer`, { text: t, model: sel.value || "" });
          inp.value = "";
          const how = sel.value === "primary" ? " (sigo en principal)" : sel.value === "backup" ? " (paso al respaldo)" : "";
          toast("Orden enviada: corto el turno y entra ahora" + how, "ok");
        } catch (e) { toast(e.message, "err"); }
      };
      inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); send(); } });
      head.appendChild(el("div", { class: "steer-row" },
        el("span", { class: "steer-lab", "aria-hidden": "true" }, "Steer"),
        sel,
        inp,
        el("button", { type: "button", class: "btn small steer-send", title: "Corta el turno del agente y le mete tu orden ahora mismo.", onclick: send }, "Enviar"),
      ));
    }
  };

  const fmtMem = (b) => {
    b = Number(b) || 0;
    if (b >= 1073741824) {
      const g = b / 1073741824;
      const nice = Math.abs(g - Math.round(g)) < 0.05 ? String(Math.round(g)) : g.toFixed(1);
      return nice + " GiB";
    }
    if (b >= 1048576) return Math.round(b / 1048576) + " MiB";
    if (b >= 1024) return Math.round(b / 1024) + " KiB";
    return b ? String(b) : "—";
  };
  const fmtRam = (s) => {
    const used = fmtMem(s.mem_bytes);
    const lim = Number(s.mem_limit_bytes) || 0;
    return lim ? used + " / " + fmtMem(lim) : used;
  };
  const fmtCpu = (s) => {
    // cpu_cores; si no, cpu_pct/100 (100 = 1 núcleo). Formato used / techo.
    const lim = Number(s.cpu_limit) > 0 ? Number(s.cpu_limit) : 4;
    let cores;
    if (s.cpu_cores != null && s.cpu_cores !== "") cores = Number(s.cpu_cores);
    else cores = (Number(s.cpu_pct) || 0) / 100;
    if (!Number.isFinite(cores) || cores < 0) cores = 0;
    const used = cores < 0.05 ? "0" : (cores < 1 ? cores.toFixed(2) : cores.toFixed(1));
    return used + " / " + String(Math.round(lim)) + " CPU";
  };

  // Tira «Contrato CTF»: una línea; solo se repinta si cambian las flags (no pierde «Copiado» ni el hover)
  const ctfFlag = (s) => {
    const name = String(s.match || s.kind || "flag");
    if (s.found) {
      const val = String(s.value || "");
      const meta = [name, s.ts ? fmtTs(s.ts) : "", s.finding || ""].filter(Boolean).join(" · ");
      return el("div", { class: "ctf-flag got", title: meta },
        el("span", { class: "ctf-flag-mark", "aria-hidden": "true", html: ICON.check }),
        el("span", { class: "sr-only" }, "capturada"),
        el("span", { class: "ctf-flag-name" }, name),
        val ? el("code", { class: "ctf-flag-val", title: val }, val) : el("span", { class: "ctf-flag-val pending" }, "sin valor"),
        val ? copyBtn(val, { title: "Copiar flag", ok: "Flag copiada" }) : null);
    }
    return el("div", { class: "ctf-flag", title: name + " · pendiente" },
      el("span", { class: "ctf-flag-mark", "aria-hidden": "true", html: IC_X }),
      el("span", { class: "sr-only" }, "pendiente"),
      el("span", { class: "ctf-flag-name" }, name),
      el("span", { class: "ctf-flag-val pending" }, "pendiente"));
  };
  const paintCtfStrip = (r) => {
    const cur = missionHost.querySelector(".ctf-strip");
    if (!isCtf(r)) { if (cur) cur.remove(); missionHost._ctfSig = null; return; }
    const prog = (r.mission && r.mission.ctf) || null;
    const slots = (prog && prog.slots) || [];
    const fallback = (r.ctf_flags || []).map((m) => ({ match: m, found: false, value: "", ts: "", finding: "", kind: /root|proof/i.test(m) ? "root" : "user" }));
    const list = slots.length ? slots : fallback;
    const total = prog ? (Number(prog.total) || list.length) : ((r.ctf_flags || []).length || 2);
    const got = prog ? (Number(prog.got) || 0) : list.filter((s) => s.found).length;
    const sig = JSON.stringify([got, total, list]);
    if (cur && missionHost._ctfSig === sig) return;
    missionHost._ctfSig = sig;
    const strip = el("div", { class: "ctf-strip", role: "group", "aria-label": "Contrato CTF" },
      el("span", { class: "ctf-strip-lab" }, "Contrato CTF"),
      el("span", { class: "ctf-strip-count" + (total > 0 && got >= total ? " done" : "") }, got + "/" + total),
      el("div", { class: "ctf-strip-flags" }, ...list.map(ctfFlag)));
    if (cur) cur.replaceWith(strip);
    else missionHost.insertBefore(strip, missionHost.firstChild);
  };

  // Subtexto en una línea (la conciencia trae saltos); el texto completo va al title
  const oneLine = (sub) => String(sub || "").replace(/\n/g, " · ");

  const paintKpis = (s, r) => {
    s = s || {};
    r = r || run;
    const tok = s.tokens || {};
    const tokTotal = (Number(tok.in) || 0) + (Number(tok.out) || 0);
    const sev = s.findings_by_severity || {};
    const jobs = s.jobs || r.jobs || {};
    const jobKeys = Object.keys(jobs).filter((k) => jobs[k] && (typeof jobs[k] !== "object" || jobs[k].status));
    const jobLabel = jobKeys.length
      ? jobKeys.slice(0, 3).map((k) => {
          const v = jobs[k];
          const st = (v && v.status) || v;
          return k + (st && st !== true ? "=" + st : "");
        }).join(" · ")
      : "ninguno";
    const orphans = s.orphans || [];
    const showCost = Number(s.cost || 0) > 0 && !isSubscriptionRun(r);
    const nb = (r.mission && r.mission.notebook) || {};
    const hyps = nb.hypotheses || [];
    const viva = hyps.filter((h) => (h.status || "viva") === "viva").length;
    const cons = conscienceKpi(r.conscience, !r.live);
    // [clave, etiqueta, valor, subtexto, clase extra, title]
    const missionRows = [
      ["tiempo", "Tiempo", fmtDur(displayElapsed(r)), timeCaption(r), "", KPI_HELP.tiempo],
      ["tokens", "Tokens", numCompact(tokTotal), tokenCaption(tok), "", (KPI_HELP.tokens || "") + " " + num(tokTotal)],
      showCost ? ["coste", "Coste", "$" + Number(s.cost || 0).toFixed(3), costCaption(r, s), "", KPI_HELP.coste || "Coste estimado del run."] : null,
      isCtf(r) ? ["flags", "Flags", ctfFlagScore(r), "contrato", "", KPI_HELP.flags] : null,
      showAccounts(r) ? (() => {
        const ids = nb.identities || [];
        const nComp = ids.filter((i) => i.status === "compromised").length;
        const nEnum = ids.filter((i) => i.status !== "compromised").length;
        return ["cuentas", "Cuentas", nEnum ? (nComp + " · " + nEnum) : num(nComp), nEnum ? "enum." : "", "", KPI_HELP.cuentas];
      })() : null,
      ["hyps", "Hipótesis", hyps.length ? (viva + "/" + hyps.length) : "0", viva ? "vivas" : "", "", KPI_HELP.hyps],
      ["findings", "Findings", num((s.findings_proven || 0) + (s.findings_suspected || 0)), `P${s.findings_proven || 0} · S${s.findings_suspected || 0}`, "", KPI_HELP.findings],
      ["cmds", "Comandos", num(s.commands_count), "", "", KPI_HELP.cmds],
      [cons[0], cons[1], cons[2], cons[3], cons[4], (KPI_HELP.conscience || "") + (cons[3] ? " " + oneLine(cons[3]) : "")],
    ].filter(Boolean);
    const sysRows = [
      ["ram", "RAM / CPU", fmtRam(s), [fmtCpu(s), s.pids ? s.pids + " pids" : ""].filter(Boolean).join(" · "), "", ""],
      ["jobs", "Jobs", String(jobKeys.length || "0"), jobLabel, "", ""],
      ["orphans", "Huérfanos", String(orphans.length || "0"), orphans.length ? orphans.length + " procesos" : "ninguno", "", ""],
      ["red", "Red", num(s.net_destinations_unique), "destinos", "", ""],
    ];
    paintCtfStrip(r);

    const applyTiles = (host, rows) => {
      if (!host) return;
      for (const [key, , val, sub, extraCls, title] of rows) {
        if (key === "tiempo" && lastLive) continue;   // en vivo lo lleva tickClock
        const node = host.querySelector(`[data-kpi="${key}"]`);
        if (!node) continue;
        node.classList.toggle("conscience-overdue", key === "conscience" && extraCls === "conscience-overdue");
        if (key === "tokens") node.classList.toggle("hidden", tokTotal === 0);
        const v = node.querySelector(".k-val");
        if (v) v.textContent = String(val);
        const sn = node.querySelector(".k-sub");
        if (sn) sn.textContent = oneLine(sub);
        if (title) node.title = title;
      }
    };
    const keysSig = missionRows.map((x) => x[0]).join(",");
    const deck = missionHost.querySelector(".kpi-deck");
    if (deck && missionHost._kpiKeys === keysSig) {
      applyTiles(deck.querySelector("[data-band=mission]"), missionRows);
      applyTiles(deck.querySelector("[data-band=system]"), sysRows);
      const sevRow = deck.querySelector("[data-kpi=sev] .sev-row");
      if (sevRow) {
        for (const k of SEV_KEYS) {
          const b = sevRow.querySelector(".sev." + k + " b");
          if (b) b.textContent = String(sev[k] || 0);
        }
      }
      return;
    }
    // Primera vez (o cambia el juego de teselas): se construye la banda entera
    missionHost._kpiKeys = keysSig;
    const tile = (key, label, val, sub, extraCls, title) => el("div", {
      class: "kpi" + (extraCls ? " " + extraCls : "") + (key === "tokens" && tokTotal === 0 ? " hidden" : ""),
      "data-kpi": key,
      title: title || KPI_HELP[key] || null,
    }, el("div", { class: "k-label" }, label), el("div", { class: "k-val" }, String(val)), el("div", { class: "k-sub" }, oneLine(sub)));
    const sevTile = el("div", { class: "kpi", "data-kpi": "sev", title: KPI_HELP.sev || null },
      el("div", { class: "k-label" }, "Severidad"),
      el("div", { class: "sev-row" }, ...SEV_KEYS.map((k) => el("span", { class: "sev " + k }, k[0].toUpperCase(), el("b", {}, String(sev[k] || 0))))));
    const sysOpen = !!state.sysOpen;
    const mobOpen = !!state.kpiMobOpen;
    const mobToggle = el("button", { type: "button", class: "kpi-mob-toggle", "aria-expanded": mobOpen ? "true" : "false", title: "Mostrar u ocultar todos los indicadores" }, mobOpen ? "Menos" : "Más");
    const sysToggle = el("button", { type: "button", class: "kpi-sys-toggle", "aria-expanded": sysOpen ? "true" : "false", "aria-controls": "kpi-system", title: "RAM, CPU, jobs, huérfanos y red del sandbox" }, "Sistema");
    const sysBand = el("div", { class: "kpi-band system" + (sysOpen ? "" : " collapsed"), "data-band": "system", id: "kpi-system" },
      el("div", { class: "kpis" }, ...sysRows.map((row) => tile(...row))));
    sysToggle.addEventListener("click", () => {
      const open = sysBand.classList.contains("collapsed");
      sysBand.classList.toggle("collapsed", !open);
      sysToggle.setAttribute("aria-expanded", open ? "true" : "false");
      state.sysOpen = open;
    });
    const fresh = el("div", { class: "kpi-deck" + (mobOpen ? "" : " mob-collapsed") },
      el("div", { class: "kpi-band", "data-band": "mission" },
        el("div", { class: "kpi-band-head" },
          el("span", { class: "kpi-band-lab" }, "Misión"),
          el("span", { class: "kpi-band-actions" }, mobToggle, sysToggle)),
        el("div", { class: "kpis" }, ...missionRows.map((row) => tile(...row)), sevTile)),
      sysBand);
    mobToggle.addEventListener("click", () => {
      const open = fresh.classList.contains("mob-collapsed");
      fresh.classList.toggle("mob-collapsed", !open);
      mobToggle.setAttribute("aria-expanded", open ? "true" : "false");
      mobToggle.textContent = open ? "Menos" : "Más";
      state.kpiMobOpen = open;
    });
    if (deck) deck.replaceWith(fresh);
    else missionHost.appendChild(fresh);
  };

  paintHead(run);
  paintKpis(run.stats || {}, run);

  const tabs = [
    { id: "consola", label: "Consola", group: "primary", render: (p) => tabConsole(p, runId, isLive) },
    { id: "findings", label: "Findings", group: "primary", render: (p) => tabFindings(p, runId, isCtf(run)) },
    showAccounts(run) ? { id: "cuentas", label: "Cuentas", group: "primary", render: (p) => tabIdentities(p, run) } : null,
    { id: "informe", label: "Informe", group: "primary", render: (p) => tabReport(p, runId) },
    { id: "cadena", label: "Cadena", group: "secondary", render: (p) => tabChain(p, run) },
    { id: "red", label: "Red", group: "secondary", render: (p) => tabNetwork(p, runId, run) },
    { id: "comandos", label: "Comandos", group: "secondary", render: (p) => tabCommands(p, runId) },
    { id: "archivos", label: "Archivos", group: "secondary", render: (p) => tabFiles(p, runId, isCtf(run)) },
    { id: "estado", label: "Estado", group: "secondary", render: (p) => tabState(p, runId, run) },
  ].filter(Boolean);
  ctl = makeTabs(tabsHost, tabs);
  const countCompromised = (r) => ((((r && r.mission && r.mission.notebook) || {}).identities) || []).filter((i) => i.status === "compromised").length;
  const paintCounts = (r) => {
    const s = (r && r.stats) || {};
    ctl.setExtra("findings", (s.findings_proven || 0) + (s.findings_suspected || 0) || "");
    ctl.setExtra("cuentas", countCompromised(r) || "");
    ctl.setExtra("archivos", (r && r.inbox_count > 0) ? String(r.inbox_count) : "");
  };
  paintCounts(run);
  const want = TAB_ALIAS[state.routeTab] || state.routeTab;
  const wantTab = want && tabs.some((t) => t.id === want) ? want : "consola";
  ctl.show(wantTab);

  // Alto de la cabecera → --rd-chrome-h: la consola llena exactamente lo que queda de pantalla
  if (state.es._chromeObs) { try { state.es._chromeObs.close(); } catch {} }
  const medir = () => {
    if (!wrap.isConnected) return;
    const h = Math.max(0, Math.round(tabsHost.getBoundingClientRect().top - wrap.getBoundingClientRect().top));
    wrap.style.setProperty("--rd-chrome-h", h + "px");
  };
  let ro = null;
  if (window.ResizeObserver) { ro = new ResizeObserver(medir); ro.observe(head); ro.observe(missionHost); }
  medir();
  state.es._chromeObs = { close: () => { if (ro) { ro.disconnect(); ro = null; } } };

  let mounted = true;
  let endedHandled = false;
  const softTimers = new Set();
  let clock = null;
  let iv = null;
  const stopMount = () => {
    mounted = false;
    if (clock) { clearInterval(clock); clock = null; }
    if (iv) { clearInterval(iv); iv = null; }
    for (const id of softTimers) clearTimeout(id);
    softTimers.clear();
  };
  const tickHandle = {
    close: () => {
      stopMount();
      if (state.es && state.es._tick === tickHandle) delete state.es._tick;
    },
  };
  const scheduleSoft = (fn, delay) => {
    const id = setTimeout(() => {
      softTimers.delete(id);
      if (!mounted || !wrap.isConnected) return;
      fn();
    }, delay);
    softTimers.add(id);
  };

  const tickClock = () => {
    if (!mounted || !wrap.isConnected) return;
    const node = missionHost.querySelector("[data-kpi=tiempo] .k-val");
    if (!node) return;
    const max = Number(run.timeout_s) || 0;
    const extra = (lastPaused || lastClosing) ? 0 : Math.max(0, (Date.now() - elapsedAt) / 1000);
    const raw = elapsedBase + extra;
    const elapsed = (max > 0 && lastLive) ? Math.min(raw, max) : raw;
    const closingNow = lastClosing || isClosing(run) || (max > 0 && lastLive && !lastPaused && raw >= max);
    if (closingNow && !lastClosing) {
      elapsedBase = elapsed;
      elapsedAt = Date.now();
      lastClosing = true;
      run._closingTick = true;
      paintHead(run);
      const sub0 = missionHost.querySelector("[data-kpi=tiempo] .k-sub");
      if (sub0) sub0.textContent = "finalizando";
      if (state.liveId === runId) paintLiveChip(run);
    }
    node.textContent = fmtDur(elapsed);
    const sn = missionHost.querySelector("[data-kpi=tiempo] .k-sub");
    if (sn) sn.textContent = lastClosing ? "finalizando" : (lastPaused ? "en pausa" : timeCaption(run));
  };

  // Tras pausar/reanudar/renombrar: refresca cabecera y KPIs.
  async function reload() {
    if (!mounted || !wrap.isConnected) return;
    const r = await api.get(`/api/runs/${runId}`).catch(() => null);
    if (!r || !mounted || !wrap.isConnected) return;
    run.doc_grace = r.doc_grace;
    lastLive = !!r.live;
    lastPaused = !!(r.paused || r.pause_reason);
    lastClosing = lastLive ? (lastClosing || isClosing(r)) : isClosing(r);
    if (lastClosing) r._closingTick = true;
    run.paused = lastPaused;
    run.pause_reason = r.pause_reason;
    run.pause_until = r.pause_until;
    run.stats = r.stats || run.stats;
    const nextElapsed = Number((run.stats && run.stats.elapsed) || 0);
    elapsedBase = lastClosing ? Math.max(elapsedBase, nextElapsed) : nextElapsed;
    elapsedAt = Date.now();
    run.jobs = r.jobs || run.jobs;
    run.conscience = r.conscience || run.conscience;
    run.conscience_md = r.conscience_md;
    run.mission = r.mission || run.mission;
    run.ctf = r.ctf;
    if (r.inbox_count != null) run.inbox_count = r.inbox_count;
    paintHead(r);
    paintKpis(r.stats || {}, r);
    if (lastClosing) tickClock();
    paintCounts(r);
    if (state.liveId === runId) paintLiveChip(r);
  }

  const poll = async () => {
    if (!mounted || !wrap.isConnected) return;
    const r = await api.get(`/api/runs/${runId}`).catch(() => null);
    if (!r || !mounted || !wrap.isConnected) return;
    run.doc_grace = r.doc_grace;
    const pausedNow = !!(r.paused || r.pause_reason);
    const closingNow = r.live ? (lastClosing || isClosing(r)) : isClosing(r);
    if (closingNow) r._closingTick = true;
    if (!!r.live !== lastLive || pausedNow !== lastPaused || closingNow !== lastClosing || (r.conscience && r.conscience.phase) !== (run.conscience && run.conscience.phase)) {
      lastLive = !!r.live;
      lastPaused = pausedNow;
      lastClosing = closingNow;
      run.paused = pausedNow;
      run.pause_reason = r.pause_reason;
      run.pause_until = r.pause_until;
      paintHead(r);
      if (state.liveId === runId) paintLiveChip(r);
    }
    paintKpis(r.stats || {}, r);
    run.stats = r.stats || run.stats;
    const nextElapsed = Number((run.stats && run.stats.elapsed) || 0);
    elapsedBase = lastClosing ? Math.max(elapsedBase, nextElapsed) : nextElapsed;
    elapsedAt = Date.now();
    if (lastClosing) tickClock();
    run.jobs = r.jobs || run.jobs;
    run.conscience = r.conscience || run.conscience;
    run.conscience_md = r.conscience_md;
    run.mission = r.mission || run.mission;
    run.ctf = r.ctf;
    if (r.inbox_count != null) run.inbox_count = r.inbox_count;
    paintCounts(r);
    if (!r.live && isLive) {
      if (endedHandled) return;
      endedHandled = true;
      // No remountar: la consola viva ya tiene el stream parseado. Un render()
      // volvería a pedir el snapshot y se veía distinto (más recortado).
      // Detener el sondeo de ESTE montaje siempre; endedToasted solo deduplica el toast.
      if (clock) { clearInterval(clock); clock = null; }
      if (iv) { clearInterval(iv); iv = null; }
      lastLive = false;
      run.live = false;
      run.reason = r.reason || run.reason;
      run.status = r.status || "ended";
      paintHead(r);
      paintKpis(r.stats || {}, r);
      paintCounts(r);
      if (state.liveId === runId) paintLiveChip(r);
      state.endedToasted = state.endedToasted || {};
      if (!state.endedToasted[runId]) {
        state.endedToasted[runId] = true;
        toast("El run ha terminado", "ok");
      }
      // El informe se escribe al cierre: refresca la pestaña activa unas veces para
      // que aparezca, sin afectar a otro run si el usuario navega fuera.
      const soft = () => {
        if (!mounted || !wrap.isConnected) return;
        if (typeof state.tabSoftRefresh === "function" && state.activeTab && state.activeTab !== "consola") state.tabSoftRefresh();
      };
      soft();
      scheduleSoft(soft, 4000);
      scheduleSoft(soft, 12000);
      return;
    }
    if (typeof state.tabSoftRefresh === "function" && state.activeTab && state.activeTab !== "consola") {
      state.tabSoftRefresh();
    }
  };

  if (state.es && state.es._tick) { try { state.es._tick.close(); } catch {} }
  state.es._tick = tickHandle;
  if (isLive) {
    clock = setInterval(() => {
      if (!mounted || !wrap.isConnected || state.view !== "operar") { tickHandle.close(); return; }
      tickClock();
    }, 1000);
    iv = setInterval(() => {
      if (!mounted || !wrap.isConnected || state.view !== "operar") { tickHandle.close(); return; }
      if (!document.hidden) poll();
    }, 4000);
  }
}

// Barra de pestañas en dos grupos (primary | secondary). Firma y valor devuelto sin cambios.
export function makeTabs(host, tabs) {
  const nav = el("div", { class: "tabnav", role: "tablist", "aria-label": "Secciones del run" });
  const panel = el("div", { class: "tabpanel", id: "tabpanel", role: "tabpanel" });
  const btns = {};
  const order = [];
  let current = null;
  const show = (id) => {
    if (!tabs.some((x) => x.id === id)) id = tabs[0].id;
    if (state.tabCleanup) { try { state.tabCleanup(); } catch {} state.tabCleanup = null; }
    state.tabSoftRefresh = null;
    // cierra SSE de consola al cambiar de pestaña
    for (const k of ["console", "events"]) { if (state.es[k]) { try { state.es[k].close(); } catch {} delete state.es[k]; } }
    current = id;
    state.activeTab = id;
    // pestaña en el hash (replaceState: recarga / deep-link)
    if (state.viewRun) { const h = "#/run/" + encodeURIComponent(state.viewRun) + "/" + id; if (location.hash !== h) history.replaceState(null, "", h); }
    // seq: un fetch tardío no pinta en otra pestaña.
    state.tabSeq = (state.tabSeq || 0) + 1;
    for (const k in btns) {
      const on = k === id;
      btns[k].classList.toggle("active", on);
      btns[k].setAttribute("aria-selected", on ? "true" : "false");
      btns[k].tabIndex = on ? 0 : -1;
    }
    panel.setAttribute("aria-labelledby", "tab-" + id);
    if (btns[id] && btns[id].isConnected) { try { btns[id].scrollIntoView({ block: "nearest", inline: "nearest" }); } catch {} }
    panel.innerHTML = "";
    panel.classList.add("anim");
    const t = tabs.find((x) => x.id === id);
    state.tabCleanup = t.render(panel) || null;
    setTimeout(() => panel.classList.remove("anim"), 280);
  };
  const refresh = () => { if (current) show(current); };
  const groups = { primary: el("div", { class: "tabgroup primary" }), secondary: el("div", { class: "tabgroup secondary" }) };
  for (const t of tabs) {
    const g = groups[t.group] || groups.secondary;
    const b = el("button", { type: "button", role: "tab", id: "tab-" + t.id, "data-tab": t.id, "aria-selected": "false", "aria-controls": "tabpanel", tabindex: "-1", onclick: () => show(t.id) }, t.label);
    btns[t.id] = b;
    order.push(t.id);
    g.appendChild(b);
  }
  if (groups.primary.childNodes.length) nav.appendChild(groups.primary);
  if (groups.primary.childNodes.length && groups.secondary.childNodes.length) nav.appendChild(el("span", { class: "tabsep", "aria-hidden": "true" }));
  if (groups.secondary.childNodes.length) nav.appendChild(groups.secondary);
  // Teclado: ←/→ (e Inicio/Fin) mueven el foco entre pestañas; Intro/Espacio activan (nativo)
  nav.addEventListener("keydown", (e) => {
    const k = e.key;
    if (k !== "ArrowRight" && k !== "ArrowLeft" && k !== "Home" && k !== "End") return;
    const at = order.indexOf(document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.tab : "");
    if (at < 0) return;
    e.preventDefault();
    let n = at;
    if (k === "ArrowRight") n = (at + 1) % order.length;
    else if (k === "ArrowLeft") n = (at - 1 + order.length) % order.length;
    else if (k === "Home") n = 0;
    else n = order.length - 1;
    const b = btns[order[n]];
    if (b) { b.focus(); try { b.scrollIntoView({ block: "nearest", inline: "nearest" }); } catch {} }
  });
  host.appendChild(nav); host.appendChild(panel);
  const setExtra = (id, extra) => {
    const b = btns[id];
    if (!b) return;
    let n = b.querySelector(".tcount");
    if (!extra) { if (n) n.remove(); return; }
    if (!n) { n = el("span", { class: "tcount" }); b.appendChild(n); }
    n.textContent = String(extra);
  };
  return { show, refresh, panel, setExtra };
}

export function loadingBox(text) { return el("div", { class: "loading" }, el("span", { class: "spin" }), text || "cargando…"); }
