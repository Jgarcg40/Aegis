import { $, ICON, KPI_HELP, api, el, fmtDur, fmtTs, num, runTitle, state, targetStr, toast } from "./lib.js";
import { refreshHeader, render, setView } from "./shell.js";
import { canResume, copyPrompt, costCaption, ctfChip, ctfFlagScore, deleteRuns, displayElapsed, fmtRunWhen, isClosing, isCtf, isDocGrace, isSubscriptionRun, operatorNote, paintLiveChip, resumeEndedRun, showAccounts, sshChip, statusBadge, timeCaption, tokenCaption } from "./runinfo.js";
import { tabConsole } from "./console.js";
import { conscienceKpi, identityWhere, openIdentity, tabChain, tabCommands, tabFiles, tabFindings, tabIdentities, tabNetwork, tabNotebook, tabReport, tabState } from "./tabs.js";
import { openReport } from "./historial.js";
import { abortRunWithReport, openConfirm, renameRun } from "./modals.js";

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

  // La cabecera se rehace al cambiar pausa, cierre o fase de la conciencia: lo escrito en Steer
  // (texto, cursor y foco) se conserva
  const paintHead = (r) => {
    const antes = head.querySelector("#steer-in");
    const guardado = antes ? { v: antes.value, foco: document.activeElement === antes, a: antes.selectionStart, b: antes.selectionEnd } : null;
    pintarCabeza(r);
    const ahora = head.querySelector("#steer-in");
    if (guardado && ahora && guardado.v) {
      ahora.value = guardado.v;
      if (guardado.foco) { ahora.focus({ preventScroll: true }); try { ahora.setSelectionRange(guardado.a, guardado.b); } catch {} }
    } else if (guardado && ahora && guardado.foco) ahora.focus({ preventScroll: true });
  };
  const pintarCabeza = (r) => {
    head.innerHTML = "";
    state._runLabel = runTitle(r);
    const crumb = $("#crumb-run");
    if (crumb) crumb.textContent = state._runLabel;
    const targets = (r.targets || []).map(targetStr).join(", ");
    const controls = el("div", { class: "rd-controls" });
    if (r.live) {
      if (r.paused) {
        controls.appendChild(el("button", { class: "btn small icon", html: ICON.play + "<span>Reanudar</span>", onclick: async () => { try { await api.post(`/api/runs/${runId}/unpause`); toast("Run reanudado", "ok"); refreshHeader(); reload(); } catch (e) { toast(e.message, "err"); } } }));
      } else {
        controls.appendChild(el("button", { class: "btn small warnbtn icon", html: ICON.pause + "<span>Pausar</span>", onclick: async () => { try { await api.post(`/api/runs/${runId}/pause`); toast("Run en pausa", "ok"); refreshHeader(); reload(); } catch (e) { toast(e.message, "err"); } } }));
      }
      const closing = isDocGrace(r);
      controls.appendChild(el("button", { class: "btn small danger icon", html: ICON.stop + "<span>" + (closing ? "Cortar ya" : "Cancelar") + "</span>", onclick: async () => {
        const msg = closing
          ? `Se corta ya el run ${runId}: se destruye el contenedor y se genera el informe con lo que haya en disco.`
          : `Comprobador (cualquier modelo): revisa consola y disco, corrige o borra fichas y cuentas, y redacta el informe. Cierra al terminar (tope 8 min). Cancelar otra vez corta ya.`;
        if (await openConfirm({ title: closing ? "Cortar ya" : "Cancelar run", message: msg, okLabel: closing ? "Sí, cortar ya" : "Sí, cerrar y documentar", cancelLabel: "Volver", danger: true })) {
          await abortRunWithReport(runId, { force: closing });
        }
      } }));
      // Encender o apagar la conciencia con el run en marcha (no si está apagada en todo Aegis)
      const cc = r.conscience || {};
      if (cc.enabled !== false) {
        const activa = cc.activa !== false;
        const texto = activa ? "Conciencia: activa" : "Conciencia: apagada";
        const ayuda = activa
          ? "Apagarla: sin revisiones ni cortes por atasco. Siguen el timeout, el respaldo, Steer, Abortar y la comprobación de hallazgos."
          : "Encenderla: vuelve a revisar el run (la primera revisión, en 12 min).";
        const b = el("button", { class: "btn small icon" + (activa ? " ghost" : " warnbtn"), "aria-pressed": activa ? "true" : "false", "aria-label": texto, title: ayuda, html: ICON.shield.replace("<svg ", "<svg class=\"ic\" ") + "<span>" + texto + "</span>" });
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
        controls.appendChild(el("button", { class: "btn small icon", html: ICON.refresh + "<span>Reenganchar</span>", onclick: async () => { try { const out = await api.post(`/api/runs/${runId}/watch`); toast(out && out.already ? "El reloj ya estaba vivo" : "Reloj reenganchado", "ok"); refreshHeader(); reload(); } catch (e) { toast(e.message, "err"); } } }));
      }
    } else {
      if (canResume(r)) {
        controls.appendChild(el("button", { class: "btn small icon", html: ICON.play + "<span>Retomar</span>", onclick: async () => { try { await resumeEndedRun(r); } catch (e) { toast(e.message, "err"); } } }));
      }
      controls.appendChild(el("button", { class: "btn small danger icon", html: ICON.trash + "<span>Borrar</span>", onclick: async (e) => { e.stopPropagation(); try { const out = await deleteRuns([runId], [runTitle(r) || runId]); if (out && (out.deleted || []).includes(runId)) setView("operar"); } catch (err) { toast(err.message, "err"); } } }));
    }
    controls.appendChild(el("button", { class: "btn ghost small icon", html: ICON.edit + "<span>Renombrar</span>", onclick: async () => { if (await renameRun(runId, r.title || "")) { refreshHeader(); reload(); } } }));
    controls.appendChild(el("button", { class: "btn ghost small icon", html: ICON.doc + "<span>Informe</span>", onclick: () => openReport(runId) }));

    head.appendChild(el("div", { class: "rd-head" },
      el("div", {},
        el("div", { class: "rd-title" }, el("h1", {}, runTitle(r)), statusBadge(r)),
        el("div", { class: "rd-meta" },
          el("span", { class: "rd-id" }, fmtRunWhen(r) + " · " + runId + (targets && targets !== runTitle(r) ? " · " + targets : "")),
          el("span", { class: "chip", title: "Harness: el cerebro que corre en el sandbox (OpenCode / Codex / Claude Code / Cursor)." }, "harness ", el("b", {}, r.harness || "opencode")),
          r.harness === "codex" ? el("span", { class: "chip" }, "stateless: vive del disco") : false,
          el("span", { class: "chip", title: "Modo de operación: full / assess / recon / net (marca hasta dónde puede llegar el agente)." }, "modo ", el("b", {}, r.mode || "?")),
          ctfChip(r),
          sshChip(r),
          el("span", { class: "chip accent" }, r.model || "?"),
          r.backup_model ? el("span", { class: "chip", title: "Modelo de respaldo: entra si el principal se queda sin crédito o sesión, se cae o lo corta una salvaguarda. Se queda el resto del run." }, r.backup_used ? "usando respaldo " : "respaldo ", el("b", {}, (r.backup_harness && r.backup_harness !== r.harness ? r.backup_harness + "/" : "") + (r.backup_model || "").split("/").pop())) : false,
          operatorNote(r) ? el("button", { type: "button", class: "chip note-chip", title: operatorNote(r), onclick: (e) => copyPrompt(e, operatorNote(r)) }, "Prompt") : false,
          (r.inbox_count > 0) ? el("button", { type: "button", class: "chip", title: "Archivos que se adjuntaron al lanzar este run. Abre la pestaña Archivos.", onclick: () => { try { ctl.show("archivos"); } catch (e) {} } }, `${r.inbox_count} ${r.inbox_count === 1 ? "anexo" : "anexos"}`) : false,
        ),
      ),
      controls,
    ));
    if (r.live) {
      const inp = el("input", { type: "text", placeholder: "Dirigir al agente (una frase)…", id: "steer-in" });
      const sel = el("select", { class: "steer-sel", id: "steer-model", title: "Con qué modelo continuar. «auto» respeta el modelo actual; elegir uno lo fija para los turnos siguientes." },
        el("option", { value: "" }, "auto"),
        el("option", { value: "primary" }, (r.model || "?").split("/").pop()),
      );
      if (r.backup_model) {
        sel.appendChild(el("option", { value: "backup" }, "respaldo: " + (r.backup_model || "").split("/").pop()));
      }
      const send = async () => {
        const t = (inp.value || "").trim();
        if (!t) return;
        try {
          await api.post(`/api/runs/${runId}/steer`, { text: t, model: sel.value || "" });
          inp.value = "";
          const how = sel.value === "primary" ? " (sigo en principal)" : sel.value === "backup" ? " (paso al respaldo)" : "";
          toast("Orden enviada — corto el turno y entra ahora" + how, "ok");
        } catch (e) { toast(e.message, "err"); }
      };
      inp.addEventListener("keydown", (e) => { if (e.key === "Enter") send(); });
      head.appendChild(el("div", { class: "steer-row" },
        sel,
        inp,
        el("button", { class: "btn small", title: "Corta el turno del agente y le mete tu orden ahora mismo.", onclick: send }, "Steer"),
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
  const paintCtfPanel = (r) => {
    if (!isCtf(r)) return null;
    const prog = (r.mission && r.mission.ctf) || null;
    const slots = (prog && prog.slots) || [];
    const box = el("div", { class: "ctf-progress" });
    box.appendChild(el("div", { class: "ctf-progress-head" },
      el("span", { class: "ctf-progress-title" }, "Contrato CTF"),
      el("span", { class: "ctf-progress-count" }, (prog ? prog.got : 0) + "/" + (prog ? prog.total : (r.ctf_flags || []).length || 2)),
    ));
    const row = el("div", { class: "ctf-progress-slots" });
    const fallback = (r.ctf_flags || []).map((m) => ({ match: m, found: false, value: "", ts: "", finding: "", kind: /root|proof/i.test(m) ? "root" : "user" }));
    for (const s of (slots.length ? slots : fallback)) {
      row.appendChild(el("div", { class: "ctf-slot" + (s.found ? " got" : "") },
        el("div", { class: "ctf-slot-mark" }, s.found ? "✓" : "✗"),
        el("div", {},
          el("div", { class: "ctf-slot-name" }, s.match || s.kind || "flag"),
          s.found && s.value ? el("div", { class: "ctf-slot-val" }, s.value) : el("div", { class: "ctf-slot-val muted" }, "pendiente"),
          el("div", { class: "ctf-slot-meta" }, [s.ts ? fmtTs(s.ts) : "", s.finding || ""].filter(Boolean).join(" · ") || "—"),
        ),
      ));
    }
    box.appendChild(row);
    return box;
  };

  const paintIdentities = (r) => {
    if (!showAccounts(r)) return null;
    const items = (((r.mission && r.mission.notebook) || {}).identities || []).filter((i) => i.status === "compromised");
    if (!items.length) return null;
    const box = el("div", { class: "id-progress" });
    box.appendChild(el("div", { class: "ctf-progress-head" },
      el("span", { class: "id-progress-title" }, "Cuentas identificadas"),
      el("span", { class: "ctf-progress-count" }, String(items.length)),
    ));
    const row = el("div", { class: "id-progress-slots" });
    for (const it of items.slice(0, 8)) {
      row.appendChild(el("div", {
        class: "id-slot clickable",
        title: "Ver el detalle" + (it.has_secret ? " y la contraseña" : ""),
        onclick: () => openIdentity(it),
      },
        el("div", { class: "id-slot-name" }, it.principal || "—"),
        el("div", { class: "id-slot-val" }, identityWhere(it)),
        el("div", { class: "ctf-slot-meta" }, [it.via, it.priv, it.finding].filter(Boolean).join(" · ") || "—"),
      ));
    }
    box.appendChild(row);
    return box;
  };

  const paintTimeline = (r) => {
    const steps = (r.mission && r.mission.timeline) || [];
    if (!steps.length) return null;
    const bar = el("div", { class: "chain" });
    for (const st of steps) {
      bar.appendChild(el("div", { class: "chain-step" + (st.ok ? " ok" : "") },
        el("div", { class: "chain-dot" }),
        el("div", { class: "chain-lab" }, st.label),
        el("div", { class: "chain-sub" }, st.ok ? (st.detail ? String(st.detail).slice(0, 28) : (st.ts ? fmtTs(st.ts) : "hecho")) : "—"),
      ));
    }
    return bar;
  };

  const paintKpis = (s, r) => {
    s = s || {};
    r = r || run;
    const tok = s.tokens || {};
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
    const missionRows = [
      ["tiempo", "Tiempo", fmtDur(displayElapsed(r)), timeCaption(r)],
      ["tokens", "Tokens", num((tok.in || 0) + (tok.out || 0)), tokenCaption(tok)],
      showCost ? ["coste", "Coste", "$" + Number(s.cost || 0).toFixed(3), costCaption(r, s)] : null,
      isCtf(r) ? ["flags", "Flags", ctfFlagScore(r), "contrato"] : null,
      showAccounts(r) ? (() => {
        const ids = nb.identities || [];
        const nComp = ids.filter((i) => i.status === "compromised").length;
        const nEnum = ids.filter((i) => i.status !== "compromised").length;
        return ["cuentas", "Cuentas", nEnum ? (nComp + " · " + nEnum) : num(nComp), nEnum ? "enum." : ""];
      })() : null,
      ["hyps", "Hipótesis", hyps.length ? (viva + "/" + hyps.length) : "0", viva ? "vivas" : ""],
      ["findings", "Findings", num((s.findings_proven || 0) + (s.findings_suspected || 0)), `P${s.findings_proven || 0} · S${s.findings_suspected || 0}`],
      ["cmds", "Comandos", num(s.commands_count), ""],
      conscienceKpi(r.conscience, !r.live),
    ].filter(Boolean);
    const sysRows = [
      ["ram", "RAM / CPU", fmtRam(s), [fmtCpu(s), s.pids ? s.pids + " pids" : ""].filter(Boolean).join(" · ")],
      ["jobs", "Jobs", String(jobKeys.length || "0"), jobLabel],
      ["orphans", "Huérfanos", String(orphans.length || "0"), orphans.length ? orphans.length + " procesos" : "ninguno"],
      ["red", "Red", num(s.net_destinations_unique), "destinos"],
    ];
    const applyTiles = (host, rows) => {
      if (!host) return;
      for (const [key, , val, sub, extraCls] of rows) {
        if (key === "tiempo" && isLive) continue;
        const node = host.querySelector(`[data-kpi="${key}"]`);
        if (!node) continue;
        node.classList.toggle("conscience-overdue", key === "conscience" && extraCls === "conscience-overdue");
        const v = node.querySelector(".k-val");
        if (v) v.textContent = String(val);
        const sn = node.querySelector(".k-sub");
        if (sn && sub) sn.textContent = sub;
        if (key === "conscience" && sub) {
          node.title = (KPI_HELP.conscience || "") + " " + String(sub).replace(/\n/g, " · ");
        }
      }
    };
    if (missionHost.dataset.ready === "1") {
      applyTiles(missionHost.querySelector("[data-band=mission]"), missionRows);
      applyTiles(missionHost.querySelector("[data-band=system]"), sysRows);
      const sevRow = missionHost.querySelector("[data-kpi=sev] .sev-row");
      if (sevRow) {
        for (const k of ["critical", "high", "medium", "low", "info"]) {
          const b = sevRow.querySelector(".sev." + k + " b");
          if (b) b.textContent = String(sev[k] || 0);
        }
      }
      const ctfBox = missionHost.querySelector(".ctf-progress");
      if (isCtf(r)) {
        const next = paintCtfPanel(r);
        if (ctfBox && next) ctfBox.replaceWith(next);
        else if (!ctfBox && next) missionHost.insertBefore(next, missionHost.firstChild);
      } else if (ctfBox) ctfBox.remove();
      const chain = missionHost.querySelector(".chain");
      const nextChain = paintTimeline(r);
      if (chain && nextChain) chain.replaceWith(nextChain);
      else if (!chain && nextChain) {
        const after = missionHost.querySelector(".ctf-progress");
        if (after && after.nextSibling) missionHost.insertBefore(nextChain, after.nextSibling);
        else missionHost.insertBefore(nextChain, missionHost.firstChild);
      }
      const idBox = missionHost.querySelector(".id-progress");
      const nextIds = paintIdentities(r);
      if (idBox && nextIds) idBox.replaceWith(nextIds);
      else if (!idBox && nextIds) {
        const after = missionHost.querySelector(".chain") || missionHost.querySelector(".ctf-progress");
        if (after && after.nextSibling) missionHost.insertBefore(nextIds, after.nextSibling);
        else if (after) after.after(nextIds);
        else missionHost.insertBefore(nextIds, missionHost.firstChild);
      } else if (idBox && !nextIds) idBox.remove();
      return;
    }
    missionHost.innerHTML = "";
    missionHost.dataset.ready = "1";
    const ctfEl = paintCtfPanel(r);
    if (ctfEl) missionHost.appendChild(ctfEl);
    const chainEl = paintTimeline(r);
    if (chainEl) missionHost.appendChild(chainEl);
    const idEl = paintIdentities(r);
    if (idEl) missionHost.appendChild(idEl);
    const tile = (key, label, val, sub, extraCls) => el("div", { class: "kpi" + (extraCls ? " " + extraCls : ""), "data-kpi": key, title: key === "conscience" && sub ? ((KPI_HELP[key] || "") + " " + String(sub).replace(/\n/g, " · ")) : (KPI_HELP[key] || "") }, el("div", { class: "k-label" }, label), el("div", { class: "k-val" }, String(val)), sub ? el("div", { class: "k-sub" }, sub) : null);
    const sevTile = () => el("div", { class: "kpi", "data-kpi": "sev" }, el("div", { class: "k-label" }, "Severidad"), el("div", { class: "sev-row" },
      ...["critical", "high", "medium", "low", "info"].map((k) => el("span", { class: "sev " + k }, k[0].toUpperCase(), el("b", {}, String(sev[k] || 0))))));
    const missionBand = el("div", { class: "kpi-band", "data-band": "mission" });
    missionBand.appendChild(el("div", { class: "kpi-band-lab" }, "Misión"));
    const grid = el("div", { class: "kpis" });
    for (const row of missionRows) grid.appendChild(tile(row[0], row[1], row[2], row[3] || null, row[4] || null));
    grid.appendChild(sevTile());
    missionBand.appendChild(grid);
    missionHost.appendChild(missionBand);
    const sysBand = el("div", { class: "kpi-band system collapsed", "data-band": "system" });
    const sysHead = el("button", { type: "button", class: "kpi-band-lab toggle" }, "Sistema");
    sysHead.addEventListener("click", () => sysBand.classList.toggle("collapsed"));
    sysBand.appendChild(sysHead);
    const sysGrid = el("div", { class: "kpis" });
    for (const row of sysRows) sysGrid.appendChild(tile(row[0], row[1], row[2], row[3] || null, row[4] || null));
    sysBand.appendChild(sysGrid);
    missionHost.appendChild(sysBand);
  };

  paintHead(run);
  paintKpis(run.stats || {}, run);

  const tabs = [
    { id: "consola", label: "Consola", render: (p) => tabConsole(p, runId, isLive) },
    { id: "cadena", label: "Cadena", render: (p) => tabChain(p, run) },
    showAccounts(run) ? { id: "cuentas", label: "Cuentas", render: (p) => tabIdentities(p, run) } : null,
    { id: "cuaderno", label: "Cuaderno", render: (p) => tabNotebook(p, run) },
    { id: "comandos", label: "Comandos", render: (p) => tabCommands(p, runId) },
    { id: "red", label: "Red", render: (p) => tabNetwork(p, runId, run) },
    { id: "archivos", label: "Archivos", render: (p) => tabFiles(p, runId, isCtf(run)) },
    { id: "findings", label: "Findings", render: (p) => tabFindings(p, runId, isCtf(run)) },
    { id: "informe", label: "Informe", render: (p) => tabReport(p, runId) },
    { id: "estado", label: "Estado", render: (p) => tabState(p, runId, run) },
  ].filter(Boolean);
  const ctl = makeTabs(tabsHost, tabs);
  if (run.inbox_count > 0) ctl.setExtra("archivos", String(run.inbox_count));
  const wantTab = state.routeTab && tabs.some((t) => t.id === state.routeTab) ? state.routeTab : "consola";
  ctl.show(wantTab);

  let lastLive = !!run.live;
  let lastPaused = !!(run.paused || run.pause_reason);
  let lastClosing = isClosing(run);
  let elapsedBase = Number((run.stats && run.stats.elapsed) || 0);
  let elapsedAt = Date.now();

  const tickClock = () => {
    const node = missionHost.querySelector("[data-kpi=tiempo] .k-val");
    if (!node) return;
    const max = Number(run.timeout_s) || 0;
    const extra = (lastPaused || lastClosing) ? 0 : Math.max(0, (Date.now() - elapsedAt) / 1000);
    const raw = elapsedBase + extra;
    const closingNow = lastClosing || isClosing(run) || (max > 0 && lastLive && !lastPaused && raw >= max);
    if (closingNow && !lastClosing) {
      lastClosing = true;
      run._closingTick = true;
      paintHead(run);
      const sub0 = missionHost.querySelector("[data-kpi=tiempo] .k-sub");
      if (sub0) sub0.textContent = "finalizando";
      if (state.liveId === runId) paintLiveChip(run);
    }
    const elapsed = (max > 0 && lastLive) ? Math.min(raw, max) : raw;
    node.textContent = fmtDur(elapsed);
    const sn = missionHost.querySelector("[data-kpi=tiempo] .k-sub");
    if (sn) sn.textContent = lastClosing ? "finalizando" : (lastPaused ? "en pausa" : timeCaption(run));
  };

  // Tras pausar/reanudar/renombrar: refresca cabecera y KPIs.
  async function reload() {
    const r = await api.get(`/api/runs/${runId}`).catch(() => null);
    if (!r) return;
    run.doc_grace = r.doc_grace;
    lastLive = !!r.live;
    lastPaused = !!(r.paused || r.pause_reason);
    lastClosing = isClosing(r);
    run.paused = lastPaused;
    run.pause_reason = r.pause_reason;
    run.pause_until = r.pause_until;
    run.stats = r.stats || run.stats;
    elapsedBase = Number((run.stats && run.stats.elapsed) || 0);
    elapsedAt = Date.now();
    run.jobs = r.jobs || run.jobs;
    run.conscience = r.conscience || run.conscience;
    run.conscience_md = r.conscience_md;
    run.mission = r.mission || run.mission;
    run.ctf = r.ctf;
    paintHead(r);
    paintKpis(r.stats || {}, r);
    if (state.liveId === runId) paintLiveChip(r);
  }

  const poll = async () => {
    const r = await api.get(`/api/runs/${runId}`).catch(() => null);
    if (!r) return;
    run.doc_grace = r.doc_grace;
    const pausedNow = !!(r.paused || r.pause_reason);
    if (!!r.live !== lastLive || pausedNow !== lastPaused || isClosing(r) !== lastClosing || (r.conscience && r.conscience.phase) !== (run.conscience && run.conscience.phase)) {
      lastLive = !!r.live;
      lastPaused = pausedNow;
      lastClosing = isClosing(r);
      run.paused = pausedNow;
      run.pause_reason = r.pause_reason;
      run.pause_until = r.pause_until;
      paintHead(r);
      if (state.liveId === runId) paintLiveChip(r);
    }
    paintKpis(r.stats || {}, r);
    run.stats = r.stats || run.stats;
    elapsedBase = Number((run.stats && run.stats.elapsed) || 0);
    elapsedAt = Date.now();
    run.jobs = r.jobs || run.jobs;
    run.conscience = r.conscience || run.conscience;
    run.conscience_md = r.conscience_md;
    run.mission = r.mission || run.mission;
    run.ctf = r.ctf;
    const s = run.stats || {};
    const fn = (s.findings_proven || 0) + (s.findings_suspected || 0);
    if (typeof ctl.setExtra === "function") ctl.setExtra("findings", fn || "");
    if (!r.live && isLive) {
      // No remountar: la consola viva ya tiene el stream parseado. Un render()
      // volvería a pedir el snapshot y se veía distinto (más recortado).
      // Guard GLOBAL por run_id: el aviso "run terminado" sale UNA sola vez aunque el
      // detalle se re-monte (cada re-montaje creaba un poll nuevo con el guard local
      // reseteado → el toast se repetía cada 4s).
      state.endedToasted = state.endedToasted || {};
      if (!state.endedToasted[runId]) {
        state.endedToasted[runId] = true;
        toast("El run ha terminado", "ok");
        lastLive = false;
        run.live = false;
        run.reason = r.reason || run.reason;
        run.status = r.status || "ended";
        paintHead(r);
        paintKpis(r.stats || {}, r);
        if (state.liveId === runId) paintLiveChip(r);
        // El informe se escribe al cierre: refresca la pestaña activa unas veces para
        // que aparezca, y DETÉN el poll (no seguir sondeando un run terminado).
        const soft = () => {
          if (typeof state.tabSoftRefresh === "function" && state.activeTab && state.activeTab !== "consola") state.tabSoftRefresh();
        };
        soft();
        setTimeout(soft, 4000);
        setTimeout(soft, 12000);
        if (state.es && state.es._tick) { try { state.es._tick.close(); } catch {} }
      }
      return;
    }
    if (typeof state.tabSoftRefresh === "function" && state.activeTab && state.activeTab !== "consola") {
      state.tabSoftRefresh();
    }
  };

  if (isLive) {
    const clock = setInterval(() => { if (state.view !== "operar") { clearInterval(clock); return; } tickClock(); }, 1000);
    const iv = setInterval(() => { if (state.view !== "operar") { clearInterval(iv); return; } if (!document.hidden) poll(); }, 4000);
    state.es._tick = { close: () => { clearInterval(clock); clearInterval(iv); } };
  }
}

export function makeTabs(host, tabs) {
  const nav = el("div", { class: "tabnav" });
  const panel = el("div", { class: "tabpanel" });
  const btns = {};
  let current = null;
  const show = (id) => {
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
    for (const k in btns) btns[k].classList.toggle("active", k === id);
    panel.innerHTML = "";
    panel.classList.add("anim");
    const t = tabs.find((x) => x.id === id);
    state.tabCleanup = t.render(panel) || null;
    setTimeout(() => panel.classList.remove("anim"), 280);
  };
  const refresh = () => { if (current) show(current); };
  for (const t of tabs) {
    const b = el("button", { onclick: () => show(t.id) }, t.label);
    btns[t.id] = b; nav.appendChild(b);
  }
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
