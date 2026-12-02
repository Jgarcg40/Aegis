import { $, ICON, api, el, evidenceIsFile, evidenceUrl, fmtBytes, fmtTs, num, state, toast, withTok } from "./lib.js";
import { copyFileBtn, copyText, isCtf, isFlagPath } from "./runinfo.js";
import { loadingBox } from "./rundetail.js";
import { attachExport } from "./historial.js";
import { miniMarkdown, openModal } from "./modals.js";

export function tabCommands(panel, runId) {
  let sig = "";
  const abiertos = new Set();   // comandos desplegados: siguen así cuando llega uno nuevo
  let gen = 0;
  const load = (first) => {
    const my = ++gen;
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/activity?part=commands`).then((a) => {
    if (my !== gen || state.activeTab !== "comandos") return;
    const cmds = a.commands || [];
    const next = cmds.map((c) => [c.argv || "", c.exit ?? "", c.count || 1, c.ts || ""].join("|")).join(";");
    if (!first && next === sig) return;
    sig = next;
    panel.innerHTML = "";
    if (!cmds.length) { panel.appendChild(el("div", { class: "empty" }, "Sin comandos registrados todavía.")); return; }
    const tbl = el("table", { class: "dtable" }, el("thead", {}, el("tr", {}, ...["Hora", "Comando", "Exit", ""].map((h) => el("th", {}, h)))));
    const tb = el("tbody", {});
    for (const c of cmds.slice().reverse()) {
      const out = (c.stdout || "").trim();
      const err = (c.stderr || "").trim();
      const hasIO = out || err;
      const exit = c.exit;
      const excls = exit === 0 || exit === "0" || exit === "completed" ? "ok" : (exit == null || exit === "" || exit === "pending" || exit === "running" ? "na" : "bad");
      const bodyInner = el("div", { class: "exp-body" });
      bodyInner.appendChild(el("span", { class: "lbl" }, "exit"));
      bodyInner.appendChild(document.createTextNode(exit == null || exit === "" ? "(sin código)" : String(exit)));
      if (hasIO) {
        if (out) { bodyInner.appendChild(el("span", { class: "lbl" }, "stdout")); bodyInner.appendChild(document.createTextNode(c.stdout)); }
        if (err) { bodyInner.appendChild(el("span", { class: "lbl" }, "stderr")); bodyInner.appendChild(document.createTextNode(c.stderr)); }
        if (c.truncated) {
          bodyInner.appendChild(el("span", { class: "lbl" }, "recorte"));
          bodyInner.appendChild(el("span", { class: "muted" }, "Salida recortada. El resto está en Consola o en la evidencia del finding."));
        }
      } else {
        bodyInner.appendChild(el("span", { class: "lbl" }, "salida"));
        bodyInner.appendChild(el("span", { class: "muted" }, "Sin captura de salida (comando silencioso o aún en curso)."));
      }
      const clave = (c.ts || "") + "|" + (c.argv || "");
      const bodyRow = el("tr", { class: abiertos.has(clave) ? "" : "hidden" }, el("td", { colspan: 4 }, bodyInner));
      const row = el("tr", { class: "exp", "aria-expanded": abiertos.has(clave) ? "true" : "false", onclick: () => {
        const ver = bodyRow.classList.toggle("hidden") === false;
        if (ver) abiertos.add(clave); else abiertos.delete(clave);
        row.setAttribute("aria-expanded", ver ? "true" : "false");
      } },
        el("td", { class: "muted" }, fmtTs(c.ts)),
        el("td", { class: "wrapcell" }, c.argv || "", (c.count > 1) ? el("span", { class: "muted" }, ` ×${c.count}`) : null),
        el("td", {}, el("span", { class: "exitcode " + excls }, exit == null || exit === "" ? "—" : String(exit))),
        el("td", { class: "muted" }, "▾"),
      );
      tb.appendChild(row); tb.appendChild(bodyRow);
    }
    tbl.appendChild(tb);
    panel.appendChild(tbl);
  }).catch((e) => { if (first) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { gen++; state.tabSoftRefresh = null; };
}

export function tabChain(panel, run) {
  const seq = state.tabSeq;
  const draw = (steps) => {
    panel.innerHTML = "";
    if (!steps.length) {
      panel.appendChild(el("div", { class: "empty" }, "Aún no hay cadena. Aparece al haber recon, acceso o findings."));
      return;
    }
    const list = el("div", { class: "chain-list" });
    for (const st of steps) {
      list.appendChild(el("div", { class: "chain-row" + (st.ok ? " ok" : "") },
        el("div", { class: "chain-dot" }),
        el("div", {},
          el("div", { class: "chain-lab" }, st.label),
          el("div", { class: "muted" }, [st.ts ? fmtTs(st.ts) : "", st.detail || "", st.finding || ""].filter(Boolean).join(" · ") || "pendiente"),
        ),
      ));
    }
    panel.appendChild(list);
  };
  // Solo se repinta si cambió: si no, cada 4 s se perdía lo seleccionado
  let firma = null;
  const paint = () => {
    const datos = (run.mission && run.mission.timeline) || [];
    const f = JSON.stringify(datos);
    if (f === firma) return;
    firma = f;
    draw(datos);
  };
  const load = (first) => {
    if (run.mission) { paint(); return; }
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${run.run_id}`).then((r) => {
      if (state.tabSeq !== seq) return;
      run.mission = r.mission || run.mission;
      paint();
    }).catch((e) => { if (first) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}

export function identityWhere(it) {
  const host = String((it && it.host) || "").trim();
  const ip = String((it && it.ip) || "").trim();
  if (host && ip && host !== ip) return host + " · " + ip;
  return host || ip || "—";
}

export function openIdentity(it) {
  it = it || {};
  const has = !!String(it.secret || "").trim();
  const via = String(it.via || "");
  const body = el("div", { class: "identity-detail" },
    el("p", { class: "id-how" }, it.how || "Sin detalle de la vía."),
    el("div", { class: "rd-meta", style: "margin-bottom:12px" },
      el("span", { class: "chip" }, it.principal || "—"),
      via ? el("span", { class: "chip accent" }, via) : null,
      el("span", { class: "badge " + (it.priv === "root" || it.priv === "admin" ? "proven" : "") }, it.priv || "user"),
      it.finding ? el("span", { class: "chip" }, it.finding) : null,
    ),
    el("div", { class: "f-block" },
      el("div", { class: "lbl" }, "Dónde"),
      el("div", { class: "f-explain" }, identityWhere(it) + (it.scope ? " · " + it.scope : "")),
    ),
  );
  const sec = el("div", { class: "f-block" }, el("div", { class: "lbl" }, "Contraseña"));
  if (has) {
    sec.appendChild(el("pre", { class: "f-proof secret-val" }, it.secret));
    sec.appendChild(el("div", { class: "toolbar", style: "margin-top:8px" },
      el("button", {
        class: "btn ghost small icon",
        html: ICON.copy + "<span>Copiar</span>",
        onclick: (e) => copyText(e, it.secret, "Contraseña copiada"),
      }),
    ));
  } else {
    const noPass = (via === "webshell" || via === "privesc")
      ? "No hay contraseña: el acceso fue por ejecución o sesión, no por login."
      : "No consta contraseña en disco (la cuenta se registró sin capturar el secreto).";
    sec.appendChild(el("div", { class: "empty" }, noPass));
  }
  body.appendChild(sec);
  openModal("Cuenta " + (it.principal || ""), body);
}

export function identityTable(items) {
  const tbl = el("table", { class: "dtable" }, el("thead", {}, el("tr", {},
    ...["Principal", "Host / IP", "Vía", "Priv", "Ámbito", "Finding"].map((h) => el("th", {}, h)),
  )));
  const tb = el("tbody", {});
  for (const it of items) {
    tb.appendChild(el("tr", {
      class: "clickable",
        title: "Ver el detalle" + (it.has_secret ? " y la contraseña" : ""),
      onclick: () => openIdentity(it),
    },
      el("td", { class: "wrapcell" }, it.principal || "—", it.has_secret ? el("span", { class: "muted" }, " · cred") : null, it.reviewed ? el("span", { class: "badge reviewed", title: "Contrastado con consola y disco" }, "revisado") : null),
      el("td", { class: "wrapcell" }, identityWhere(it)),
      el("td", {}, it.via || "—"),
      el("td", {}, el("span", { class: "badge " + (it.priv === "root" || it.priv === "admin" ? "proven" : "") }, it.priv || "user")),
      el("td", { class: "muted" }, it.scope || ""),
      el("td", { class: "muted" }, it.finding || "—"),
    ));
  }
  tbl.appendChild(tb);
  return tbl;
}

export function tabIdentities(panel, run) {
  const seq = state.tabSeq;
  const draw = (items) => {
    panel.innerHTML = "";
    const rows = items || [];
    const got = rows.filter((i) => i.status === "compromised");
    const enumed = rows.filter((i) => i.status !== "compromised");
    if (!rows.length) {
      panel.appendChild(el("div", { class: "empty" }, "Aún no hay cuentas. Aparecen al haber login, SSH o un hallazgo con usuario (también en AD: varios principals en la misma IP)."));
      return;
    }
    if (got.length) {
      panel.appendChild(el("h3", { class: "tabsec" }, "Confirmadas (" + got.length + ")"));
      panel.appendChild(identityTable(got));
    }
    if (enumed.length) {
      panel.appendChild(el("h3", { class: "tabsec", style: "margin-top:22px" }, "Enumeradas (" + enumed.length + ")"));
      panel.appendChild(identityTable(enumed));
    }
  };
  let firma = null;
  const paint = () => {
    const datos = ((run.mission && run.mission.notebook) || {}).identities || [];
    const f = JSON.stringify(datos);
    if (f === firma) return;
    firma = f;
    draw(datos);
  };
  const load = (first) => {
    if (run.mission) { paint(); return; }
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${run.run_id}`).then((r) => {
      if (state.tabSeq !== seq) return;
      run.mission = r.mission || run.mission;
      paint();
    }).catch((e) => { if (first) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}

export function tabNotebook(panel, run) {
  const seq = state.tabSeq;
  const draw = (nb, cons) => {
    panel.innerHTML = "";
    if (!nb) { panel.appendChild(el("div", { class: "empty" }, "Sin engagement.json todavía.")); return; }
    if (nb.next_move) {
      panel.appendChild(el("div", { class: "nb-next" }, el("div", { class: "lbl" }, "Siguiente paso"), el("p", {}, nb.next_move)));
    }
    panel.appendChild(el("div", { class: "nb-meta muted" }, [nb.phase && ("fase " + nb.phase), nb.layer && ("capa " + nb.layer), nb.updated && fmtTs(nb.updated)].filter(Boolean).join(" · ")));
    const hyps = nb.hypotheses || [];
    panel.appendChild(el("h3", { class: "tabsec" }, "Hipótesis (" + hyps.length + ")"));
    if (!hyps.length) panel.appendChild(el("div", { class: "empty" }, "El critic aún no ha sembrado hipótesis."));
    else {
      const ul = el("div", { class: "nb-hyps" });
      for (const h of hyps) {
        ul.appendChild(el("div", { class: "nb-hyp " + (h.status || "") },
          el("span", { class: "badge" }, h.status || "viva"),
          el("span", {}, h.text || ""),
          h.fails ? el("span", { class: "muted" }, "fallos " + h.fails) : null,
        ));
      }
      panel.appendChild(ul);
    }
    const loops = nb.loops || [];
    if (loops.length) {
      panel.appendChild(el("h3", { class: "tabsec" }, "Bucles"));
      panel.appendChild(el("div", { class: "muted" }, loops.map((l) => (l.cls || "?") + " ×" + (l.count || 0)).join(" · ")));
    }
    const tried = nb.tried || [];
    panel.appendChild(el("h3", { class: "tabsec" }, "Tried (" + tried.length + ")"));
    if (tried.length) {
      const tbl = el("table", { class: "dtable" }, el("thead", {}, el("tr", {}, ...["Hora", "Clase", "Comando"].map((h) => el("th", {}, h)))));
      const tb = el("tbody", {});
      for (const t of tried.slice().reverse()) {
        tb.appendChild(el("tr", {},
          el("td", { class: "muted" }, fmtTs(t.ts)),
          el("td", {}, t.kind || ""),
          el("td", { class: "wrapcell" }, t.argv || ""),
        ));
      }
      tbl.appendChild(tb);
      panel.appendChild(tbl);
    }
    const idents = (nb.identities || []).filter((i) => i.status === "compromised");
    if (idents.length) {
      panel.appendChild(el("h3", { class: "tabsec" }, "Cuentas (" + idents.length + ")"));
      panel.appendChild(identityTable(idents));
    }
    if (isCtf(run) && (nb.flags || []).length) {
      panel.appendChild(el("h3", { class: "tabsec" }, "Flags"));
      for (const f of nb.flags) {
        panel.appendChild(el("div", { class: "muted" }, [f.kind, f.value, f.path].filter(Boolean).join(" · ")));
      }
    }
    if (cons && (cons.history || []).length) {
      panel.appendChild(el("h3", { class: "tabsec" }, "Conciencia"));
      const hist = el("div", { class: "conscience-hist" });
      for (const h of (cons.history || []).slice().reverse()) {
        hist.appendChild(el("div", { class: "conscience-hist-row" },
          el("span", { class: "muted" }, fmtTs(h.iso || h.ts)),
          el("b", {}, (h.action || h.verdict || "").toUpperCase()),
          el("span", {}, [h.kind, h.what].filter(Boolean).join(" — ")),
        ));
      }
      panel.appendChild(hist);
    }
  };
  let firma = null;
  const paint = () => {
    const nb = (run.mission && run.mission.notebook) || {};
    const f = JSON.stringify([nb, run.conscience || null]);
    if (f === firma) return;
    firma = f;
    draw(nb, run.conscience);
  };
  const load = (first) => {
    if (run.mission) { paint(); return; }
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${run.run_id}`).then((r) => {
      if (state.tabSeq !== seq) return;
      run.mission = r.mission || run.mission;
      run.conscience = r.conscience || run.conscience;
      paint();
    }).catch((e) => { if (first) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}

export function drawNetGraph(graph) {
  const nodes = (graph && graph.nodes) || [];
  const edges = (graph && graph.edges) || [];
  if (!nodes.length) return null;
  const w = 720, h = Math.max(220, 80 + nodes.length * 36);
  const cols = { host: 0, access: 1, service: 2 };
  const buckets = { 0: [], 1: [], 2: [] };
  nodes.forEach((n) => {
    const k = String(n.kind || "host");
    buckets[cols[k] != null ? cols[k] : 0].push(n);
  });
  const pos = {};
  for (const [col, list] of Object.entries(buckets)) {
    list.forEach((n, i) => {
      pos[n.id] = { x: 90 + Number(col) * 220, y: 40 + i * 48 };
    });
  }
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("class", "net-graph");
  for (const e of edges) {
    const a = pos[e.from || e.src], b = pos[e.to || e.dst];
    if (!a || !b) continue;
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", a.x); line.setAttribute("y1", a.y);
    line.setAttribute("x2", b.x); line.setAttribute("y2", b.y);
    line.setAttribute("class", "net-edge");
    svg.appendChild(line);
  }
  for (const n of nodes) {
    const p = pos[n.id] || { x: 40, y: 40 };
    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    c.setAttribute("cx", p.x); c.setAttribute("cy", p.y); c.setAttribute("r", 8);
    c.setAttribute("class", "net-node" + (graph.current === n.id ? " current" : "") + (n.reachable === false ? " dark" : ""));
    const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
    t.setAttribute("x", p.x + 14); t.setAttribute("y", p.y + 4);
    t.setAttribute("class", "net-label");
    const label = n.label || n.id || "";
    t.textContent = label.length > 42 ? label.slice(0, 41) + "…" : label;
    g.appendChild(c); g.appendChild(t); svg.appendChild(g);
  }
  return svg;
}

export function tabNetwork(panel, runId, run) {
  let sig = "";
  let gen = 0;
  const load = (first) => {
    const my = ++gen;
    if (first) panel.appendChild(loadingBox());
    Promise.all([
      api.get(`/api/runs/${runId}/activity?part=network`),
      run && run.mission ? Promise.resolve(null) : api.get(`/api/runs/${runId}`).catch(() => null),
    ]).then(([a, detail]) => {
    if (my !== gen || state.activeTab !== "red") return;
    if (detail && detail.mission) run.mission = detail.mission;
    const net = a.network || [];
    const dns = a.dns || [];
    const dl = a.downloads || [];
    const g = (run && run.mission && run.mission.graph) || {};
    const next = net.length + ":" + dns.length + ":" + dl.length + ":" + ((dl[dl.length - 1] || {}).ts || "") + ":" + ((g.nodes || []).length);
    if (!first && next === sig) return;
    sig = next;
    panel.innerHTML = "";
    // destinos fuera de scope primero
    const oos = net.filter((x) => x.out_of_scope);
    if (oos.length) {
      const dests = [...new Set(oos.map((x) => x.dst_ip + (x.dst_port ? ":" + x.dst_port : "")))].slice(0, 8).join(", ");
      panel.appendChild(el("div", { class: "oos-banner", role: "alert" },
        el("span", { class: "oos-ico", "aria-hidden": "true" }, "⚠"),
        el("div", {},
          el("div", { class: "oos-title" }, `${oos.length} destino(s) fuera de scope`),
          el("div", { class: "oos-sub" }, dests),
        ),
      ));
    }
    // Consultas web sueltas a internet (descargas, versiones): se dicen, sin alarma
    const web = net.filter((x) => x.internet);
    if (web.length) {
      const dests = [...new Set(web.map((x) => (x.host || x.dst_ip) + (x.dst_port ? ":" + x.dst_port : "")))].slice(0, 6).join(", ");
      panel.appendChild(el("p", { class: "hint" }, `${web.length} consulta(s) a internet fuera de los targets (descargas, versiones): ${dests}`));
    }
    const graph = run && run.mission && run.mission.graph;
    const svg = drawNetGraph(graph);
    if (svg) {
      panel.appendChild(el("h3", { class: "tabsec" }, "Mapa"));
      panel.appendChild(svg);
    }
    if (!net.length && !dns.length && !dl.length && !svg) { panel.appendChild(el("div", { class: "empty" }, "Sin actividad de red registrada.")); return; }

    if (net.length) {
      panel.appendChild(el("h3", { class: "tabsec" }, `Destinos (${net.length})`));
      const tbl = el("table", { class: "dtable" }, el("thead", {}, el("tr", {}, ...["Destino", "Puerto", "Proto", "Ámbito", "Host", "Vía", "Veces"].map((h) => el("th", {}, h)))));
      const tb = el("tbody", {});
      for (const r of net) {
        tb.appendChild(el("tr", {},
          el("td", {}, r.dst_ip),
          el("td", { class: "num" }, r.dst_port || ""),
          el("td", { class: "muted" }, r.proto || "tcp"),
          el("td", {}, el("span", { class: "scope " + r.scope }, r.scope), r.out_of_scope ? el("span", { class: "oos", title: "fuera de scope" }, " ⚠") : null),
          el("td", { class: "muted" }, r.host || "—"),
          el("td", { class: "muted" }, r.via || r.result || "—"),
          el("td", { class: "num" }, String(r.count)),
        ));
      }
      tbl.appendChild(tb);
      panel.appendChild(tbl);
    }

    if (dns.length) {
      panel.appendChild(el("h3", { class: "tabsec", style: "margin-top:22px" }, `Nombres / DNS (${dns.length})`));
      const chips = el("div", { class: "model-chips" });
      for (const d of dns) chips.appendChild(el("span", { class: "chip", title: "origen: " + d.source }, d.name));
      panel.appendChild(chips);
    }

    if (dl.length) {
      panel.appendChild(el("h3", { class: "tabsec", style: "margin-top:22px" }, `Descargas / fetch (${dl.length})`));
      const tbl = el("table", { class: "dtable" }, el("thead", {}, el("tr", {}, ...["Hora", "Objetivo", "Veces", "Comando"].map((h) => el("th", {}, h)))));
      const tb = el("tbody", {});
      for (const d of dl.slice().reverse()) {
        tb.appendChild(el("tr", {},
          el("td", { class: "muted" }, fmtTs(d.ts)),
          el("td", {}, d.target || ""),
          el("td", { class: "num" }, String(d.count || 1)),
          el("td", { class: "wrapcell muted" }, d.argv || ""),
        ));
      }
      tbl.appendChild(tb);
      panel.appendChild(tbl);
    }
  }).catch((e) => { if (first) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { gen++; state.tabSoftRefresh = null; };
}

export const CAT_LABELS = { inbox: "Anexos (tú)", script: "Scripts", finding: "Findings (JSON)", evidence: "Evidencia", report: "Informe", brief: "Brief", state: "Estado", system: "Sistema / logs" };
export const CAT_ORDER = ["inbox", "script", "finding", "evidence", "report", "state", "brief", "system"];
export function catIcon(cat) { if (cat === "script") return ICON.code; if (cat === "finding") return ICON.flag; if (cat === "report" || cat === "brief" || cat === "state") return ICON.doc; if (cat === "system") return ICON.terminal; return ICON.file; }

export function tabFiles(panel, runId, ctf) {
  const seq = state.tabSeq;
  let sig = "";
  const draw = (files) => {
    if (!files.length) { panel.appendChild(el("div", { class: "empty" }, "El agente aún no ha escrito archivos. Aparecerán aquí conforme los cree (STATE.md, findings, scripts…).")); return; }
    const byCat = {};
    for (const f of files) (byCat[f.category] = byCat[f.category] || []).push(f);
    const produced = files.filter((f) => f.category !== "brief" && f.category !== "system");
    if (!produced.length) {
      panel.appendChild(el("div", { class: "empty", style: "margin-bottom:16px" }, "El run acaba de arrancar: de momento solo está el brief y los logs del sistema. STATE.md, scripts y evidencias aparecen aquí en cuanto el agente los escriba."));
    }
    const cats = el("div", { class: "filecats" });
    for (const cat of CAT_ORDER) {
      const list = byCat[cat];
      if (!list || !list.length) continue;
      const block = el("div", { class: "filecat" });
      block.appendChild(el("h3", { html: catIcon(cat) + `<span>${CAT_LABELS[cat] || cat} (${list.length})</span>` }));
      for (const f of list) {
        const dir = f.rel.includes("/") ? f.rel.slice(0, f.rel.lastIndexOf("/") + 1) : "";
        block.appendChild(el("div", { class: "filerow " + cat },
          el("span", { html: catIcon(cat) }),
          el("div", { class: "fname" }, dir ? el("span", { class: "fpath" }, dir) : null, f.name,
            el("span", { class: "forigin " + (f.origin === "agente" ? "agent" : (f.origin === "operador" ? "op" : "sys")), title: f.origin === "agente" ? "Lo escribió el agente en este run" : (f.origin === "operador" ? "Lo adjuntaste tú al lanzar" : "Lo crea Aegis al arrancar el run (brief, meta, logs)") }, f.origin === "agente" ? "agente" : (f.origin === "operador" ? "tú" : "sistema"))),
          el("span", { class: "fsize" }, fmtBytes(f.size)),
          f.previewable ? el("button", { class: "btn ghost small", onclick: () => openFile(runId, f) }, "Ver") : el("span", {}),
          (ctf && isFlagPath(f.rel)) ? el("button", { class: "btn ghost small icon", html: ICON.copy + "<span>Copiar</span>", onclick: async (e) => {
            e.stopPropagation();
            try {
              const text = await api.getText(evidenceUrl(runId, f.rel));
              await copyText(e, text, "Flag copiada");
            } catch { toast("No se pudo copiar", "err"); }
          } }) : "",
          el("a", { class: "btn ghost small icon", href: withTok(evidenceUrl(runId, f.rel, "?download=1")), html: ICON.download + "<span>Descargar</span>" }),
        ));
      }
      cats.appendChild(block);
    }
    panel.appendChild(cats);
  };
  const load = (first) => {
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/tree`).then((files) => {
      if (state.tabSeq !== seq) return;
      const next = (files || []).map((f) => f.rel + ":" + f.size).join("|");
      if (!first && next === sig) return;
      sig = next;
      panel.innerHTML = "";
      draw(files || []);
    }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}

export const HL_LANGS = {
  py: { lc: /#.*/, kw: ["def", "class", "return", "import", "from", "as", "if", "elif", "else", "for", "while", "try", "except", "finally", "with", "in", "not", "and", "or", "is", "None", "True", "False", "lambda", "pass", "break", "continue", "raise", "yield", "global", "nonlocal", "assert", "del", "async", "await", "self", "print"] },
  sh: { lc: /#.*/, kw: ["if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "until", "case", "esac", "function", "return", "export", "local", "set", "read", "echo", "cd", "source", "sudo", "then", "exit", "eval", "trap"] },
  js: { lc: /\/\/.*/, kw: ["const", "let", "var", "function", "return", "if", "else", "for", "while", "do", "try", "catch", "finally", "class", "new", "import", "from", "export", "default", "await", "async", "of", "in", "typeof", "instanceof", "null", "true", "false", "undefined", "this", "yield", "switch", "case", "break", "continue", "throw", "extends", "super"] },
  json: { json: true },
  generic: { lc: /(#|\/\/).*/, kw: ["if", "else", "for", "while", "return", "function", "def", "class", "import", "true", "false", "null", "public", "private", "static", "void", "int", "string"] },
};
export function langFor(suffix) {
  const s = String(suffix || "").toLowerCase().replace(/^\./, "");
  if (s === "py") return "py";
  if (["sh", "bash", "zsh", "ksh"].includes(s)) return "sh";
  if (["js", "mjs", "ts", "tsx", "jsx", "go", "c", "cc", "cpp", "h", "hpp", "rs", "java", "php", "lua", "kt", "swift", "scala"].includes(s)) return "js";
  if (s === "json") return "json";
  if (["md", "markdown", "txt", "log", "text", "yaml", "yml", "ini", "conf", "cfg", "toml", "csv", "tsv", "xml", "html", "htm", "nmap", "gnmap", "out", ""].includes(s)) return "text";
  return "generic";
}
export const HL_SENT = "\uE000";
export function hlEsc(s) { return String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c])); }
export function hlLine(line, lang) {
  if (lang === "text") return hlEsc(line);
  let s = hlEsc(line);
  const store = [];
  const stash = (html) => { store.push(html); return HL_SENT; };
  if (lang === "json") {
    s = s.replace(/("(?:\\.|[^"\\])*")(\s*:)/g, (m, k, c) => stash(`<span class="hl-key">${k}</span>`) + c);
    s = s.replace(/"(?:\\.|[^"\\])*"/g, (m) => stash(`<span class="hl-str">${m}</span>`));
    s = s.replace(/\b0x[0-9a-fA-F]+\b|-?\b\d[\d_.eE+-]*\b/g, (m) => stash(`<span class="hl-num">${m}</span>`));
    s = s.replace(/\b(true|false|null)\b/g, (m) => `<span class="hl-kw">${m}</span>`);
  } else {
    const rules = HL_LANGS[lang] || HL_LANGS.generic;
    s = s.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, (m) => stash(`<span class="hl-str">${m}</span>`));
    if (rules.lc) s = s.replace(rules.lc, (m) => stash(`<span class="hl-com">${m}</span>`));
    s = s.replace(/\b0x[0-9a-fA-F]+\b|\b\d[\d_.]*\b/g, (m) => stash(`<span class="hl-num">${m}</span>`));
    if (rules.kw && rules.kw.length) {
      const re = new RegExp("\\b(" + rules.kw.join("|") + ")\\b", "g");
      s = s.replace(re, (m) => `<span class="hl-kw">${m}</span>`);
    }
  }
  let i = 0;
  return s.replace(new RegExp(HL_SENT, "g"), () => store[i++]);
}
export function renderCode(text, suffix) {
  const lang = langFor(suffix);
  const lines = String(text).replace(/\n$/, "").split("\n");
  const gutter = lines.map((_, i) => i + 1).join("\n");
  return el("div", { class: "codeview" },
    el("pre", { class: "code-gutter" }, gutter),
    el("pre", { class: "code-body", html: lines.map((l) => hlLine(l, lang)).join("\n") }),
  );
}
export function suffixOf(name) { const n = String(name || ""); const i = n.lastIndexOf("."); return i > 0 ? n.slice(i) : ""; }

export async function openFile(runId, f) {
  let text = "";
  try { text = await api.getText(evidenceUrl(runId, f.rel)); } catch (e) { text = "No se pudo cargar: " + e.message; }
  const suffix = f.suffix || suffixOf(f.name);
  const isMd = /\.(md|markdown)$/i.test(suffix) || /\.(md|markdown)$/i.test(f.name);
  const view = isMd ? el("div", { class: "report md-view", html: miniMarkdown(text) }) : renderCode(text, suffix);
  const body = el("div", {},
    el("div", { class: "toolbar" },
      el("a", { class: "btn ghost small icon", href: withTok(evidenceUrl(runId, f.rel, "?download=1")), html: ICON.download + "<span>Descargar</span>" }),
      (state._ctfView && (isFlagPath(f.rel) || findingKind({ title: f.name, kind: "" }) === "flag")) ? copyFileBtn(text, "Flag copiada") : "",
      el("span", { class: "mono-small" }, f.rel + " · " + fmtBytes(f.size)),
    ),
    view,
  );
  openModal(f.name, body);
}

export const KIND_LABEL = { flag: "flag", vuln: "vuln", cve: "CVE", misconfig: "misconfig", info: "info" };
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
  const sev = (kind === "flag") ? "info" : (f.severity || "info");
  const draft = !!f.draft;
  const prose = findingProse(f);
  const blurb = draft
    ? "El modelo del run está escribiendo la ficha."
    : prose.explain;
  return el("div", { class: "frow sev-" + sev + (draft ? " draft" : ""), onclick: draft ? undefined : () => openFinding(runId, f, ctf) },
    el("span", { class: "frow-bar" }),
    el("span", { class: "frow-id" }, f.id || "—"),
    el("div", { class: "frow-main" },
      el("span", { class: "frow-title" }, draft ? "Redactando…" : (f.title || "(sin título)")),
      blurb ? el("span", { class: "frow-sum" }, blurb) : null,
      draft ? null : (f.asset ? el("span", { class: "frow-asset" }, f.asset) : null),
      (!draft && pocChip(f)) ? el("span", { class: "frow-asset" }, pocChip(f)) : null,
    ),
    el("span", { class: "frow-tags" },
      el("span", { class: "badge kind " + kindLabel }, KIND_LABEL[kindLabel] || kindLabel),
      el("span", { class: "sev " + sev }, sev),
      el("span", { class: "badge " + (f.status === "proven" ? "proven" : "suspected") }, f.status === "proven" ? "proven" : "suspected"),
      f.reviewed ? el("span", { class: "badge reviewed", title: "Contrastado con consola y disco" }, "revisado") : null,
    ),
  );
}
export function tabFindings(panel, runId, ctf) {
  const seq = state.tabSeq;
  let sig = "";
  const load = (first) => {
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/findings`).then((items) => {
    if (state.tabSeq !== seq) return;
    const next = (items || []).map((f) => [f.id, f.status, f.title, f.severity, f.draft ? "d" : ""].join(":")).join("|");
    if (!first && next === sig) return;
    sig = next;
    panel.innerHTML = "";
    const shown = (items || []).filter((f) => String(f.kind || "").toLowerCase() !== "flag");
    if (!shown.length) {
      panel.appendChild(el("div", { class: "empty" }, ctf
        ? "Las flags van en Contrato CTF. Aquí solo vulns, CVE y misconfigs."
        : "Aquí aparecen los findings que se vayan encontrando."));
      return;
    }
    const list = el("div", { class: "frows" });
    for (const f of shown) list.appendChild(findingRow(runId, f, ctf));
    panel.appendChild(list);
  }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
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
  const box = el("div", { class: "f-block" }, el("div", { class: "lbl" }, "Origen del PoC"));
  box.appendChild(el("div", { class: "f-explain" }, p.label || (origin === "inline"
    ? "No hay rastro de un PoC en GitHub, Exploit-DB ni searchsploit. La prueba es el comando in-line."
    : origin)));
  if (local.length) {
    for (const path of local) box.appendChild(el("pre", { class: "f-proof" }, path));
  }
  if (urls.length) {
    const ul = el("div", { class: "poc-urls" });
    for (const u of urls) {
      // Las escribe el agente: solo http(s) es enlace (nada de javascript:, data:, file:…)
      const web = /^https?:\/\//i.test(String(u).trim());
      ul.appendChild(web ? el("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, u) : el("code", {}, u));
    }
    box.appendChild(ul);
  }
  return box;
}

export function openFinding(runId, f, ctf) {
  const kind = findingKind(f);
  ctf = !!ctf;
  const prose = findingProse(f);
  const explain = prose.explain;
  const proof = prose.proof;
  const body = el("div", {},
    el("div", { class: "rd-meta", style: "margin-bottom:12px" },
      el("span", { class: "chip" }, f.id || "—"),
      el("span", { class: "badge kind " + ((kind === "flag" && !ctf) ? "info" : kind) }, KIND_LABEL[(kind === "flag" && !ctf) ? "info" : kind] || kind),
      el("span", { class: "sev " + ((kind === "flag") ? "info" : (f.severity || "info")) }, (kind === "flag") ? "info" : (f.severity || "info")),
      el("span", { class: "badge " + (f.status === "proven" ? "proven" : "suspected") }, f.status || "suspected"),
      f.reviewed ? el("span", { class: "badge reviewed" }, "revisado") : null,
      f.asset ? el("span", { class: "chip mono", title: "Activo afectado" }, f.asset) : null,
      pocChip(f) ? el("span", { class: "chip" }, pocChip(f)) : null,
    ),
  );
  const poc = pocBlock(f);
  if (poc) body.appendChild(poc);
  if (explain) {
    body.appendChild(el("div", { class: "f-block" },
      el("div", { class: "lbl" }, "Qué se observó"),
      el("div", { class: "f-explain" }, explain),
    ));
  }
  if (proof) {
    body.appendChild(el("div", { class: "f-block" },
      el("div", { class: "lbl" }, "Prueba (comando / pasos)"),
      el("pre", { class: "f-proof" }, proof),
    ));
  }
  // no duplicar argv si ya está en proof
  const cmdArgv = f.command && f.command.argv ? String(f.command.argv).trim() : "";
  const proofNorm = proof.replace(/\s+/g, " ").trim();
  const cmdNorm = cmdArgv.replace(/\s+/g, " ").trim();
  const cmdRedundant = cmdNorm && proofNorm && (proofNorm.includes(cmdNorm) || cmdNorm.includes(proofNorm));
  if (cmdArgv && !cmdRedundant) {
    body.appendChild(el("div", { class: "f-block" },
      el("div", { class: "lbl" }, "Comando que lo probó"),
      el("pre", { class: "f-proof" }, (f.command.ts ? fmtTs(f.command.ts) + "  " : "") + cmdArgv),
    ));
  }
  if (f.impact) {
    body.appendChild(el("div", { class: "f-block" },
      el("div", { class: "lbl" }, "Impacto"),
      el("div", { class: "f-explain" }, f.impact),
    ));
  }
  if (prose.leaks && !explain.includes(prose.leaks.split("\n")[0])) {
    body.appendChild(el("div", { class: "f-block" },
      el("div", { class: "lbl" }, "Fugas"),
      el("pre", { class: "f-proof" }, prose.leaks),
    ));
  }
  const ev = Array.isArray(f.evidence) ? f.evidence : [];
  if (ev.length) {
    const box = el("div", { class: "f-block" }, el("div", { class: "lbl" }, "Salida que lo demuestra"));
    for (const rel of ev) {
      const card = el("div", { class: "ev-card" });
      box.appendChild(card);
      if (!evidenceIsFile(rel)) {
        card.appendChild(el("div", { class: "ev-cap" }, "Nota del agente (no es un fichero)"));
        card.appendChild(el("pre", {}, String(rel)));
        continue;
      }
      card.appendChild(el("div", { class: "muted" }, "cargando " + rel + "…"));
      api.getText(evidenceUrl(runId, rel)).then((text) => {
        card.innerHTML = "";
        const clip = text.length > 1200 ? text.slice(0, 1200) + "\n…" : text;
        card.appendChild(el("div", { class: "ev-cap" }, captionEvidence(rel, text)));
        card.appendChild(el("pre", {}, clip || "(vacío)"));
        card.appendChild(el("div", { class: "toolbar", style: "margin-top:8px" },
          el("button", { class: "btn ghost small", onclick: () => openFile(runId, { name: String(rel).split("/").pop(), rel, size: 0 }) }, "Abrir"),
          (ctf && (kind === "flag" || isFlagPath(rel))) ? copyFileBtn(text, "Flag copiada") : "",
          el("a", { class: "btn ghost small icon", href: withTok(evidenceUrl(runId, rel, "?download=1")), html: ICON.download + "<span>Descargar</span>" }),
        ));
      }).catch(() => { card.textContent = "No se pudo leer " + rel; });
    }
    body.appendChild(box);
  }
  openModal(f.title || f.id || "Finding", body);
}

export function tabReport(panel, runId) {
  const seq = state.tabSeq;
  let sig = "";
  const load = (first) => {
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/report`).then((r) => {
    if (state.tabSeq !== seq) return;
    const md = r.markdown || "";
    if (!first && md === sig) return;
    sig = md;
    panel.innerHTML = "";
    if (!md.trim()) { panel.appendChild(el("div", { class: "empty" }, "Aún no hay informe. Se escribe al cerrar el run y se alinea solo con Findings y Cuentas.")); return; }
    const rep = el("div", { class: "report md-view", html: miniMarkdown(md) });
    attachExport(rep, runId);
    panel.appendChild(rep);
  }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}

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
    const verdict = c.last_verdict === "ok" ? "SIGUE" : (c.last_verdict === "repeat" ? "AVISA" : (c.last_verdict === "stuck" ? "corte" : (c.last_verdict || "ok")));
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
  if (c.phase === "stuck") return { val: "corte", sub: join(reviews, next) };
  if (c.phase === "repeat" || c.last_verdict === "repeat") return { val: "AVISA", sub: join(reviews, next) };
  if (c.reviews) return { val: c.last_verdict === "ok" ? "SIGUE" : (c.last_verdict || "ok"), sub: join(reviews, next) };
  return { val: "—", sub: next };
}

export function conscienceKpi(c, ended) {
  const info = conscienceLabel(c, ended);
  return ["conscience", "Conciencia", info.val, info.sub, info.cls || ""];
}

export function conscienceCard(c, brief, ended) {
  const info = conscienceLabel(c, ended);
  const card = el("div", { class: "conscience-card" + (!ended && c && (c.phase === "overdue" || c.phase === "dead") ? " overdue" : "") });
  card.appendChild(el("h2", {}, "Conciencia"));
  card.appendChild(el("div", { class: "cc-meta" }, (info.val + (info.sub ? " · " + info.sub : "")) || "sin datos"));
  const hist = (c && c.history) || [];
  if (hist.length) {
    const box = el("div", { class: "conscience-hist" });
    for (const h of hist.slice().reverse()) {
      box.appendChild(el("div", { class: "conscience-hist-row" },
        el("span", { class: "muted" }, fmtTs(h.iso || h.ts)),
        el("b", {}, (h.action || h.verdict || "").toUpperCase()),
        el("span", {}, [h.kind, h.what].filter(Boolean).join(" — ")),
      ));
    }
    card.appendChild(box);
  }
  // quita el H1 "CONSCIENCE" del markdown (ya hay h2 Conciencia)
  const cleanBrief = String(brief || "").replace(/^\s*#{0,6}\s*conscienc[eia]+\s*$/gim, "").replace(/^\s+/, "");
  if (cleanBrief.trim()) {
    card.appendChild(el("div", { class: "report", html: miniMarkdown(cleanBrief) }));
  } else if (ended) {
    card.appendChild(el("p", {}, info.sub || "Sin revisiones en este run."));
  } else if (c && c.phase === "pending") {
    const retry = c.fail_n
      ? ("El juez falló" + (c.last_error ? " (" + c.last_error + ")" : "") + ". Reintento automático en unos minutos.")
      : "La primera revisión es a los 20 minutos. El veredicto sale aquí y en la consola (marca cian a la izquierda).";
    card.appendChild(el("p", {}, retry));
  } else if (c && (c.phase === "overdue" || c.phase === "dead")) {
    const extra = c.last_error ? " Último error: " + c.last_error + "." : "";
    card.appendChild(el("p", {}, "Debería haber revisado ya." + extra + " Si el reloj del host no está vivo, usa Reenganchar en la cabecera (o aegis watch)."));
  } else {
    card.appendChild(el("p", {}, "Todavía no hay briefing. Cuando salte, el veredicto aparece aquí y en la consola."));
  }
  return card;
}

export function tabState(panel, runId, run) {
  const seq = state.tabSeq;
  let sig = "";
  const load = (first) => {
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/state`).catch(() => ({ markdown: "" })).then((st) => {
    if (state.tabSeq !== seq) return;
    const md = (st && st.markdown) || "";
    const cons = run && run.conscience;
    const brief = (run && run.conscience_md) || "";
    const next = md + "|" + JSON.stringify(cons || {}) + "|" + brief;
    if (!first && next === sig) return;
    sig = next;
    panel.innerHTML = "";
    panel.appendChild(conscienceCard(cons, brief, run && !run.live));
    if (!md.trim()) { panel.appendChild(el("div", { class: "empty" }, "El agente no ha escrito STATE.md.")); return; }
    panel.appendChild(el("div", { class: "report", html: miniMarkdown(md) }));
  }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}
