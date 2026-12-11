import { ICON, api, copyBtn, el, evidenceUrl, fmtBytes, fmtTs, state, toast, withTok } from "./lib.js";
import { isCtf, isFlagPath } from "./runinfo.js";
import { loadingBox } from "./rundetail.js";
import { codeBox, miniMarkdown, openModal } from "./modals.js";
import { findingChips } from "./tabs-core.js";

const IC_WARN = '<svg viewBox="0 0 24 24" class="ic"><path d="M12 3l10 18H2L12 3z"/><path d="M12 10v5M12 18v.5"/></svg>';
const SCOPE_LABEL = { internal: "interno", external: "externo", local: "local" };

function scopeBadge(scope) {
  const raw = String(scope || "").trim();
  if (!raw) return null;
  const k = raw.toLowerCase();
  const known = Object.prototype.hasOwnProperty.call(SCOPE_LABEL, k);
  return el("span", { class: "scope" + (known ? " " + k : "") }, known ? SCOPE_LABEL[k] : raw);
}

function isHighPriv(priv) {
  return /^(root|admin|administrator|system)$/i.test(String(priv || "").trim());
}

export function tabCommands(panel, runId) {
  let sig = null;
  const abiertos = new Set();   // comandos desplegados: siguen así cuando llega uno nuevo
  let gen = 0;
  let loadedOnce = false;
  const load = (first) => {
    const my = ++gen;
    if (first) panel.appendChild(loadingBox());
    api.get(`/api/runs/${runId}/activity?part=commands`).then((a) => {
      if (my !== gen || state.activeTab !== "comandos") return;
      loadedOnce = true;
      const cmds = a.commands || [];
      const next = cmds.map((c) => [c.argv || "", c.exit ?? "", c.count || 1, c.ts || "", (c.stdout || "").length, (c.stderr || "").length].join("|")).join(";");
      if (!first && next === sig) return;
      sig = next;
      panel.innerHTML = "";
      if (!cmds.length) { panel.appendChild(el("div", { class: "empty" }, "Todavía no hay comandos registrados.")); return; }
      const tbl = el("table", { class: "dtable cmd-table" }, el("thead", {}, el("tr", {}, ...["Hora", "Comando", "Salida", ""].map((h) => el("th", {}, h)))));
      const tb = el("tbody", {});
      for (const c of cmds.slice().reverse()) {
        const out = (c.stdout || "").trim();
        const err = (c.stderr || "").trim();
        const hasIO = out || err;
        const exit = c.exit;
        let excls = "bad";
        let exText = `exit ${exit}`;
        if (exit === 0 || exit === "0" || exit === "completed") {
          excls = "ok";
          exText = "exit 0";
        } else if (exit == null || exit === "") {
          excls = "na";
          exText = "—";
        } else if (exit === "pending" || exit === "running") {
          excls = "na";
          exText = "en curso";
        }
        const bodyInner = el("div", { class: "exp-body" });
        if (hasIO) {
          if (out) bodyInner.appendChild(codeBox(c.stdout, { label: "stdout", wrap: true }));
          if (err) bodyInner.appendChild(codeBox(c.stderr, { label: "stderr", wrap: true, tone: "crit" }));
          if (c.truncated) {
            bodyInner.appendChild(el("p", { class: "exp-note" }, "Salida recortada. El resto está en Consola o en la evidencia del hallazgo."));
          }
        } else {
          bodyInner.appendChild(el("p", { class: "exp-note" }, "Sin salida capturada (comando silencioso o todavía en curso)."));
        }
        const clave = (c.ts || "") + "|" + (c.argv || "");
        const isOpen = abiertos.has(clave);
        const bodyRow = el("tr", { class: "exp-row" + (isOpen ? "" : " hidden") }, el("td", { colspan: "4" }, bodyInner));
        const row = el("tr", {
          class: "exp",
          tabindex: "0",
          "aria-expanded": isOpen ? "true" : "false",
          onclick: () => {
            const ver = bodyRow.classList.toggle("hidden") === false;
            if (ver) abiertos.add(clave); else abiertos.delete(clave);
            row.setAttribute("aria-expanded", ver ? "true" : "false");
          },
        },
          el("td", { class: "cell-time" }, fmtTs(c.ts)),
          el("td", { class: "cell-cmd" },
            el("div", { class: "cmd-cell" },
              el("code", { class: "cmd-text" }, c.argv || ""),
              (c.count > 1) ? el("span", { class: "cmd-count" }, `×${c.count}`) : null,
            ),
          ),
          el("td", {}, el("span", { class: "exitcode " + excls }, exText)),
          el("td", { class: "cell-actions" },
            copyBtn(c.argv || "", { title: "Copiar comando", ok: "Comando copiado" }),
            el("span", { class: "exp-chev", "aria-hidden": "true" }),
          ),
        );
        tb.appendChild(row); tb.appendChild(bodyRow);
      }
      tbl.appendChild(tb);
      panel.appendChild(tbl);
    }).catch((e) => { if ((first || !loadedOnce) && my === gen && state.activeTab === "comandos") { sig = null; panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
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
      panel.appendChild(el("div", { class: "empty" }, "Todavía no hay cadena. Aparece cuando hay reconocimiento, acceso o hallazgos."));
      return;
    }
    const list = el("ol", { class: "chain-flow" });
    steps.forEach((st, idx) => {
      const chips = st.finding ? findingChips(run.run_id, st.finding, isCtf(run)) : [];
      const rawDet = String(st.detail || "").trim();
      const detText = /^(full|assess|recon|net)$/i.test(rawDet) ? ("Modo " + rawDet.toLowerCase()) : rawDet;
      list.appendChild(el("li", { class: "chain-node" + (st.ok ? " ok" : "") },
        el("div", { class: "chain-rail" }, el("span", { class: "chain-num" }, String(idx + 1))),
        el("div", { class: "chain-card" },
          el("div", { class: "chain-top" },
            el("span", { class: "chain-lab" }, st.label || ""),
            st.ok ? el("span", { class: "badge tone-ok" }, "Hecho") : el("span", { class: "badge" }, "Pendiente"),
            st.ts ? el("time", { class: "chain-time" }, fmtTs(st.ts)) : null,
          ),
          detText ? el("p", { class: "chain-detail" }, detText) : null,
          chips.length ? el("div", { class: "chain-links" }, ...chips) : null,
        ),
      ));
    });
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
    }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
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

export function openIdentity(it, runId, ctf) {
  it = it || {};
  const rid = runId || state.viewRun || state.liveId || "";
  const isCtfRun = typeof ctf === "boolean" ? ctf : !!state._ctfView;
  const has = !!String(it.secret || "").trim();
  const via = String(it.via || "");
  const priv = it.priv || "user";
  const chips = it.finding ? findingChips(rid, it.finding, isCtfRun) : [];
  const body = el("div", { class: "identity-detail" },
    el("div", { class: "fd-tags" },
      el("span", { class: "chip" }, it.principal || "—"),
      via ? el("span", { class: "chip" }, via) : null,
      el("span", { class: "badge priv" + (isHighPriv(priv) ? " high" : "") }, priv),
      scopeBadge(it.scope),
      ...chips,
    ),
    el("section", { class: "f-block" },
      el("div", { class: "lbl" }, "Cómo se consiguió"),
      el("div", { class: "f-explain" }, it.how || "Sin detalle de la vía."),
    ),
    el("section", { class: "f-block" },
      el("div", { class: "lbl" }, "Dónde"),
      el("div", { class: "f-explain" }, identityWhere(it)),
    ),
  );
  if (has) {
    body.appendChild(el("section", { class: "f-block" },
      codeBox(it.secret, { label: "Contraseña", wrap: true, copyOk: "Contraseña copiada" }),
    ));
  } else {
    const noPass = (via === "webshell" || via === "privesc")
      ? "No hay contraseña: el acceso fue por ejecución o sesión, no por login."
      : "No consta contraseña en disco (la cuenta se registró sin capturar el secreto).";
    body.appendChild(el("section", { class: "f-block" },
      el("div", { class: "lbl" }, "Contraseña"),
      el("p", { class: "hint" }, noPass),
    ));
  }
  openModal("Cuenta · " + (it.principal || "—"), body);
}

export function identityTable(items, runId, ctf) {
  const rid = runId || state.viewRun || state.liveId || "";
  const isCtfRun = typeof ctf === "boolean" ? ctf : !!state._ctfView;
  const list = Array.isArray(items) ? items : [];
  const sorted = [
    ...list.filter((i) => i && i.status === "compromised"),
    ...list.filter((i) => i && i.status !== "compromised"),
  ];
  const tbl = el("table", { class: "dtable acc-table" }, el("thead", {}, el("tr", {},
    ...["Estado", "Cuenta", "Host / IP", "Vía", "Privilegio", "Hallazgo", ""].map((h) => el("th", {}, h)),
  )));
  const tb = el("tbody", {});
  for (const it of sorted) {
    const hasSecret = !!String(it.secret || "").trim();
    const priv = it.priv || "user";
    const chips = it.finding ? findingChips(rid, it.finding, isCtfRun) : [];
    tb.appendChild(el("tr", {
      class: "clickable",
      tabindex: "0",
      title: "Ver el detalle",
      onclick: () => openIdentity(it, rid, isCtfRun),
    },
      el("td", {}, it.status === "compromised"
        ? el("span", { class: "badge tone-ok" }, "Comprometida")
        : el("span", { class: "badge" }, "Enumerada")),
      el("td", {},
        el("span", { class: "acc-principal" }, it.principal || "—"),
        it.reviewed ? el("span", { class: "badge reviewed", title: "Contrastado con consola y disco" }, "revisado") : null,
      ),
      el("td", {}, identityWhere(it), scopeBadge(it.scope)),
      el("td", {}, it.via ? el("span", { class: "chip" }, it.via) : "—"),
      el("td", {}, el("span", { class: "badge priv" + (isHighPriv(priv) ? " high" : "") }, priv)),
      el("td", {}, ...(chips.length ? chips : ["—"])),
      el("td", { class: "cell-actions" },
        hasSecret ? copyBtn(it.secret, { title: "Copiar contraseña", ok: "Contraseña copiada" }) : null,
      ),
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
    const secs = ((run.mission && run.mission.notebook) || {}).secrets || [];
    if (!rows.length && !secs.length) {
      panel.appendChild(el("div", { class: "empty" }, "Todavía no hay cuentas ni secretos. Aparecen cuando hay un login, una clave o un hallazgo con secretos en la evidencia."));
      return;
    }
    const wrap = el("div", { class: "accounts" });
    const ctfRun = isCtf(run);
    if (rows.length) {
      const nComp = rows.filter((i) => i && i.status === "compromised").length;
      const nEnum = rows.length - nComp;
      const splitNote = [
        nComp ? `${nComp} ${nComp === 1 ? "comprometida" : "comprometidas"}` : "",
        nEnum ? `${nEnum} ${nEnum === 1 ? "enumerada" : "enumeradas"}` : "",
      ].filter(Boolean).join(" · ");
      wrap.appendChild(el("h3", { class: "tabsec" },
        "Cuentas",
        el("span", { class: "tabsec-n" }, String(rows.length)),
        splitNote ? el("span", { class: "tabsec-sub" }, splitNote) : null));
      wrap.appendChild(identityTable(rows, run.run_id, ctfRun));
    }
    if (secs.length) {
      wrap.appendChild(el("h3", { class: "tabsec" }, "Secretos extraídos en claro", el("span", { class: "tabsec-n" }, String(secs.length))));
      const tbl = el("table", { class: "dtable secrets-table" },
        el("thead", {}, el("tr", {}, ...["Tipo", "Identificador", "Valor", "Origen", "Hallazgo"].map((h) => el("th", {}, h)))),
      );
      const tb = el("tbody", {});
      for (const s of secs) {
        const val = s.value != null ? String(s.value) : "";
        const sChips = s.finding ? findingChips(run.run_id, s.finding, ctfRun) : [];
        const whereFull = String(s.where || "").trim();
        const whereShort = whereFull ? (whereFull.split("/").filter(Boolean).pop() || whereFull) : "—";
        tb.appendChild(el("tr", {},
          el("td", {}, el("span", { class: "pill" }, s.type || "Secreto")),
          el("td", {}, s.name || "—"),
          el("td", {}, val
            ? el("div", { class: "secret-cell has-copy" },
                el("code", { class: "secret-val" }, val),
                copyBtn(val, { title: "Copiar valor", ok: "Secreto copiado" }),
              )
            : "—"),
          el("td", { class: "muted sec-origin", title: whereFull || null }, whereShort),
          el("td", {}, ...(sChips.length ? sChips : ["—"])),
        ));
      }
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
    }
    panel.appendChild(wrap);
  };
  let firma = null;
  const paint = () => {
    const nb = (run.mission && run.mission.notebook) || {};
    const datos = nb.identities || [];
    const f = JSON.stringify([datos, nb.secrets || []]);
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
    }).catch((e) => { if (first && state.tabSeq === seq) { panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { state.tabSoftRefresh = null; };
}

export function drawNetGraph(graph) {
  const nodes = (graph && graph.nodes) || [];
  const edges = (graph && graph.edges) || [];
  if (!nodes.length) return null;
  const NS = "http://www.w3.org/2000/svg";
  const sEl = (tag, attrs) => {
    const node = document.createElementNS(NS, tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  };

  const cols = { host: 0, access: 1, service: 2 };
  const colMeta = [
    { key: 0, title: "EQUIPOS", empty: "Sin equipos" },
    { key: 1, title: "ACCESOS", empty: "Sin accesos mapeados" },
    { key: 2, title: "SERVICIOS", empty: "Sin servicios mapeados" },
  ];
  const buckets = { 0: [], 1: [], 2: [] };
  nodes.forEach((n) => {
    const k = String(n.kind || "host");
    buckets[cols[k] != null ? cols[k] : 0].push(n);
  });

  const padX = 16;
  const cardW = 264;
  const cardH = 38;
  const colGap = 68;
  const rowGap = 14;
  const headerH = 34;
  const padBottom = 16;
  const maxRows = Math.max(1, buckets[0].length, buckets[1].length, buckets[2].length);
  const w = padX * 2 + cardW * 3 + colGap * 2;
  const colX = (c) => padX + c * (cardW + colGap);
  const pos = {};
  for (let c = 0; c < 3; c++) {
    const list = buckets[c];
    list.forEach((n, i) => {
      const x = colX(c);
      const y = headerH + i * (cardH + rowGap);
      pos[n.id] = { col: c, x, y, cy: y + cardH / 2 };
    });
  }
  const hasSkipOverMid = buckets[1].length > 0 && edges.some((e) => {
    const a = pos[e.from || e.src], b = pos[e.to || e.dst];
    return a && b && Math.abs(a.col - b.col) > 1;
  });
  const extraBottom = (hasSkipOverMid && buckets[1].length >= maxRows) ? 28 : 0;
  const h = headerH + maxRows * cardH + Math.max(0, maxRows - 1) * rowGap + padBottom + extraBottom;

  const svg = sEl("svg", { viewBox: `0 0 ${w} ${h}`, class: "net-graph", role: "img", "aria-label": "Mapa de red de equipos, accesos y servicios" });
  svg.style.aspectRatio = `${w} / ${h}`;

  // Cabeceras de columna alineadas al píxel con las tarjetas
  for (const cm of colMeta) {
    const x = colX(cm.key);
    const count = buckets[cm.key].length;
    const hdr = sEl("text", { x: x + 2, y: 18, class: "net-col-hdr" });
    hdr.textContent = count ? `${cm.title} (${count})` : cm.title;
    svg.appendChild(hdr);
    if (!count) {
      svg.appendChild(sEl("rect", { x, y: headerH, width: cardW, height: cardH, rx: 8, class: "net-empty-box" }));
      const et = sEl("text", { x: x + cardW / 2, y: headerH + cardH / 2 + 4, "text-anchor": "middle", class: "net-empty-txt" });
      et.textContent = cm.empty;
      svg.appendChild(et);
    }
  }

  // Capa de aristas (detrás de las tarjetas, conectando borde a borde sin tocar el texto)
  const edgeLayer = sEl("g", { class: "net-edges" });
  const col1Bottom = buckets[1].length ? (headerH + buckets[1].length * cardH + (buckets[1].length - 1) * rowGap) : 0;
  const midClearY = col1Bottom + 18;
  for (const e of edges) {
    const a = pos[e.from || e.src];
    const b = pos[e.to || e.dst];
    if (!a || !b) continue;
    let d;
    let p1x, p1y, p2x, p2y;
    if (a.col === b.col) {
      p1x = a.x + cardW; p1y = a.cy;
      p2x = b.x + cardW; p2y = b.cy;
      const bow = 26;
      d = `M ${p1x} ${p1y} C ${p1x + bow} ${p1y}, ${p2x + bow} ${p2y}, ${p2x} ${p2y}`;
    } else {
      const left = a.col < b.col ? a : b;
      const right = a.col < b.col ? b : a;
      p1x = left.x + cardW; p1y = left.cy;
      p2x = right.x; p2y = right.cy;
      const spansMiddle = (right.col - left.col > 1) && buckets[1].length > 0;
      const hitsMiddle = spansMiddle && !(Math.min(p1y, p2y) > col1Bottom + 8);
      if (hitsMiddle) {
        // Baja en el pasillo izquierdo, corre recta por debajo de TODA la columna central y sube solo tras pasar colX(1) + cardW
        const laneY = midClearY;
        const leftEnd = colX(1) - 8;
        const rightStart = colX(1) + cardW + 8;
        const cL1 = p1x + (leftEnd - p1x) * 0.55;
        const cL2 = leftEnd - (leftEnd - p1x) * 0.45;
        const cR1 = rightStart + (p2x - rightStart) * 0.45;
        const cR2 = p2x - (p2x - rightStart) * 0.55;
        d = `M ${p1x} ${p1y} C ${cL1} ${p1y}, ${cL2} ${laneY}, ${leftEnd} ${laneY} L ${rightStart} ${laneY} C ${cR1} ${laneY}, ${cR2} ${p2y}, ${p2x} ${p2y}`;
      } else {
        const dx = Math.max(24, (p2x - p1x) * 0.5);
        d = `M ${p1x} ${p1y} C ${p1x + dx} ${p1y}, ${p2x - dx} ${p2y}, ${p2x} ${p2y}`;
      }
    }
    edgeLayer.appendChild(sEl("path", { d, class: "net-edge" }));
    edgeLayer.appendChild(sEl("circle", { cx: p1x, cy: p1y, r: 2.5, class: "net-anchor" }));
    edgeLayer.appendChild(sEl("circle", { cx: p2x, cy: p2y, r: 2.5, class: "net-anchor" }));
  }
  svg.appendChild(edgeLayer);

  // Capa de nodos (tarjetas limpias)
  const nodeLayer = sEl("g", { class: "net-nodes" });
  for (const n of nodes) {
    const p = pos[n.id];
    if (!p) continue;
    const kind = String(n.kind || "host");
    const kindCls = (kind === "host" || kind === "access" || kind === "service") ? " kind-" + kind : " kind-host";
    const stateCls = (graph.current === n.id ? " current" : "") + (n.reachable === false ? " dark" : "");
    const g = sEl("g", { class: "net-item" + kindCls + stateCls });
    const fullLabel = String(n.label || n.id || "");
    const titleEl = sEl("title");
    titleEl.textContent = fullLabel;
    g.appendChild(titleEl);
    g.appendChild(sEl("rect", { x: p.x, y: p.y, width: cardW, height: cardH, rx: 8, class: "net-card" + kindCls + stateCls }));
    g.appendChild(sEl("circle", { cx: p.x + 16, cy: p.cy, r: 4.5, class: "net-node" + kindCls + stateCls }));
    const t = sEl("text", { x: p.x + 29, y: p.cy + 4, class: "net-label" + stateCls });
    t.textContent = fullLabel.length > 29 ? fullLabel.slice(0, 28) + "…" : fullLabel;
    g.appendChild(t);
    nodeLayer.appendChild(g);
  }
  svg.appendChild(nodeLayer);
  return svg;
}

const WELL_KNOWN_PORTS = {
  21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
  110: "pop3", 135: "rpc", 139: "smb", 143: "imap", 389: "ldap", 443: "https",
  445: "smb", 587: "smtp", 636: "ldaps", 993: "imaps", 995: "pop3s",
  1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5985: "winrm",
  6379: "redis", 8080: "http", 8443: "https",
};

function enrichGraphServices(graph, net) {
  const baseNodes = (graph && graph.nodes) || [];
  const baseEdges = (graph && graph.edges) || [];
  if (!baseNodes.length) return graph;
  if (baseNodes.some((n) => String(n && n.kind) === "service")) return graph;
  const rows = Array.isArray(net) ? net : [];
  const hostByIp = new Map();
  for (const n of baseNodes) {
    if (String(n.kind || "host") !== "host") continue;
    for (const candidate of [n.id, n.label]) {
      const s = String(candidate || "").trim();
      if (s) hostByIp.set(s, n.id);
    }
  }
  const seen = new Set();
  const picks = [];
  // Solo conexiones reales establecidas (via === "ss"), excluyendo internet, fuera de alcance y loopback 127.x
  const sorted = rows
    .filter((r) => {
      if (!r || r.internet || r.out_of_scope) return false;
      if (String(r.via || "").trim().toLowerCase() !== "ss") return false;
      if (!(Number(r.dst_port) > 0)) return false;
      const ip = String(r.dst_ip || "").trim();
      if (!ip || /^127\./.test(ip) || ip === "::1" || ip.toLowerCase() === "localhost") return false;
      return true;
    })
    .slice()
    .sort((a, b) => (Number(b.count) || 0) - (Number(a.count) || 0));
  for (const r of sorted) {
    const ip = String(r.dst_ip || "").trim();
    const port = Number(r.dst_port);
    const proto = String(r.proto || "tcp").toLowerCase();
    const key = `${ip}:${port}/${proto}`;
    if (seen.has(key)) continue;
    const matchedHost = hostByIp.get(ip) || null;
    if (!matchedHost) continue;
    seen.add(key);
    picks.push({ ip, port, proto, hostId: matchedHost });
    if (picks.length >= 6) break;
  }
  if (!picks.length) return graph;
  const uniqueHosts = new Set(picks.map((p) => p.ip)).size;
  const extraNodes = [];
  const extraEdges = [];
  for (const p of picks) {
    const id = `svc:${p.ip}:${p.port}/${p.proto}`;
    const name = WELL_KNOWN_PORTS[p.port];
    const portPart = `${p.port}/${p.proto}` + (name ? ` · ${name}` : "");
    const label = uniqueHosts > 1 ? `${p.ip}:${p.port}/${p.proto}` : portPart;
    extraNodes.push({ id, kind: "service", label });
    // Los servicios cuelgan siempre del equipo (host), nunca del nodo de acceso
    extraEdges.push({ from: p.hostId, to: id });
  }
  return { ...graph, nodes: [...baseNodes, ...extraNodes], edges: [...baseEdges, ...extraEdges] };
}

export function tabNetwork(panel, runId, run) {
  let sig = null;
  let gen = 0;
  let loadedOnce = false;
  const load = (first) => {
    const my = ++gen;
    if (first) panel.appendChild(loadingBox());
    Promise.all([
      api.get(`/api/runs/${runId}/activity?part=network`),
      run && run.mission ? Promise.resolve(null) : api.get(`/api/runs/${runId}`).catch(() => null),
    ]).then(([a, detail]) => {
      if (my !== gen || state.activeTab !== "red") return;
      loadedOnce = true;
      if (detail && detail.mission) run.mission = detail.mission;
      const net = a.network || [];
      const dns = a.dns || [];
      const dl = a.downloads || [];
      const g = (run && run.mission && run.mission.graph) || {};
      const next = net.length + ":" + dns.length + ":" + dl.length + ":" + ((dl[dl.length - 1] || {}).ts || "") + ":" + ((g.nodes || []).length);
      if (!first && next === sig) return;
      sig = next;
      panel.innerHTML = "";
      const oos = net.filter((x) => x.out_of_scope);
      if (oos.length) {
        const dests = [...new Set(oos.map((x) => x.dst_ip + (x.dst_port ? ":" + x.dst_port : "")))].slice(0, 8).join(", ");
        panel.appendChild(el("div", { class: "oos-banner", role: "alert" },
          el("span", { class: "oos-ico", "aria-hidden": "true", html: IC_WARN }),
          el("div", {},
            el("div", { class: "oos-title" }, `${oos.length} ${oos.length === 1 ? "destino fuera de alcance" : "destinos fuera de alcance"}`),
            el("div", { class: "oos-sub" }, dests),
          ),
        ));
      }
      const web = net.filter((x) => x.internet);
      if (web.length) {
        const dests = [...new Set(web.map((x) => (x.host || x.dst_ip) + (x.dst_port ? ":" + x.dst_port : "")))].slice(0, 6).join(", ");
        panel.appendChild(el("p", { class: "hint net-note" }, `${web.length} ${web.length === 1 ? "consulta" : "consultas"} a internet fuera de los objetivos (descargas, versiones): ${dests}`));
      }
      const rawGraph = run && run.mission && run.mission.graph;
      const graph = enrichGraphServices(rawGraph, net);
      const svg = drawNetGraph(graph);
      if (svg) {
        panel.appendChild(el("h3", { class: "tabsec" }, "Mapa"));
        panel.appendChild(el("div", { class: "net-map" },
          el("div", { class: "net-map-scroll" }, svg),
          el("div", { class: "net-legend" },
            el("span", { class: "cl-item" }, el("i", { class: "cl-dot k-net-host", "aria-hidden": "true" }), "equipos"),
            el("span", { class: "cl-item" }, el("i", { class: "cl-dot k-net-access", "aria-hidden": "true" }), "accesos"),
            el("span", { class: "cl-item" }, el("i", { class: "cl-dot k-net-service", "aria-hidden": "true" }), "servicios"),
            el("span", { class: "cl-item" }, el("i", { class: "cl-dot k-net-current", "aria-hidden": "true" }), "posición actual"),
            el("span", { class: "cl-item" }, el("i", { class: "cl-dot k-net-dark", "aria-hidden": "true" }), "sin alcance"),
          ),
        ));
      }
      if (!net.length && !dns.length && !dl.length && !svg) { panel.appendChild(el("div", { class: "empty" }, "Sin actividad de red registrada.")); return; }

      if (net.length) {
        panel.appendChild(el("h3", { class: "tabsec" }, "Destinos", el("span", { class: "tabsec-n" }, String(net.length))));
        const tbl = el("table", { class: "dtable net-table" }, el("thead", {}, el("tr", {}, ...["Destino", "Puerto", "Protocolo", "Ámbito", "Host", "Vía", "Veces"].map((h) => el("th", {}, h)))));
        const tb = el("tbody", {});
        for (const r of net) {
          const protoRaw = String(r.proto || "tcp").toLowerCase();
          const protoCls = (protoRaw === "tcp" || protoRaw === "udp") ? " " + protoRaw : "";
          tb.appendChild(el("tr", {},
            el("td", { class: "strong" }, r.dst_ip || "—"),
            el("td", { class: "num" }, r.dst_port != null && r.dst_port !== "" ? String(r.dst_port) : "—"),
            el("td", {}, el("span", { class: "pill proto" + protoCls }, protoRaw.toUpperCase())),
            el("td", {},
              scopeBadge(r.scope),
              r.out_of_scope ? el("span", { class: "oos-flag", title: "Fuera de alcance", "aria-label": "Fuera de alcance", html: IC_WARN }) : null,
            ),
            el("td", { class: "muted" }, r.host || "—"),
            el("td", { class: "muted" }, r.via || r.result || "—"),
            el("td", { class: "num" }, String(r.count ?? 1)),
          ));
        }
        tbl.appendChild(tb);
        panel.appendChild(tbl);
      }

      if (dns.length) {
        panel.appendChild(el("h3", { class: "tabsec" }, "Nombres / DNS", el("span", { class: "tabsec-n" }, String(dns.length))));
        const chips = el("div", { class: "chip-cloud" });
        for (const d of dns) chips.appendChild(el("span", { class: "chip", title: "origen: " + d.source }, d.name));
        panel.appendChild(chips);
      }

      if (dl.length) {
        panel.appendChild(el("h3", { class: "tabsec" }, "Descargas", el("span", { class: "tabsec-n" }, String(dl.length))));
        const tbl = el("table", { class: "dtable dl-table" }, el("thead", {}, el("tr", {}, ...["Hora", "Objetivo", "Veces", "Comando"].map((h) => el("th", {}, h)))));
        const tb = el("tbody", {});
        for (const d of dl.slice().reverse()) {
          tb.appendChild(el("tr", {},
            el("td", { class: "cell-time" }, fmtTs(d.ts)),
            el("td", { class: "strong" }, d.target || "—"),
            el("td", { class: "num" }, String(d.count || 1)),
            el("td", { class: "cell-cmd" },
              el("div", { class: "cmd-cell" },
                el("code", { class: "cmd-text" }, d.argv || ""),
                d.argv ? copyBtn(d.argv, { className: "on-hover", title: "Copiar comando", ok: "Comando copiado" }) : null,
              ),
            ),
          ));
        }
        tbl.appendChild(tb);
        panel.appendChild(tbl);
      }
    }).catch((e) => { if ((first || !loadedOnce) && my === gen && state.activeTab === "red") { sig = null; panel.innerHTML = ""; panel.appendChild(el("div", { class: "empty" }, "Error: " + e.message)); } });
  };
  load(true);
  state.tabSoftRefresh = () => load(false);
  return () => { gen++; state.tabSoftRefresh = null; };
}

export const CAT_LABELS = { inbox: "Anexos (tuyos)", script: "Scripts", finding: "Hallazgos (JSON)", evidence: "Evidencias", report: "Informe", brief: "Brief", state: "Estado", system: "Sistema y registros" };
export const CAT_ORDER = ["inbox", "script", "finding", "evidence", "report", "state", "brief", "system"];
export function catIcon(cat) {
  let svg = ICON.file;
  if (cat === "script") svg = ICON.code;
  else if (cat === "finding") svg = ICON.flag;
  else if (cat === "report" || cat === "brief" || cat === "state") svg = ICON.doc;
  else if (cat === "system") svg = ICON.terminal;
  return svg.replace('class="fic"', 'class="ic"');
}

export function tabFiles(panel, runId, ctf) {
  const seq = state.tabSeq;
  let sig = "";
  const draw = (files) => {
    if (!files.length) { panel.appendChild(el("div", { class: "empty" }, "El agente todavía no ha escrito archivos. Aparecerán aquí conforme los cree (STATE.md, hallazgos, scripts…).")); return; }
    const byCat = {};
    for (const f of files) (byCat[f.category] = byCat[f.category] || []).push(f);
    const produced = files.filter((f) => f.category !== "brief" && f.category !== "system");
    if (!produced.length) {
      panel.appendChild(el("div", { class: "empty small" }, "El run acaba de arrancar: de momento solo están el brief y los registros del sistema. STATE.md, scripts y evidencias aparecen aquí en cuanto el agente los escriba."));
    }
    const cats = el("div", { class: "filecats" });
    for (const cat of CAT_ORDER) {
      const list = byCat[cat];
      if (!list || !list.length) continue;
      const block = el("section", { class: "filecat", "data-cat": cat });
      const head = el("h3", { class: "tabsec", html: catIcon(cat) });
      head.appendChild(document.createTextNode(CAT_LABELS[cat] || cat));
      head.appendChild(el("span", { class: "tabsec-n" }, String(list.length)));
      block.appendChild(head);
      const filelist = el("div", { class: "filelist" });
      for (const f of list) {
        const dir = f.rel.includes("/") ? f.rel.slice(0, f.rel.lastIndexOf("/") + 1) : "";
        const esFlag = Boolean(isFlagPath(f.rel) || (ctf && /(?:user|root|local|flag)(?:_proof)?\.txt|\bproof\.txt\b/i.test(String(f.name || ""))));
        const showCopy = Boolean(f.previewable || esFlag);
        const origCls = f.origin === "agente" ? "agent" : (f.origin === "operador" ? "op" : "sys");
        const origLbl = f.origin === "agente" ? "agente" : (f.origin === "operador" ? "tú" : "sistema");
        const origTip = f.origin === "agente"
          ? "Lo escribió el agente en este run"
          : (f.origin === "operador" ? "Lo adjuntaste tú al lanzar" : "Lo crea Aegis al arrancar el run (brief, meta, registros)");
        filelist.appendChild(el("div", { class: "filerow " + cat },
          el("span", { class: "file-ic", "aria-hidden": "true", html: catIcon(cat) }),
          el("div", { class: "fname" },
            dir ? el("span", { class: "fpath" }, dir) : null,
            el("span", { class: "fbase" }, f.name),
            el("span", { class: "forigin " + origCls, title: origTip }, origLbl),
          ),
          el("span", { class: "fsize" }, fmtBytes(f.size)),
          el("div", { class: "file-actions" },
            f.previewable ? el("button", { type: "button", class: "btn quiet small", onclick: () => openFile(runId, f) }, "Ver") : null,
            showCopy ? copyBtn(
              async () => {
                try { return await api.getText(evidenceUrl(runId, f.rel)); }
                catch { toast("No se pudo copiar", "err"); return ""; }
              },
              { title: "Copiar contenido", ok: esFlag ? "Flag copiada" : "Contenido copiado" },
            ) : null,
            el("a", {
              class: "btn quiet small icon-only",
              href: withTok(evidenceUrl(runId, f.rel, "?download=1")),
              title: "Descargar",
              "aria-label": "Descargar " + f.name,
              html: ICON.download,
            }),
          ),
        ));
      }
      block.appendChild(filelist);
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
  generic: { lc: /(?:#|\/\/).*/, kw: ["if", "else", "for", "while", "return", "function", "def", "class", "import", "true", "false", "null", "public", "private", "static", "void", "int", "string"] },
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
  const raw = String(line ?? "");
  if (lang === "text" || !raw) return hlEsc(raw);
  let re;
  if (lang === "json") {
    re = /("(?:\\.|[^"\\])*")(\s*:)|("(?:\\.|[^"\\])*")|(\b0x[0-9a-fA-F]+\b|-?\b\d[\d_.eE+-]*\b)|\b(true|false|null)\b/g;
    let out = "", last = 0, m;
    while ((m = re.exec(raw)) !== null) {
      if (m.index > last) out += hlEsc(raw.slice(last, m.index));
      if (m[1] !== undefined) out += `<span class="hl-key">${hlEsc(m[1])}</span>${hlEsc(m[2])}`;
      else if (m[3] !== undefined) out += `<span class="hl-str">${hlEsc(m[3])}</span>`;
      else if (m[4] !== undefined) out += `<span class="hl-num">${hlEsc(m[4])}</span>`;
      else if (m[5] !== undefined) out += `<span class="hl-kw">${hlEsc(m[5])}</span>`;
      last = re.lastIndex;
    }
    if (last < raw.length) out += hlEsc(raw.slice(last));
    return out;
  }
  const rules = HL_LANGS[lang] || HL_LANGS.generic;
  const strPart = `"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|\`(?:\\\\.|[^\`\\\\])*\``;
  const comPart = rules.lc ? rules.lc.source : "(?!)";
  const numPart = `\\b0x[0-9a-fA-F]+\\b|\\b\\d[\\d_.]*\\b`;
  const kwPart = (rules.kw && rules.kw.length) ? `\\b(?:${rules.kw.join("|")})\\b` : "(?!)";
  // Una sola pasada: cadenas antes que comentarios (# o // dentro de string no abren comentario), comentarios antes que números/palabras
  re = new RegExp(`(${strPart})|(${comPart})|(${numPart})|(${kwPart})`, "g");
  let out = "", last = 0, m;
  while ((m = re.exec(raw)) !== null) {
    if (m.index > last) out += hlEsc(raw.slice(last, m.index));
    if (m[1] !== undefined) out += `<span class="hl-str">${hlEsc(m[1])}</span>`;
    else if (m[2] !== undefined) out += `<span class="hl-com">${hlEsc(m[2])}</span>`;
    else if (m[3] !== undefined) out += `<span class="hl-num">${hlEsc(m[3])}</span>`;
    else if (m[4] !== undefined) out += `<span class="hl-kw">${hlEsc(m[4])}</span>`;
    last = re.lastIndex;
  }
  if (last < raw.length) out += hlEsc(raw.slice(last));
  return out;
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
  const esFlag = isFlagPath(f.rel) || /(?:user|root|local|flag)(?:_proof)?\.txt|\bproof\.txt\b/i.test(String(f.name || ""));
  const view = isMd ? el("div", { class: "report md-view", html: miniMarkdown(text) }) : renderCode(text, suffix);
  const body = el("div", { class: "file-view" },
    el("div", { class: "file-view-bar" },
      el("span", { class: "file-view-path" }, f.rel),
      el("span", { class: "file-view-size" }, fmtBytes(f.size)),
      el("div", { class: "file-view-actions" },
        copyBtn(text, { label: "Copiar", ok: esFlag ? "Flag copiada" : "Contenido copiado" }),
        el("a", {
          class: "btn ghost small icon",
          href: withTok(evidenceUrl(runId, f.rel, "?download=1")),
          html: ICON.download + "<span>Descargar</span>",
        }),
      ),
    ),
    view,
  );
  openModal(f.name, body, null, { wide: true });
}
