import { $, ICON, accesibles, api, el, fmtBytes, runTitle, state, targetStr, toast } from "./lib.js";
import { HARNESS_CHOICES, catalogFresh, dropRuns, harnessReady, loadCatalog, loadRuns, refreshHeader, rememberLaunch, setView, watchUntilLive } from "./shell.js";
import { fmtRunWhen } from "./runinfo.js";
import { loadingBox } from "./rundetail.js";

export const MODE_INFO = {
  full: { name: "Full", desc: "Auditoría completa del alcance: inventario, confirmación de hallazgos y documentación con evidencia. Sin denegación de servicio." },
  assess: { name: "Assess", desc: "Identifica y documenta hallazgos con evidencia mínima no destructiva. Sin persistencia ni denegación de servicio." },
  recon: { name: "Recon", desc: "Solo reconocimiento: inventario y superficie. Sin escrituras al objetivo. Entrega mapa e hipótesis." },
  net: { name: "Red", desc: "Auditoría de red: inventario, DNS, segmentación y fugas. CIDR obligatorio. SSH sí, CTF no." },
};

export async function renderLanzar(view, gen) {
  if (!catalogFresh()) { view.innerHTML = ""; view.appendChild(loadingBox()); }
  const [cat, runs] = await Promise.all([loadCatalog(true), loadRuns().catch(() => state.runs || [])]);
  if (gen && state.renderGen !== gen) return;
  view.innerHTML = "";
  view.appendChild(el("div", { class: "page-head" },
    el("div", {}, el("h1", {}, "Lanzar engagement"), el("p", { class: "sub" }, "Un solo agente por run. Si hay un run vivo, este entra en cola (FIFO). Al lanzar, confirmas que el engagement está autorizado contra los objetivos declarados.")),
  ));
  const cloneSel = el("select", { id: "f-clone-run", class: "clone-sel", "aria-label": "Run anterior para clonar" });
  const list = Array.isArray(runs) ? runs : [];
  cloneSel.appendChild(el("option", { value: "" }, list.length ? "Elige un run…" : "No hay runs que clonar"));
  for (const r of list) {
    const tgt = (r.targets || []).map(targetStr).filter(Boolean).join(", ");
    const tipo = r.ctf ? "CTF" : "auditoría";
    const bits = [runTitle(r), fmtRunWhen(r), tipo];
    if (tgt) bits.push(tgt);
    cloneSel.appendChild(el("option", { value: r.run_id }, bits.join(" · ")));
  }
  if (list[0] && list[0].run_id) cloneSel.value = list[0].run_id;
  const cloneBtn = el("button", { class: "btn ghost icon clone-go", type: "button", html: ICON.copy + "<span>Clonar</span>" });
  if (!list.length) cloneBtn.setAttribute("disabled", "");
  view.appendChild(el("div", { class: "clone-bar" },
    el("div", { class: "clone-copy" },
      el("div", { class: "clone-title" }, "Partir de un run anterior"),
      el("p", { class: "clone-sub" }, "Copia objetivo, modelo, modo, nota y CTF al formulario. No lanza nada."),
    ),
    cloneSel,
    cloneBtn,
  ));

  const form = el("div", { class: "form launch-form" });
  const sec = (id, title, sub, ...children) => el("section", { class: "form-sec", "data-sec": id },
    el("div", { class: "form-sec-head" },
      el("h2", { class: "form-sec-title" }, title),
      el("p", { class: "form-sec-sub" }, sub),
    ),
    el("div", { class: "form-sec-body" }, ...children),
  );

  const targetHint = el("span", { class: "hint" }, "IPv4/IPv6, IP:puerto, CIDR, dominio (hola.es), URL http(s), CSV o ruta a un archivo con la lista.");
  const targetField = el("div", { class: "field" }, el("label", {}, "Objetivo"),
    el("input", { type: "text", id: "f-target", placeholder: "10.0.8.10 · IP:puerto · CIDR · hola.es · https://... · lista CSV" }),
    targetHint);

  const titleField = el("div", { class: "field" }, el("label", {}, "Título del run"),
    el("input", { type: "text", id: "f-title", placeholder: "Lab intranet · audit-box…", maxlength: "80" }),
    el("span", { class: "hint" }, "Nombre del engagement. Se puede cambiar después."));

  let mode = "full";
  let exploitMgmt = false;
  const seg = el("div", { class: "segmented" });
  const segCards = {};
  const noteArea = el("textarea", { id: "f-note", placeholder: "scope extra, credenciales autorizadas, no tocar X, prioridad web…" });
  const exploitMgmtToggle = el("div", { class: "toggle" },
    el("div", { class: "tg-switch" }),
    el("div", {}, el("div", { class: "tg-label" }, "Incluir plano de gestión (fw/switch/AP)"),
      el("div", { class: "tg-desc" }, "Apagado: solo mapa. Encendido: también revisa el plano de gestión de firewall, switch, AP o controlador. Si no entra, sigue la red.")));
  const exploitMgmtField = el("div", { class: "ctf-box hidden" }, exploitMgmtToggle);
  exploitMgmtToggle.addEventListener("click", () => {
    if (mode !== "net") return;
    exploitMgmt = !exploitMgmt;
    exploitMgmtToggle.classList.toggle("on", exploitMgmt);
  });
  const pickMode = (m) => {
    mode = m;
    for (const k in segCards) segCards[k].classList.toggle("active", k === m);
    if (m === "net") {
      if (ctf) ctf = false;
      exploitMgmtField.classList.remove("hidden");
      noteArea.placeholder = "Extras de este lab (no tocar X, no escanear Y). El brief de red ya va en el BRIEF.";
    } else {
      exploitMgmt = false;
      exploitMgmtToggle.classList.remove("on");
      exploitMgmtField.classList.add("hidden");
      noteArea.placeholder = "scope extra, credenciales autorizadas, no tocar X, prioridad web…";
    }
    syncXor();
  };
  for (const m of ["full", "assess", "recon", "net"]) {
    const c = el("div", { class: "seg-card", onclick: () => pickMode(m) },
      el("div", { class: "sc-name" }, el("span", { class: "tick" }), MODE_INFO[m].name),
      el("div", { class: "sc-desc" }, MODE_INFO[m].desc));
    segCards[m] = c; seg.appendChild(c);
  }
  const modeField = el("div", { class: "field" }, el("label", {}, "Modo de operación"), seg);
  form.appendChild(sec("objetivo", "Objetivo", "Qué se audita y con qué alcance.", targetField, titleField, modeField, exploitMgmtField));

  const harnessSel = el("select", { id: "f-harness" });
  const modelSel = el("select", { id: "f-model" });
  const harnesses = cat.harnesses || {};
  const readyHarnesses = () => HARNESS_CHOICES.filter((o) => harnessReady(cat, o.id));
  const fillHarnessOptions = (sel, { includeEmpty } = {}) => {
    sel.innerHTML = "";
    if (includeEmpty) sel.appendChild(el("option", { value: "" }, "Sin respaldo — el run no cambia de modelo"));
    const ready = readyHarnesses();
    if (!ready.length && !includeEmpty) {
      sel.appendChild(el("option", { value: "" }, "(ningún harness en el host — instálalo desde Modelos)"));
      sel.disabled = true;
      return;
    }
    sel.disabled = false;
    for (const o of ready) sel.appendChild(el("option", { value: o.id }, o.label));
  };
  fillHarnessOptions(harnessSel);

  const endpointField = el("div", { class: "field hidden" },
    el("label", {}, "Endpoint local (vLLM)"),
    el("input", { type: "text", id: "f-endpoint", placeholder: "127.0.0.1:8000" }),
    el("span", { class: "hint" }, "vLLM: IP:puerto (el /v1 lo añade Aegis)."));
  const modelIdField = el("div", { class: "field hidden" },
    el("label", {}, "model-id manual"),
    el("input", { type: "text", id: "f-modelid", placeholder: "local" }));

  const backupHarnessSel = el("select", { id: "f-backup-harness" });
  fillHarnessOptions(backupHarnessSel, { includeEmpty: true });
  const backupModelSel = el("select", { id: "f-backup-model" });
  const backupModelField = el("div", { class: "field hidden" }, el("label", {}, "Modelo de respaldo"), backupModelSel);
  const BACKUP_HINT = "Otro harness o cuenta. Entra si el principal se queda sin crédito o sesión, se cae, vuelve vacío una y otra vez o lo corta una salvaguarda, y se queda el resto del run. Vacío = sin respaldo: en esos casos el run se pausa.";
  const backupHint = el("span", { class: "hint" }, BACKUP_HINT);

  const localEntry = (prov) => (cat.local || []).find((l) => l.provider === prov) || {};
  const onModelChange = () => {
    const v = modelSel.value || "";
    const ollamaPick = v.startsWith("ollama/");
    const vllmPick = v.startsWith("vllm/");
    const ol = localEntry("ollama");
    const vl = localEntry("vllm");
    const ollamaReady = ollamaPick && (ol.models || []).length;
    const vllmReady = vllmPick && !!(vl.endpoint && (vl.models || []).length);
    endpointField.classList.toggle("hidden", !vllmPick || vllmReady);
    modelIdField.classList.toggle("hidden", !vllmPick || vllmReady);
    if (ollamaReady) {
      $("#f-endpoint").value = ol.endpoint || "";
      $("#f-modelid").value = v.slice("ollama/".length);
    } else if (vllmReady) {
      $("#f-endpoint").value = vl.endpoint || "";
      $("#f-modelid").value = v.slice("vllm/".length);
    }
    fillBackupModels();
  };
  const fillModelSelect = (sel, h, { skipSameAsPrimary } = {}) => {
    sel.innerHTML = "";
    const primaryKey = `${harnessSel.value}::${modelSel.value}`;
    const addOpt = (parent, value, label) => {
      const same = skipSameAsPrimary && `${h}::${value}` === primaryKey;
      const opt = el("option", { value: same ? "" : value }, same ? `${label} (ya es el principal)` : label);
      if (same) opt.disabled = true;
      parent.appendChild(opt);
    };
    if (h === "codex") {
      const cx = harnesses.codex || {};
      if (!cx.logged_in) sel.appendChild(el("option", { value: "" }, "(Codex sin sesión — ve a Modelos)"));
      for (const m of (cx.models || [])) addOpt(sel, m.id, m.label || m.id);
      if (!(cx.models || []).length && cx.logged_in) addOpt(sel, "gpt-5.6-sol", "gpt-5.6-sol");
      return;
    }
    if (h === "cursor") {
      const cu = harnesses.cursor || {};
      if (!cu.logged_in) sel.appendChild(el("option", { value: "" }, "(Cursor sin sesión — ve a Modelos)"));
      for (const m of (cu.models || [])) addOpt(sel, m.id, m.label || m.id);
      if (!(cu.models || []).length && cu.logged_in) sel.appendChild(el("option", { value: "" }, "(sin modelos — pulsa Refrescar catálogo)"));
      return;
    }
    if (h === "claude") {
      const clh = harnesses.claude || {};
      if (!clh.logged_in) sel.appendChild(el("option", { value: "" }, "(Claude Code sin sesión — ve a Modelos)"));
      for (const m of (clh.models || [])) addOpt(sel, m.id, m.label || m.id);
      if (!(clh.models || []).length && clh.logged_in) {
        addOpt(sel, "claude-opus-4-8", "Opus 4.8");
        addOpt(sel, "claude-opus-4-7", "Opus 4.7");
        addOpt(sel, "claude-opus-5", "Opus 5");
        addOpt(sel, "claude-sonnet-5", "Sonnet 5");
        addOpt(sel, "claude-sonnet-4-6", "Sonnet 4.6");
        addOpt(sel, "claude-fable-5", "Fable 5");
        addOpt(sel, "claude-mythos-5-2", "Mythos 5.2");
        addOpt(sel, "claude-haiku-4-5", "Haiku 4.5");
      }
      return;
    }
    for (const g of cat.providers || []) {
      if (!g.models.length || g.access === "logged_out") continue;
      const tag = g.access === "gateway" ? " · gateway" : g.access === "subscription" ? " · suscripción" : g.access === "api" ? " · API" : g.access === "logged_out" ? " · sin sesión" : "";
      const og = el("optgroup", { label: g.label + tag });
      for (const m of g.models) addOpt(og, m, m);
      sel.appendChild(og);
    }
    for (const lp of cat.local || []) {
      if (lp.provider === "ollama") {
        if (!(lp.models || []).length) continue;
        const og = el("optgroup", { label: lp.label });
        for (const m of lp.models) addOpt(og, `ollama/${m}`, m);
        sel.appendChild(og);
        continue;
      }
      const og = el("optgroup", { label: lp.label + (lp.reachable ? "" : " (sin conexión)") });
      const models = lp.models.length ? lp.models : ["(escribe model-id)"];
      for (const m of models) addOpt(og, `${lp.provider}/${m}`, `${lp.provider}/${m}`);
      sel.appendChild(og);
    }
  };
  const fillBackupModels = () => {
    const h = backupHarnessSel.value;
    backupModelField.classList.toggle("hidden", !h);
    if (!h) { backupModelSel.innerHTML = ""; return; }
    fillModelSelect(backupModelSel, h, { skipSameAsPrimary: true });
  };
  const defaultOpenCodeId = () => {
    const defs = cat.defaults || {};
    const aliases = defs.aliases || {};
    return defs.opencode_id || aliases[defs.model] || aliases.grok || "";
  };
  const applyDefaultModel = (sel, h) => {
    if (h !== "opencode") return;
    const want = defaultOpenCodeId();
    if (!want) return;
    // aegis.yaml (grok) solo si ese proveedor ya está usable. No inventar la opción.
    const prov = want.includes("/") ? want.split("/")[0] : "";
    if (prov && prov !== "opencode") {
      const g = (cat.providers || []).find((x) => x.provider === prov) || {};
      const access = g.access || "";
      if (access !== "subscription" && access !== "api" && access !== "gateway") return;
    }
    const opts = [...sel.options];
    const slug = want.split("/").pop();
    const hit = opts.find((o) => o.value === want)
      || opts.find((o) => (o.value || "").split("/").pop() === slug);
    if (hit) sel.value = hit.value;
  };
  const fillModels = () => {
    const h = harnessSel.value || "";
    if (!h) {
      modelSel.innerHTML = "";
      modelSel.appendChild(el("option", { value: "" }, "(instala un harness desde Modelos)"));
      endpointField.classList.add("hidden");
      modelIdField.classList.add("hidden");
      fillBackupModels();
      return;
    }
    fillModelSelect(modelSel, h);
    applyDefaultModel(modelSel, h);
    if (h !== "opencode") {
      endpointField.classList.add("hidden");
      modelIdField.classList.add("hidden");
    } else {
      onModelChange();
    }
    fillBackupModels();
  };
  harnessSel.addEventListener("change", fillModels);
  modelSel.addEventListener("change", onModelChange);
  backupHarnessSel.addEventListener("change", fillBackupModels);

  const harnessHint = el("span", { class: "hint" }, "OpenCode enruta Grok/ChatGPT/gateway/local. Codex CLI usa tu suscripción ChatGPT. Claude Code usa tu login de Claude.ai (claude auth login en el host).");
  const setHarnessHint = () => {
    if (!harnessSel.value) {
      harnessHint.textContent = "Instala OpenCode, Claude Code, Codex o Cursor Agent en el host y pulsa Refrescar catálogo en Modelos. Lanzar solo lista los que hay.";
    } else if (harnessSel.value === "cursor") {
      harnessHint.textContent = "Cursor Agent corre en el mismo contenedor. Cada turno puede seguir la sesión; un corte de conciencia abre otra desde RESUME.md. Los modelos son los de tu cuenta Cursor.";
    } else if (harnessSel.value === "codex") {
      harnessHint.textContent = "Codex exec no tiene --continue: cada turno es stateless y vive del disco (STATE.md, RECAP.md, engagement.json).";
    } else if (harnessSel.value === "claude") {
      harnessHint.textContent = "Claude Code usa tu login de Claude.ai (claude auth login en el host). El recap del cuaderno entra en cada persist.";
    } else {
      harnessHint.textContent = "OpenCode enruta Grok/ChatGPT/gateway/local. El recap del cuaderno entra en cada persist, para cualquier modelo.";
    }
  };
  harnessSel.addEventListener("change", setHarnessHint);
  setHarnessHint();
  const harnessField = el("div", { class: "field" }, el("label", {}, "Harness (el cerebro que corre en el sandbox)"), harnessSel, harnessHint);
  const modelField = el("div", { class: "field" }, el("label", {}, "Modelo"), modelSel);
  const backupBox = el("div", { class: "backup-box" },
    el("div", { class: "field" },
      el("label", {}, "Modelo de respaldo"),
      backupHarnessSel,
      backupHint),
    backupModelField,
  );
  form.appendChild(sec("modelo", "Modelo", "Quién piensa y dónde corre.", harnessField, modelField, endpointField, modelIdField, backupBox));

  const timeoutField = el("div", { class: "field" }, el("label", {}, "Timeout"), el("input", { type: "text", id: "f-timeout", value: "6h" }), el("span", { class: "hint" }, "Ej: 90m, 6h, 2h30m"));

  let persist = true;
  const persistToggle = el("div", { class: "toggle on" },
    el("div", { class: "tg-switch" }),
    el("div", {}, el("div", { class: "tg-label" }, "No rendirse hasta el timeout"),
      el("div", { class: "tg-desc" },
        el("b", {}, "Activado (por defecto): "), "si el agente cree que ha terminado antes de tiempo, se le pide que ", el("b", {}, "continúe"), " (re-verifica, prueba vectores nuevos y profundiza) hasta agotar el timeout o hasta que tú lo pares (pausar / abortar). Retoma desde ", el("code", {}, "STATE.md"), ", no reinicia desde cero.",
        el("br", {}),
        el("b", {}, "Desactivado: "), "el run termina en cuanto el agente considere que ha acabado.")));
  persistToggle.addEventListener("click", () => { persist = !persist; persistToggle.classList.toggle("on", persist); });

  // Apagada en todo Aegis (AEGIS_CONSCIENCE=0): el interruptor no tendría efecto
  const concienciaGlobal = !(state.doctor && state.doctor.conciencia_global === false);
  let conscience = concienciaGlobal;
  const conscienceToggle = el("div", { class: "toggle" + (conscience ? " on" : "") + (concienciaGlobal ? "" : " locked"), "aria-disabled": concienciaGlobal ? "false" : "true" },
    el("div", { class: "tg-switch" }),
    el("div", {}, el("div", { class: "tg-label" }, "Conciencia"),
      el("div", { class: "tg-desc" },
        concienciaGlobal
          ? [el("b", {}, "Activada (por defecto): "), "un juez revisa el run cada 12–20 min y avisa, corta un bucle o pausa si el agente se atasca. ",
             el("b", {}, "Desactivada: "), "sin revisiones ni cortes; siguen el timeout, el respaldo, Dirigir, Abortar y la comprobación de hallazgos. Se puede cambiar con el run en marcha."]
          : "Apagada en todo Aegis (AEGIS_CONSCIENCE=0 en el servicio): no se puede activar por run.")));
  conscienceToggle.addEventListener("click", () => {
    if (!concienciaGlobal) return;
    conscience = !conscience;
    conscienceToggle.classList.toggle("on", conscience);
  });
  form.appendChild(sec("comportamiento", "Comportamiento", "Límites y supervisión del agente.",
    timeoutField,
    el("div", { class: "toggle-group" }, persistToggle, conscienceToggle),
  ));

  const noteField = el("div", { class: "field" }, el("label", {}, "Nota del operador (prevalece sobre el plan)"),
    noteArea);

  const INBOX_MAX_FILES = 20;
  const INBOX_MAX_FILE = 150 * 1024 * 1024;
  const INBOX_MAX_TOTAL = 200 * 1024 * 1024;
  let anexos = [];
  const inboxList = el("div", { class: "inbox-list" });
  const inboxHint = el("span", { class: "hint" }, "El modelo los ve en /run/aegis/inbox (solo lectura) antes de planear. Puedes soltar varios: hasta 20 elementos, 150 MB cada uno, 200 MB en total ya descomprimido. Los .zip / .tar / .rar / .7z se descomprimen solos y se leen también las subcarpetas; si piden contraseña, se ignoran.");
  const paintInbox = () => {
    inboxList.replaceChildren();
    if (!anexos.length) return;
    for (const f of anexos) {
      inboxList.appendChild(el("div", { class: "inbox-row" },
        el("span", { class: "inbox-name", title: f.name }, f.name),
        el("span", { class: "inbox-size" }, fmtBytes(f.size)),
        el("button", { type: "button", class: "btn quiet small", onclick: () => { anexos = anexos.filter((x) => x !== f); paintInbox(); } }, "Quitar"),
      ));
    }
  };
  const addAnexos = (files) => {
    for (const file of files) {
      if (!file || !file.name) continue;
      if (file.size < 1) { toast(`${file.name} está vacío`, "err"); continue; }
      if (file.size > INBOX_MAX_FILE) { toast(`${file.name} supera 150 MB`, "err"); continue; }
      if (anexos.length >= INBOX_MAX_FILES) { toast("como mucho 20 anexos", "err"); break; }
      const total = anexos.reduce((n, x) => n + x.size, 0);
      if (total + file.size > INBOX_MAX_TOTAL) { toast("el lote no puede superar 200 MB", "err"); continue; }
      if (anexos.some((x) => x.name === file.name && x.size === file.size)) continue;
      anexos.push(file);
    }
    paintInbox();
  };
  const fileInput = el("input", { type: "file", multiple: "multiple", class: "inbox-file", "aria-label": "Adjuntar archivos" });
  fileInput.addEventListener("change", () => { addAnexos(fileInput.files || []); fileInput.value = ""; });
  const drop = el("div", { class: "inbox-drop", tabindex: "0", role: "button", "aria-label": "Adjuntar archivos al run" },
    el("div", { class: "inbox-drop-title" }, "Suelta archivos aquí o elige"),
    el("div", { class: "inbox-drop-sub" }, "Starter de un CTF, pcap, diccionario, nmap del cliente, un .zip con todo…"),
    el("button", { type: "button", class: "btn ghost small", onclick: (e) => { e.stopPropagation(); fileInput.click(); } }, "Elegir archivos"),
  );
  drop.addEventListener("click", (e) => { if (e.target === drop || e.target.classList.contains("inbox-drop-title") || e.target.classList.contains("inbox-drop-sub")) fileInput.click(); });
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); addAnexos(e.dataTransfer && e.dataTransfer.files); });
  const inboxField = el("div", { class: "field" },
    el("label", {}, "Anexos de este run"),
    drop, fileInput, inboxList, inboxHint,
  );
  form.appendChild(sec("contexto", "Contexto", "Lo que el agente debe saber antes de empezar.", noteField, inboxField));

  let ctf = false;
  let flagCount = 2;
  let sameFormat = true;
  const flagList = el("div", { class: "ctf-flags" });
  const countInput = el("input", { type: "number", id: "f-flag-count", min: "1", max: "32", value: "2" });
  const sameInput = el("input", { type: "text", id: "f-flag-same", placeholder: "FLAG{} · banderita.txt · CTF{}", value: "" });
  const sameField = el("div", { class: "field" },
    el("label", {}, "Formato de todas"),
    sameInput,
    el("span", { class: "hint" }, "Si N≠2 o quieres el mismo tipo en todas: FLAG{}, user.txt, banderita.txt…"));
  const rebuildFlagRows = () => {
    flagList.innerHTML = "";
    const n = Math.max(1, Math.min(32, parseInt(countInput.value, 10) || 2));
    flagCount = n;
    if (n === 2 && sameFormat && !sameInput.value.trim()) {
      flagList.appendChild(el("div", { class: "ctf-row" }, el("input", { type: "text", class: "f-flag", value: "user.txt" })));
      flagList.appendChild(el("div", { class: "ctf-row" }, el("input", { type: "text", class: "f-flag", value: "root.txt" })));
      sameField.classList.add("hidden");
      return;
    }
    if (sameFormat) {
      sameField.classList.remove("hidden");
      return;
    }
    sameField.classList.add("hidden");
    const preset = n === 2 ? ["user.txt", "root.txt"] : [];
    for (let i = 0; i < n; i++) {
      flagList.appendChild(el("div", { class: "ctf-row" },
        el("input", { type: "text", class: "f-flag", placeholder: `flag ${i + 1}`, value: preset[i] || "" })));
    }
  };
  const sameToggle = el("div", { class: "toggle on" },
    el("div", { class: "tg-switch" }),
    el("div", {}, el("div", { class: "tg-label" }, "Mismo formato para todas"),
      el("div", { class: "tg-desc" }, "Activo: un solo tipo (5× FLAG{} o 5× banderita.txt). Inactivo: una caja por flag.")));
  sameToggle.addEventListener("click", (ev) => {
    ev.stopPropagation();
    sameFormat = !sameFormat;
    sameToggle.classList.toggle("on", sameFormat);
    rebuildFlagRows();
  });
  countInput.addEventListener("input", rebuildFlagRows);
  const ctfBody = el("div", { class: "ctf-body hidden" },
    el("div", { class: "field" }, el("label", {}, "Número de flags"), countInput,
      el("span", { class: "hint" }, "2 = clásico (user.txt + root.txt). 1 = un token (FLAG{}). 5 = cinco del tipo que indiques.")),
    sameToggle,
    sameField,
    flagList);
  const ctfToggle = el("div", { class: "toggle" },
    el("div", { class: "tg-switch" }),
    el("div", {}, el("div", { class: "tg-label" }, "Modo CTF"),
      el("div", { class: "tg-desc" },
        el("b", {}, "Desactivado (auditoría): "), "sin contrato de flags. El persist no busca user.txt/root.txt. Vale para web, red y AD.",
        el("br", {}),
        el("b", {}, "Activado: "), "el run termina al tener las N flags en disco, en el formato que indiques.")));
  let ssh = false;
  const sshHost = el("input", { type: "text", id: "f-ssh-host", placeholder: "10.0.0.8", autocomplete: "off" });
  const sshUser = el("input", { type: "text", id: "f-ssh-user", placeholder: "usuario", autocomplete: "username" });
  const sshPass = el("input", { type: "password", id: "f-ssh-pass", placeholder: "contraseña", autocomplete: "current-password" });
  const sshBody = el("div", { class: "ctf-body hidden" },
    el("div", { class: "field" }, el("label", {}, "Host SSH (IP)"), sshHost,
      el("span", { class: "hint" }, "La máquina a la que entras. Tiene que ser IP. Puerto 22.")),
    el("div", { class: "field" }, el("label", {}, "Usuario"), sshUser),
    el("div", { class: "field" }, el("label", {}, "Contraseña"), sshPass,
      el("span", { class: "hint" }, "No va al BRIEF. El agente usa aegis-ssh; no redescubre el login.")),
  );
  const sshToggle = el("div", { class: "toggle" },
    el("div", { class: "tg-switch" }),
    el("div", {}, el("div", { class: "tg-label" }, "Acceso SSH"),
      el("div", { class: "tg-desc" },
        el("b", {}, "Desactivado: "), "auditoría normal. Target con IP, como siempre.",
        el("br", {}),
        el("b", {}, "Activado: "), "entras a esa máquina. Target es el objetivo (vacío = esa caja). No se mezcla con CTF.")));
  const syncXor = () => {
    if (mode === "net" && ctf) ctf = false;
    if (ctf && ssh) ssh = false;
    ctfToggle.classList.toggle("on", ctf);
    ctfToggle.classList.toggle("locked", ssh || mode === "net");
    ctfBody.classList.toggle("hidden", !ctf);
    sshToggle.classList.toggle("on", ssh);
    sshToggle.classList.toggle("locked", ctf);
    sshBody.classList.toggle("hidden", !ssh);
    if (mode === "net") {
      targetHint.textContent = ssh
        ? "CIDR de la VLAN remota. El SSH es el asiento, no sustituye al CIDR."
        : "En Red el objetivo tiene que ser un CIDR (10.0.0.0/24). Una IP suelta no vale.";
    } else {
      targetHint.textContent = ssh
        ? "Objetivo. Vacío = la máquina SSH. No pongas el salto otra vez."
        : "IPv4/IPv6, IP:puerto, CIDR, dominio (hola.es), URL http(s), CSV o archivo.";
    }
  };
  ctfToggle.addEventListener("click", () => {
    if (ssh || mode === "net") return;
    ctf = !ctf;
    if (ctf) rebuildFlagRows();
    syncXor();
  });
  sshToggle.addEventListener("click", () => {
    if (ctf) return;
    ssh = !ssh;
    syncXor();
  });
  form.appendChild(sec("tipo", "Tipo de engagement", "CTF con flags o acceso SSH de partida.",
    el("div", { class: "toggle-group" },
      el("div", { class: "ctf-box" }, ctfToggle, ctfBody),
      el("div", { class: "ctf-box" }, sshToggle, sshBody),
    ),
  ));

  const msg = el("div", { class: "form-msg", role: "status", "aria-live": "polite" });
  const say = (text, kind = "err") => {
    msg.textContent = text;
    if (text) msg.dataset.kind = kind;
    else delete msg.dataset.kind;
  };
  const btn = el("button", { type: "button", class: "btn icon", html: ICON.play + "<span>Lanzar engagement</span>" });
  btn.addEventListener("click", async () => {
    const v = modelSel.value || "";
    const ollamaPick = v.startsWith("ollama/");
    const vllmPick = v.startsWith("vllm/");
    const ol = localEntry("ollama");
    const vl = localEntry("vllm");
    const body = {
      target: $("#f-target").value, mode, harness: harnessSel.value || "", model: v,
      model_id: ollamaPick ? v.slice("ollama/".length) : (vllmPick ? ($("#f-modelid").value.trim() || v.slice("vllm/".length)) : ""),
      endpoint: ollamaPick ? (ol.endpoint || "") : (vllmPick ? ($("#f-endpoint").value.trim() || vl.endpoint || "") : ""),
      title: $("#f-title").value, note: $("#f-note").value, timeout: $("#f-timeout").value || "6h", persist, conscience, authorized: true,
      backup_harness: backupHarnessSel.value || "",
      backup_model: backupHarnessSel.value ? (backupModelSel.value || "") : "",
      ctf, flag_count: flagCount, flags: [],
      ssh_host: ssh ? sshHost.value : "",
      ssh_user: ssh ? sshUser.value : "",
      ssh_pass: ssh ? sshPass.value : "",
      exploit_mgmt: mode === "net" && exploitMgmt,
    };
    if (ctf) {
      const same = (sameInput.value || "").trim();
      if (sameFormat && (flagCount !== 2 || same)) {
        if (!same && flagCount !== 2) { say("Indica el formato de las flags (FLAG{}, nombre.txt…)."); return; }
        if (same) body.flags = [same];
      } else {
        body.flags = [...flagList.querySelectorAll(".f-flag")].map((n) => n.value.trim()).filter(Boolean);
        if (body.flags.length && body.flags.length !== flagCount && body.flags.length !== 1) {
          say(`Indica ${flagCount} flags o activa el mismo formato para todas.`);
          return;
        }
      }
    }
    if (!body.harness) { say("No hay ningún harness en el host. Instálalo y refresca Modelos."); return; }
    if (body.harness === "codex" && !v) { say("Elige un modelo Codex."); return; }
    if (body.harness === "claude" && !v) { say("Elige un modelo Claude."); return; }
    if (body.harness === "opencode" && v && !v.startsWith("ollama/") && !v.startsWith("vllm/")) {
      const prov = v.split("/")[0];
      const pg = (cat.providers || []).find((x) => x.provider === prov) || {};
      const acc = pg.access || "";
      if (acc === "logged_out" || (pg.requires_login && acc !== "subscription" && acc !== "api" && acc !== "gateway")) {
        say(`${pg.label || prov} no tiene la sesión iniciada. En Modelos pulsa Iniciar sesión.`);
        return;
      }
    }
    if (body.harness === "claude" && !(harnesses.claude || {}).logged_in) {
      say((harnesses.claude || {}).expired
        ? "Claude Code: sesión caducada. En Modelos pulsa Iniciar sesión y termina el flujo (o en el host: claude auth login)."
        : "Claude Code no tiene la sesión iniciada. En Modelos pulsa Iniciar sesión (o en el host: claude auth login).");
      return;
    }
    if (body.backup_harness && !body.backup_model) { say("Elige el modelo de respaldo o deja Sin respaldo."); return; }
    if (body.backup_harness === "codex" && !(harnesses.codex || {}).logged_in) {
      say("El respaldo Codex no tiene la sesión iniciada. Ve a Modelos o elige otro.");
      return;
    }
    if (body.backup_harness === "claude" && !(harnesses.claude || {}).logged_in) {
      say("El respaldo Claude no tiene la sesión iniciada. Ve a Modelos o elige otro.");
      return;
    }
    if (body.ctf && (body.ssh_host || body.ssh_user || body.ssh_pass)) {
      say("SSH y CTF no se mezclan."); return;
    }
    if (mode === "net" && body.ctf) {
      say("Red y CTF no se mezclan."); return;
    }
    if (mode === "net" && !String(body.target || "").includes("/")) {
      say("En Red el objetivo tiene que ser un CIDR."); return;
    }
    if (ssh) {
      if (!body.ssh_host.trim()) { say("Host SSH: pon la IP de la máquina."); return; }
      if (!body.ssh_user.trim() || !body.ssh_pass) { say("SSH necesita usuario y contraseña."); return; }
    } else if (!body.target.trim()) {
      say("Objetivo vacío: sin SSH hace falta una IP."); return;
    }
    if (vllmPick && !body.endpoint.trim()) { say("Endpoint requerido para vLLM."); return; }
    if (ollamaPick && !body.endpoint.trim()) { say("Ollama: guarda IP:puerto en Modelos."); return; }
    say("");
    btn.setAttribute("disabled", "");
    let stagedInbox = "";
    try {
      if (anexos.length) {
        say("Subiendo anexos…", "info");
        const created = await api.post("/api/inbox", {});
        stagedInbox = created.id;
        for (let i = 0; i < anexos.length; i++) {
          say(`Subiendo anexos… ${i + 1}/${anexos.length}`, "info");
          await api.upload(`/api/inbox/${stagedInbox}`, anexos[i], anexos[i].name);
        }
        body.inbox = stagedInbox;
      }
      const r = await api.post("/api/runs", body);
      dropRuns();
      if (r.live) {
        toast("Engagement lanzado", "ok");
        rememberLaunch(r.item);
        setView("operar");
        watchUntilLive();
      } else {
        toast("Añadido a la cola", "ok");
        btn.removeAttribute("disabled");
        say("En cola. Se lanzará al terminar el run vivo.", "info");
        refreshHeader({ force: true });
      }
    } catch (e) {
      if (stagedInbox) api.del(`/api/inbox/${stagedInbox}`).catch(() => {});
      say("Error: " + e.message, "err");
      btn.removeAttribute("disabled");
    }
  });
  form.appendChild(el("div", { class: "form-submit" }, btn, msg));

  // Campos cortos de dos en dos: el botón Lanzar queda mucho más arriba
  const juntar = (a, b) => {
    const fa = a && a.closest(".field"), fb = b && b.closest(".field");
    if (!fa || !fb || fa === fb) return;
    const row = el("div", { class: "form-row" });
    fa.before(row);
    row.append(fa, fb);
  };
  juntar(form.querySelector("#f-target"), form.querySelector("#f-title"));
  juntar(harnessSel, modelSel);
  // Cada etiqueta, unida a su campo (lectores de pantalla y clic en la etiqueta)
  form.querySelectorAll(".field").forEach((f) => {
    const lab = f.querySelector(":scope > label"), ctl = f.querySelector(":scope > input[id], :scope > select[id], :scope > textarea[id]");
    if (lab && ctl && !lab.htmlFor) lab.htmlFor = ctl.id;
  });
  accesibles(form);
  view.appendChild(form);
  fillModels();
  pickMode("full");

  const applyPreset = (p) => {
    if (!p) return;
    $("#f-target").value = p.target || "";
    $("#f-title").value = p.title || "";
    $("#f-note").value = p.note || "";
    $("#f-timeout").value = p.timeout || "6h";
    if (p.mode) pickMode(p.mode);
    if (typeof p.conscience === "boolean" && concienciaGlobal) {
      conscience = p.conscience;
      conscienceToggle.classList.toggle("on", conscience);
    }
    if (p.mode === "net") {
      exploitMgmt = !!p.exploit_mgmt;
      exploitMgmtToggle.classList.toggle("on", exploitMgmt);
    }
    if (p.harness && [...harnessSel.options].some((o) => o.value === p.harness)) {
      harnessSel.value = p.harness; fillModels(); setHarnessHint();
    }
    if (p.model) {
      modelSel.value = p.model;
      if (!modelSel.value && p.model) {
        modelSel.appendChild(el("option", { value: p.model }, p.model));
        modelSel.value = p.model;
      }
      onModelChange();
    }
    if (p.backup_harness && [...backupHarnessSel.options].some((o) => o.value === p.backup_harness)) {
      backupHarnessSel.value = p.backup_harness;
      fillBackupModels();
      if (p.backup_model) backupModelSel.value = p.backup_model;
    } else {
      backupHarnessSel.value = "";
      fillBackupModels();
    }
    if (p.ctf && !ctf) { ssh = false; ctf = true; rebuildFlagRows(); }
    if (!p.ctf && ctf) ctf = false;
    sshPass.value = "";
    if (p.ssh && !p.ctf) {
      ssh = true;
      sshHost.value = p.ssh_host || "";
      sshUser.value = p.ssh_user || "";
    } else {
      ssh = false;
      sshHost.value = "";
      sshUser.value = "";
    }
    syncXor();
    if (p.ctf && p.flag_count) {
      countInput.value = String(p.flag_count);
      rebuildFlagRows();
      const flags = p.flags || [];
      [...flagList.querySelectorAll(".f-flag")].forEach((inp, i) => { if (flags[i]) inp.value = flags[i]; });
    }
    toast("Config de " + (p.title || p.run_id || "ese run") + " cargada", "ok");
  };
  cloneBtn.addEventListener("click", async () => {
    const rid = cloneSel.value;
    if (!rid) { toast("Elige un run", "err"); return; }
    cloneBtn.setAttribute("disabled", "");
    try {
      const p = await api.get(`/api/presets/${rid}`);
      applyPreset(p);
    } catch (e) { toast(e.message || "No se pudo clonar", "err"); }
    cloneBtn.removeAttribute("disabled");
  });
}
