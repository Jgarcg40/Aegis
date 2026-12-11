import { $, ICON, ansiScreen, api, authModeLabel, copyBtn, el, evtSource, state, toast } from "./lib.js";
import { catalogFresh, dropCatalog, loadCatalog, refreshHeader, render } from "./shell.js";
import { loadingBox } from "./rundetail.js";
import { closeModal, openModal } from "./modals.js";

export async function renderCuentas(view, gen) {
  if (!catalogFresh()) { view.innerHTML = ""; view.appendChild(loadingBox()); }
  const cat = await loadCatalog();
  if ((gen && state.renderGen !== gen) || (gen && state.view !== "cuentas")) return;
  view.innerHTML = "";
  const cx = (cat.harnesses && cat.harnesses.codex) || {};
  const clh = (cat.harnesses && cat.harnesses.claude) || {};
  const cu = (cat.harnesses && cat.harnesses.cursor) || {};
  view.appendChild(el("div", { class: "page-head" },
    el("div", {},
      el("h1", {}, "Modelos"),
      el("p", { class: "sub" }, "Suscripciones, API keys y endpoints. Si un harness está ausente, instálalo en el host y refresca: Lanzar solo lista los que hay."),
    ),
    el("div", { class: "toolbar" },
      el("button", { type: "button", class: "btn small icon", html: ICON.plus + "<span>Añadir cuenta</span>", onclick: () => openAddAccount(cat) }),
      el("button", { type: "button", class: "btn ghost small icon", html: ICON.refresh + "<span>Refrescar catálogo</span>", onclick: async () => { dropCatalog(); await api.get("/api/models?refresh=1"); await loadCatalog(true); renderCuentas($("#view")); toast("Catálogo actualizado", "ok"); } }),
    ),
  ));

  const hs = el("div", { class: "acc-section" });
  hs.appendChild(el("div", { class: "section-title" }, el("h2", {}, "Harnesses")));
  const hgrid = el("div", { class: "providers providers--4" });
  const cuAvail = !!(cu.available || cu.binary);
  const cxAvail = !!(cx.available || cx.binary);
  const ocAvail = !!(cat.opencode || (cat.harnesses && cat.harnesses.opencode && (cat.harnesses.opencode.available || cat.harnesses.opencode.binary)));
  hgrid.appendChild(el("div", { class: "prov" },
    el("div", { class: "p-head" }, el("span", { class: "p-name" }, "Codex CLI"), el("span", { class: "status-badge " + (cx.logged_in ? "subscription" : (cxAvail ? "logged_out" : "off")) }, cx.logged_in ? "suscripción" : (cxAvail ? "sin sesión" : "ausente"))),
    el("div", { class: "model-chips" }, ...(cx.models || []).slice(0, 10).map((m) => el("span", { class: "chip" }, m.id || m))),
    el("p", { class: "prov-note" }, cx.logged_in ? `ChatGPT · modo ${authModeLabel(cx.auth_mode)}` : (cxAvail ? "Inicia sesión con ChatGPT. El run montará la sesión sola." : "No encuentro Codex. Luego: curl -fsSL https://chatgpt.com/codex/install.sh | sh · Refresca el catálogo.")),
    harnessAuthButtons("codex", cx),
  ));
  hgrid.appendChild(el("div", { class: "prov" },
    el("div", { class: "p-head" }, el("span", { class: "p-name" }, "Claude Code"), el("span", { class: "status-badge " + (clh.logged_in ? "subscription" : (clh.available ? "logged_out" : "off")) }, clh.logged_in ? "suscripción" : (clh.expired ? "caducado" : (clh.available ? "sin sesión" : "ausente")))),
    chipsPlegados(clh.models || []),
    el("p", { class: "prov-note" }, clh.logged_in ? `Claude.ai · modo ${authModeLabel(clh.auth_mode)}` : (clh.expired ? "El refresh de esta máquina ya no vale. Pulsa Iniciar sesión y termina en el navegador; un access de 8 h caducado no es esto." : (clh.available ? "Binario listo. Inicio de sesión con suscripción Claude.ai." : "No encuentro ~/.local/bin/claude. Luego: curl -fsSL https://claude.ai/install.sh | bash · Refresca el catálogo."))),
    harnessAuthButtons("claude", clh),
  ));
  hgrid.appendChild(el("div", { class: "prov" },
    el("div", { class: "p-head" }, el("span", { class: "p-name" }, "Cursor Agent"), el("span", { class: "status-badge " + (cu.logged_in ? "subscription" : (cuAvail ? "logged_out" : "off")) }, cu.logged_in ? "suscripción" : (cuAvail ? "sin sesión" : "ausente"))),
    chipsPlegados(cu.models || []),
    el("p", { class: "prov-note" }, cu.logged_in ? `${(cu.models || []).length} modelos de la suscripción` : (cuAvail ? "Inicio de sesión con tu cuenta Cursor. El run monta esa sesión." : "No encuentro agent. Luego: curl -fsS https://cursor.com/install | bash · Refresca el catálogo.")),
    harnessAuthButtons("cursor", cu),
  ));
  hgrid.appendChild(el("div", { class: "prov" },
    el("div", { class: "p-head" }, el("span", { class: "p-name" }, "OpenCode"), el("span", { class: "status-badge " + (ocAvail ? "on" : "off") }, ocAvail ? "instalado" : "ausente")),
    el("p", { class: "prov-note" }, ocAvail ? "Enrutador de modelos. No se inicia sesión aquí: la sesión va en cada proveedor de abajo (son cuentas de OpenCode)." : "No encuentro OpenCode. Luego: curl -fsSL https://opencode.ai/install | bash · Refresca el catálogo."),
  ));
  hs.appendChild(hgrid);
  view.appendChild(hs);

  const ps = el("div", { class: "acc-section" });
  ps.appendChild(el("div", { class: "section-title" }, el("h2", {}, "Proveedores de modelos (OpenCode)")));
  ps.appendChild(el("p", { class: "sub" }, "Solo aparecen los que hayas activado al menos una vez. Para conectar otro: Añadir cuenta."));
  const grid = el("div", { class: "providers" });
  const shown = (cat.providers || []).filter((g) => {
    const a = g.access || "";
    return a === "subscription" || a === "api" || a === "gateway" || g.activated;
  });
  if (!shown.length) {
    grid.appendChild(el("div", { class: "empty" }, "Ningún proveedor activado todavía. Usa Añadir cuenta para el primero."));
  }
  for (const g of shown) {
    const access = g.access || "none";
    const label = { subscription: "suscripción", api: "API key", gateway: "gateway libre", logged_out: "sin sesión", none: "—" }[access] || access;
    const card = el("div", { class: "prov" },
      el("div", { class: "p-head" }, el("span", { class: "p-name" }, `${g.label} (OpenCode)`), el("span", { class: "status-badge " + access }, label)));
    card.appendChild(chipsPlegados(g.models || [], true));
    if (g.requires_login) {
      const actions = el("div", { class: "prov-actions" });
      const logged = access === "subscription" || access === "api";
      actions.appendChild(el("button", { type: "button", class: logged ? "btn ghost small" : "btn small", onclick: () => openLogin(g.provider, g.login_method) }, logged ? "Reconectar" : "Iniciar sesión"));
      if (logged) actions.appendChild(el("button", { type: "button", class: "btn quiet danger small", onclick: async () => { await api.post("/api/auth/logout", { provider: g.provider }); dropCatalog(); await api.get("/api/models?refresh=1"); await loadCatalog(true); renderCuentas($("#view")); refreshHeader({ refreshDoctor: true }); } }, "Cerrar sesión"));
      card.appendChild(actions);
    } else {
      card.appendChild(el("p", { class: "prov-note" }, "No requiere iniciar sesión."));
    }
    grid.appendChild(card);
  }
  ps.appendChild(grid);
  view.appendChild(ps);

  const ls = el("div", { class: "acc-section" });
  ls.appendChild(el("div", { class: "section-title" }, el("h2", {}, "Modelos locales (Ollama / vLLM)")));
  const lgrid = el("div", { class: "providers" });
  for (const lp of cat.local || []) {
    const isOllama = lp.provider === "ollama";
    const input = el("input", { type: "text", value: lp.endpoint || "", placeholder: isOllama ? "127.0.0.1:11434" : "127.0.0.1:8000" });
    const chips = el("div", { class: "model-chips" }, ...(lp.models || []).map((m) => el("span", { class: "chip" }, m)));
    const empty = !(lp.models || []).length
      ? el("p", { class: "prov-note" }, isOllama
        ? "Escribe IP:puerto y guarda; se probará la conexión (Ollama en 11434)."
        : "Escribe la URL y guarda; se probará la conexión.")
      : null;
    const card = el("div", { class: "prov" },
      el("div", { class: "p-head" }, el("span", { class: "p-name" }, `${lp.label} (OpenCode)`), el("span", { class: "status-badge " + (lp.reachable ? "on" : "off") }, lp.reachable ? "alcanzable" : "sin conexión")),
      el("div", { class: "endpoint-row" }, input,
        el("button", { type: "button", class: "btn small", onclick: async () => { try { await api.post("/api/local", { provider: lp.provider, endpoint: input.value.trim() }); toast("Endpoint guardado", "ok"); dropCatalog(); await api.get("/api/models?refresh=1"); await loadCatalog(true); renderCuentas($("#view")); } catch (e) { toast(e.message, "err"); } } }, "Guardar")),
      chips, empty,
    );
    lgrid.appendChild(card);
  }
  ls.appendChild(lgrid);
  view.appendChild(ls);
}

export function openAddAccount(cat) {
  const popular = (cat.connect_popular && cat.connect_popular.length) ? cat.connect_popular : [
    { id: "opencode", label: "OpenCode Zen", hint: "gateway / modelos free" },
    { id: "opencode-go", label: "OpenCode Go", hint: "suscripción low-cost" },
    { id: "xai", label: "xAI / Grok", hint: "OAuth SuperGrok o API key" },
    { id: "openai", label: "OpenAI / ChatGPT", hint: "OAuth Plus/Pro o API key" },
    { id: "anthropic", label: "Anthropic / Claude", hint: "API key (OpenCode)" },
    { id: "google", label: "Google / Gemini", hint: "OAuth o API key" },
    { id: "groq", label: "Groq", hint: "API key" },
    { id: "openrouter", label: "OpenRouter", hint: "API key" },
  ];
  const rest = (cat.providers || []).filter((g) => !popular.some((p) => p.id === g.provider));
  const provSel = el("select");
  const ogPop = el("optgroup", { label: "Popular (como /connect)" });
  for (const p of popular) {
    ogPop.appendChild(el("option", { value: p.id }, p.hint ? `${p.label} — ${p.hint}` : p.label));
  }
  provSel.appendChild(ogPop);
  if (rest.length) {
    const og = el("optgroup", { label: "Ya vistos en el catálogo" });
    for (const g of rest) og.appendChild(el("option", { value: g.provider }, g.label || g.provider));
    provSel.appendChild(og);
  }
  const localProv = el("select", {}, el("option", { value: "ollama" }, "Ollama"), el("option", { value: "vllm" }, "vLLM"));
  const localUrl = el("input", { type: "text", placeholder: "127.0.0.1:11434" });
  const body = el("div", { class: "form" },
    el("div", { class: "field" }, el("label", {}, "1 · Iniciar sesión en un proveedor (consola de OpenCode)"),
      el("span", { class: "hint" }, "Igual que /connect: la consola lista todos los proveedores. Unos piden OAuth (abrir URL), otros solo API key. No pegues la clave aquí; el flujo la pide si toca."),
      el("button", { type: "button", class: "btn", onclick: () => { closeModal(); openLogin("", "web", { onBack: () => openAddAccount(cat) }); } }, "Abrir lista completa de OpenCode (/connect)"),
      el("div", { class: "endpoint-row" }, provSel, el("button", { type: "button", class: "btn ghost small", onclick: () => { const p = provSel.value; closeModal(); openLogin(p, "web", { onBack: () => openAddAccount(cat) }); } }, "Ir directo a este"))),
    el("hr", { class: "form-divider" }),
    el("div", { class: "field" }, el("label", {}, "2 · Modelos locales (Ollama / vLLM)"),
      el("span", { class: "hint" }, "Ollama: IP:puerto. vLLM: URL /v1."),
      el("div", { class: "endpoint-row" }, localProv, localUrl, el("button", { type: "button", class: "btn small", onclick: async () => { const p = localProv.value, u = localUrl.value.trim(); if (!u) return; try { await api.post("/api/local", { provider: p, endpoint: u }); toast("Endpoint guardado", "ok"); closeModal(); dropCatalog(); await api.get("/api/models?refresh=1"); await loadCatalog(true); renderCuentas($("#view")); } catch (e) { toast(e.message, "err"); } } }, "Guardar"))),
  );
  openModal("Añadir cuenta / modelo", body);
}

export function harnessAuthButtons(id, st) {
  const actions = el("div", { class: "prov-actions" });
  if (!st || (!st.available && !st.binary && !st.logged_in)) return actions;
  actions.appendChild(el("button", { type: "button", class: st.logged_in ? "btn ghost small" : "btn small", onclick: () => openLogin(id) }, st.logged_in ? "Reconectar" : "Iniciar sesión"));
  if (st.logged_in) {
    actions.appendChild(el("button", { type: "button", class: "btn quiet danger small", onclick: () => harnessLogout(id) }, "Cerrar sesión"));
  }
  return actions;
}

export async function harnessLogout(provider) {
  try {
    await api.post("/api/auth/logout", { provider });
    toast("Sesión cerrada", "ok");
    dropCatalog();
    renderCuentas($("#view"));
    refreshHeader({ refreshDoctor: true });
  } catch (e) { toast(e.message, "err"); }
}

export async function openLogin(provider, method, opts) {
  opts = opts || {};
  const hint = !provider
    ? "Lista de OpenCode (/connect). Busca o baja con las flechas, Enter para elegir. Unos son OAuth (URL), otros solo API key: el propio flujo lo pide."
    : provider === "claude"
    ? "1) Abre o copia la URL de OAuth. 2) Inicia sesión en Claude.ai. 3) Si te da un código, pégalo abajo y pulsa Enviar. El recuadro negro se puede seleccionar; no hace falta escribir en él."
    : provider === "cursor"
      ? "Cursor Agent: suscripción. Si sale una URL o un código, ábrelo en tu PC e inicia sesión con tu cuenta. No hace falta una API key."
      : provider === "codex"
      ? "Codex en un servidor no puede abrir el navegador del host (localhost:1455). Usa el enlace de dispositivo (auth.openai.com/codex/device), inicia sesión en ChatGPT en TU PC e introduce el código que salga en el recuadro. Si ChatGPT no tiene «device code» activado, en el host: codex login --device-auth"
      : provider === "xai"
    ? "OpenCode / xAI: SuperGrok. Copia la URL o el device-code, aprueba en el navegador, pega aquí lo que pida."
    : provider === "openai"
      ? "OpenCode / ChatGPT: Plus/Pro. Copia URL o código, aprueba fuera, pega aquí si lo pide."
      : provider === "opencode-go"
        ? "OpenCode Go: suscripción. Elige OAuth o pega la API key cuando el flujo lo pida."
      : "OpenCode: completa el flujo. Si pide API key, pégala abajo.";
  const screen = ansiScreen(28, 108);
  const term = el("div", { class: "term", tabindex: "0" }, "iniciando login…\n");
  const urlBar = el("div", { class: "login-urls hidden" });
  const input = el("input", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "pega aquí el código (Ctrl+V / Cmd+V) y pulsa Enviar" });
  let sid = null;
  const sendKeys = async (data) => { if (!sid) return; await api.post(`/api/auth/login/${sid}/input`, { data }); };
  // TUI raw: Enter = CR, no LF.
  const ENTER = "\r";
  const sendPaste = async () => { if (!sid) return; const v = input.value; input.value = ""; await sendKeys(v + ENTER); };
  const ttySeq = (e) => {
    if (e.key === "ArrowDown") return "\x1b[B";
    if (e.key === "ArrowUp") return "\x1b[A";
    if (e.key === "ArrowRight") return "\x1b[C";
    if (e.key === "ArrowLeft") return "\x1b[D";
    if (e.key === "Enter") return ENTER;
    if (e.key === "Escape") return "\x1b";
    if (e.key === "Backspace") return "\x7f";
    if (e.key === "Tab") return "\t";
    if (e.key === "Home") return "\x1b[H";
    if (e.key === "End") return "\x1b[F";
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) return e.key;
    return null;
  };
  const onModalKey = (e) => {
    if (!sid) return;
    const inPaste = document.activeElement === input;
    if (inPaste) {
      if (e.key === "Enter") { e.preventDefault(); e.stopPropagation(); sendPaste(); }
      return;
    }
    const seq = ttySeq(e);
    if (seq == null) return;
    e.preventDefault();
    e.stopPropagation();
    sendKeys(seq);
  };
  document.addEventListener("keydown", onModalKey, true);
  const paintUrlList = (urls) => {
    const list = [...new Set((urls || []).filter((u) => /^https?:\/\//.test(u) && u.length > 20))];
    urlBar.innerHTML = "";
    urlBar.classList.toggle("hidden", !list.length);
    for (const u of list) {
      urlBar.appendChild(el("div", { class: "login-url" },
        el("a", { href: u, target: "_blank", rel: "noopener", title: u }, u),
        copyBtn(u, { label: "Copiar", ok: "URL copiada" }),
        el("a", { class: "btn small", href: u, target: "_blank", rel: "noopener" }, "Abrir"),
      ));
    }
  };
  const unwrapLoginUrls = (text) => {
    let cur = String(text || "").replace(/\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\))/g, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    let prev = "";
    while (cur !== prev) {
      prev = cur;
      cur = cur.replace(/(https?:\/\/[^\s"'<>]+)\n[ \t]*([^\s"'<>]+)/g, (all, a, b) => (/^[&/?#%=+\w.\-~]/.test(b) ? a + b : all));
    }
    const found = [...cur.matchAll(/https?:\/\/[^\s"'<>]+/g)].map((m) => m[0].replace(/[)\].,;]+$/, ""));
    return found.filter((u, i) => u.length > 20 && !found.some((o, j) => j !== i && o.startsWith(u)));
  };
  let rawLogin = "";
  let serverUrls = [];
  const paintUrls = () => {
    paintUrlList(serverUrls.length ? serverUrls : unwrapLoginUrls(rawLogin));
  };
  const paint = (chunk) => {
    rawLogin += chunk;
    screen.apply(chunk);
    const text = screen.render();
    term.textContent = text || "…";
    term.scrollTop = term.scrollHeight;
    paintUrls();
  };
  const arrows = el("div", { class: "term-keys" },
    el("button", { class: "btn ghost small", type: "button", onclick: () => sendKeys("\x1b[B") }, "↓"),
    el("button", { class: "btn ghost small", type: "button", onclick: () => sendKeys("\x1b[A") }, "↑"),
    el("button", { class: "btn ghost small", type: "button", onclick: () => sendKeys(ENTER) }, "Enter"),
  );
  let es = null;
  let torn = false;
  const stopKeys = () => document.removeEventListener("keydown", onModalKey, true);
  const teardown = () => { if (torn) return; torn = true; stopKeys(); if (es) { try { es.close(); } catch {} es = null; } if (sid) api.del(`/api/auth/login/${sid}`); };
  const backRow = opts.onBack
    ? el("div", { class: "login-nav" }, el("button", { class: "btn ghost small", type: "button", onclick: () => { teardown(); opts.onBack(); } }, "\u2039 Volver a proveedores"))
    : null;
  const body = el("div", {}, backRow, el("p", { class: "hint" }, hint), term, urlBar, arrows,
    el("div", { class: "term-input" }, input, el("button", { class: "btn small", type: "button", onclick: () => sendPaste() }, "Enviar")));
  openModal(provider ? `Iniciar sesión · ${provider}` : "Iniciar sesión · OpenCode /connect", body, teardown);
  try {
    const r = await api.post("/api/auth/login", { provider: provider || "", method: method || "" });
    if (torn) {
      if (r && r.sid) api.del(`/api/auth/login/${r.sid}`).catch(() => {});
      return;
    }
    sid = r.sid;
  } catch (e) {
    if (!torn) term.textContent = "Error: " + e.message;
    stopKeys();
    return;
  }
  term.focus();
  es = evtSource(`/api/auth/login/${sid}/stream`);
  es.addEventListener("out", (e) => {
    let chunk = e.data;
    try { const j = JSON.parse(e.data); if (typeof j === "string") chunk = j; else if (j && typeof j.t === "string") chunk = j.t; } catch { /* texto plano */ }
    paint(chunk);
  });
  es.addEventListener("urls", (e) => {
    try { serverUrls = JSON.parse(e.data) || []; } catch { serverUrls = []; }
    paintUrls();
  });
  es.addEventListener("end", () => { term.textContent = (term.textContent || "") + "\n[login terminó]"; es.close(); stopKeys(); dropCatalog(); refreshHeader({ refreshDoctor: true }); if (state.view === "cuentas") renderCuentas($("#view")); });
}


// Con muchos modelos (Cursor pasa de 280) se enseñan los primeros y un botón para ver el resto:
// así una tarjeta no estira a las de al lado
const CHIPS_VISIBLES = 12;
function chipsPlegados(models, compactLabel = false) {
  const chip = (m) => el("span", { class: "chip", title: (m && m.id) || "" }, (m && (m.label || m.id)) || m);
  const box = el("div", { class: "model-chips" }, ...models.slice(0, CHIPS_VISIBLES).map(chip));
  if (models.length <= CHIPS_VISIBLES) return box;
  const resto = models.length - CHIPS_VISIBLES;
  const closedText = compactLabel ? `+${resto}` : `Ver los ${models.length}`;
  const btn = el("button", { type: "button", class: "chip chip-mas", "aria-expanded": "false" }, closedText);
  btn.addEventListener("click", () => {
    const abrir = btn.getAttribute("aria-expanded") !== "true";
    btn.remove();
    box.replaceChildren(...(abrir ? models : models.slice(0, CHIPS_VISIBLES)).map(chip), btn);
    box.classList.toggle("scroll", abrir);
    btn.setAttribute("aria-expanded", abrir ? "true" : "false");
    btn.textContent = abrir ? "Ver menos" : closedText;
  });
  box.appendChild(btn);
  box.title = `${resto} más`;
  return box;
}
