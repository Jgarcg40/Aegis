import { $, ICON, api, copyBtn, el, esc, fmtDurShort, num, runTitle, state, toast } from "./lib.js";
import { dropRuns, operarFace, refreshHeader, rememberLaunch, setView, watchUntilLive } from "./shell.js";
import { openRun } from "./historial.js";
import { openConfirm, openPrompt } from "./modals.js";

export const REASON_LABEL = { completed: "completado", timeout: "fin de tiempo", abort: "cancelado", error: "error", ended: "terminado", stalled: "estancado", quota: "sin crédito", session: "límite de sesión", refused: "salvaguardas", refuse: "salvaguardas" };
export const reasonLabel = (x) => REASON_LABEL[x] || x || "";

export function pauseUntilBit(run) {
  const u = run && run.pause_until;
  if (!u) return "";
  const d = new Date(typeof u === "number" ? u * 1000 : u);
  if (Number.isNaN(d.getTime())) return "";
  const hhmm = d.toLocaleTimeString("es-ES", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
    timeZone: "Europe/Madrid",
  });
  return ` · ${hhmm}`;
}

export function pauseReasonLabel(reason, short, model) {
  // Un Mythos que no entra en la suscripción no arranca: Aegis solo usa la suscripción.
  if (reason === "quota" && /mythos/i.test(String(model || ""))) return short ? "FUERA DE LA SUSCRIPCIÓN" : "fuera de la suscripción (Mythos)";
  if (reason === "quota") return short ? "SIN CRÉDITO" : "sin crédito";
  if (reason === "session") return short ? "LÍMITE DE SESIÓN" : "límite de sesión";
  if (reason === "refuse") return short ? "SALVAGUARDAS" : "salvaguardas";
  if (reason === "empty") return short ? "TURNOS VACÍOS" : "turnos vacíos";
  return short ? "EN PAUSA" : "en pausa";
}

export function isSubscriptionRun(run) {
  const h = String((run && run.harness) || "");
  if (h === "claude" || h === "codex") return true;
  const model = String((run && run.model) || "");
  if (h === "opencode" && /grok|xai/i.test(model)) return true;
  return false;
}
export function numCompact(n) {
  const x = Number(n || 0);
  if (x >= 1e6) return (x / 1e6).toFixed(x >= 1e7 ? 0 : 1).replace(".", ",") + "M";
  if (x >= 1e4) return Math.round(x / 1e3) + "k";
  return num(x);
}
export function tokenCaption(tok) {
  return `${numCompact(tok.in)} / ${numCompact(tok.out)}`;
}
export function ctfFlagScore(r) {
  const prog = r && r.mission && r.mission.ctf;
  if (prog && prog.total) return (prog.got || 0) + "/" + prog.total;
  if (r && r.ctf_total) return (r.ctf_got || 0) + "/" + r.ctf_total;
  const n = ((r && r.ctf_flags) || []).length;
  return n ? "0/" + n : "—";
}
export function costCaption(run, s) {
  if (!Number((s && s.cost) || 0)) return "sin dato del modelo";
  const harness = String((run && run.harness) || "");
  const model = String((run && run.model) || "");
  if (harness === "claude" || /claude|opus|sonnet|haiku|fable|mythos/i.test(model)) return "Claude / Anthropic";
  if (harness === "codex" || /codex|gpt-/i.test(model)) return "Codex / OpenAI";
  if (/xai|grok/i.test(model)) return "OpenCode / xAI";
  if (harness === "cursor") return "Cursor";
  if (harness === "opencode") return "OpenCode";
  return harness || "modelo";
}
export const MONTHS_ES = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"];

export function parseRunDate(r) {
  if (r && r.started_at) {
    const d = new Date(r.started_at);
    if (!Number.isNaN(d.getTime())) return d;
  }
  const m = String((r && r.run_id) || "").match(/^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})/);
  if (!m) return null;
  return new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
}

export function fmtRunWhen(r) {
  const d = parseRunDate(r);
  if (!d) return "—";
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getDate()} ${MONTHS_ES[d.getMonth()]} ${d.getFullYear()}, ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function operatorNote(r) {
  return String((r && (r.operator_note || r.note)) || "").trim();
}

export function canContinue(r) {
  return !!(r && r.live && r.paused);
}
export function canResume(r) {
  return !!(r && r.run_id && !r.live && r.status === "ended");
}
export async function resumeEndedRun(r) {
  if (!canResume(r)) return;
  const body = { authorized: true };
  if (sshUsed(r)) {
    const pass = await openPrompt({
      title: "Retomar con SSH",
      message: "Contraseña de " + (sshLabel(r) || r.ssh_host) + ". No se guarda en cola.",
      okLabel: "Retomar",
      password: true,
      maxlength: 200,
    });
    if (pass == null) return;
    if (!String(pass).trim()) { toast("SSH necesita contraseña", "err"); return; }
    body.ssh_host = r.ssh_host;
    body.ssh_user = r.ssh_user || "";
    body.ssh_pass = pass;
  }
  const out = await api.post(`/api/runs/${r.run_id}/resume`, body);
  toast(out && out.live ? "Run relanzado" : "Retomar en cola", "ok");
  dropRuns();
  rememberLaunch(out && out.item);
  setView("operar");
  watchUntilLive();
}

export function canDeleteRun(r) {
  return !!(r && r.run_id && !r.live);
}

export async function deleteRuns(ids, labels) {
  const list = [...new Set((ids || []).map((x) => String(x || "").trim()).filter(Boolean))];
  if (!list.length) return null;
  const names = (labels && labels.length) ? labels : list;
  const preview = names.slice(0, 8).map((t) => "· " + t).join("\n");
  const extra = names.length > 8 ? "\n· y " + (names.length - 8) + " más" : "";
  const many = list.length > 1;
  const msg = many
    ? `Se borrarán ${list.length} runs y todos sus artefactos en disco. Esta acción no se puede deshacer.\n\n${preview}${extra}`
    : `Se borrará el run ${names[0] || list[0]} y todos sus artefactos en disco. Esta acción no se puede deshacer.`;
  if (!(await openConfirm({
    title: many ? "Borrar runs" : "Borrar run",
    message: msg,
    okLabel: many ? ("Sí, borrar " + list.length) : "Sí, borrar",
    cancelLabel: "Volver",
    danger: true,
  }))) return null;
  const out = await api.del("/api/runs", { ids: list });
  const gone = (out && out.deleted) || [];
  if (gone.length) toast(gone.length === 1 ? "Run borrado" : gone.length + " runs borrados", "ok");
  const skipped = (out && out.skipped) || [];
  if (skipped.length) toast(skipped.length === 1 ? "Uno sigue en curso" : skipped.length + " en curso, no se borraron", "err");
  if (out && out.errors && out.errors.length) toast("Algunos no se pudieron borrar", "err");
  if (!gone.length && !skipped.length && !(out && out.errors && out.errors.length)) toast("No se borró ninguno", "err");
  if (state.viewRun && gone.includes(state.viewRun)) state.viewRun = null;
  const dropGone = () => {
    if (gone.length && Array.isArray(state.runs)) {
      state.runs = state.runs.filter((r) => !gone.includes(r.run_id));
    }
  };
  dropGone();
  state.runsTs = 0;
  await refreshHeader({ force: true });
  dropGone();
  return out;
}

export function runElapsed(r) {
  if (!r) return 0;
  if (r.stats && r.stats.elapsed != null && r.stats.elapsed !== "") return Number(r.stats.elapsed) || 0;
  if (r._stats && r._stats.elapsed != null && r._stats.elapsed !== "") return Number(r._stats.elapsed) || 0;
  if (r.started_at && (r.live || r.status === "running")) {
    const startMs = Date.parse(r.started_at);
    if (Number.isFinite(startMs)) return Math.max(0, Math.floor((Date.now() - startMs) / 1000));
  }
  return 0;
}

export function isDocGrace(r) {
  return !!(r && r.live && r.doc_grace && r.doc_grace.active);
}

export function isClosing(r) {
  if (!(r && r.live)) return false;
  if (isDocGrace(r) || r._closingTick) return true;
  const max = Number(r.timeout_s) || 0;
  return max > 0 && runElapsed(r) >= max;
}

export function displayElapsed(r, extra) {
  const raw = runElapsed(r) + (Number(extra) || 0);
  const max = Number(r && r.timeout_s) || 0;
  if (r && r.live && max > 0) return Math.min(raw, max);
  return raw;
}

export function timeCaption(r) {
  if (isClosing(r)) return "finalizando";
  if (r && r.paused) return "en pausa";
  const max = r && r.timeout_s ? "máx " + fmtDurShort(r.timeout_s) : "";
  if (r && r.live) return max || "en marcha";
  return max;
}

export async function copyText(e, text, ok = "Copiado") {
  if (e) e.stopPropagation();
  const t = String(text || "").trim();
  if (!t) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(t);
    } else {
      const ta = el("textarea", { style: "position:fixed;left:-9999px" });
      ta.value = t;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast(ok, "ok");
  } catch {
    toast("No se pudo copiar", "err");
  }
}

export function copyPrompt(e, text) {
  return copyText(e, text, "Prompt copiado");
}

export function isFlagPath(rel) {
  return /(^|\/)(user|root|proof|local|flag)\.txt$/i.test(String(rel || ""));
}

export function copyableFileText(text) {
  const t = String(text || "");
  if (!t.trim() || t.includes("\x00")) return "";
  return t.trim();
}

export function copyFileBtn(text, ok = "Copiado") {
  const payload = copyableFileText(text);
  if (!payload) return "";
  return copyBtn(payload, { label: "Copiar", ok: ok || "Copiado" });
}

export function noteMark(note) {
  const t = String(note || "").trim();
  if (!t) return "";
  return el("span", {
    class: "prompt-mark",
    title: t,
    "aria-label": "Tiene nota del operador",
    html: ICON.doc,
  });
}

export function isCtf(r) {
  return !!(r && r.ctf);
}
export function isNet(r) {
  return String((r && r.mode) || "") === "net";
}
export function showAccounts(r) {
  return !isNet(r) || !!(r && r.exploit_mgmt);
}
export function ctfChip(r, { compact } = {}) {
  if (!isCtf(r)) return false;
  const flags = (r.ctf_flags || []).filter(Boolean);
  const tot = Number(r.ctf_total || flags.length || 0);
  const got = r.ctf_got;
  const tip = tot ? `contrato ${tot} flags: ${flags.join(" · ")}` : "Modo CTF: contrato de flags";
  const score = (got != null && tot) ? `${got}/${tot}` : (tot ? String(tot) : "");
  const label = compact ? (score ? `CTF ${score}` : "CTF") : (score ? `CTF ${score}` : "CTF");
  return el("span", { class: "chip ctf", title: tip }, label);
}
export function sshUsed(r) {
  return !!(r && String(r.ssh_host || "").trim());
}
export function sshLabel(r) {
  const host = String((r && r.ssh_host) || "").trim();
  if (!host) return "";
  const user = String((r && r.ssh_user) || "").trim();
  return user ? `${user}@${host}` : host;
}
export function sshChip(r, { compact } = {}) {
  if (!sshUsed(r)) return false;
  const who = sshLabel(r);
  const tip = who
    ? `Salto SSH al lanzar: ${who}. Credencial de operador, no descubierta en el target.`
    : "Este run se lanzó con salto SSH.";
  return el("span", { class: "chip ssh", title: tip }, compact ? "SSH" : ("SSH " + who));
}
export function sshBit(r) {
  return sshUsed(r) ? ` · SSH ${sshLabel(r)}` : "";
}

export function paintLiveChip(live) {
  const ind = $("#live-indicator");
  if (!ind) return;
  if (live && live.status !== "ended") {
    const chipId = live.run_id || state.liveId;
    const closing = isClosing(live);
    ind.classList.remove("hidden");
    ind.classList.toggle("paused", !!live.paused);
    ind.classList.toggle("closing", !!(closing && !live.paused));
    const pauseLbl = live.paused
      ? (pauseReasonLabel(live.pause_reason, true, live.model) + pauseUntilBit(live))
      : (closing ? "FINALIZANDO" : "RUN VIVO");
    const cons = live.conscience;
    const consBit = cons && (cons.phase === "overdue" || cons.phase === "dead") ? ' · <span class="chip" title="La conciencia no ha revisado: el reloj del host no está vivo">conciencia atrasada</span>' : (cons && cons.phase === "stuck" ? ' · <span class="chip">conciencia: corte</span>' : "");
    ind.innerHTML = `<span class="blink"></span> ${pauseLbl} · ${esc(runTitle(live))}${live.ctf ? ' <span class="chip ctf">CTF</span>' : ""}${live.ssh_host ? ' <span class="chip ssh">SSH</span>' : ""}${consBit}`;
    ind.title = closing && !live.paused
      ? "Comprobador de cierre: revisa, corrige e informa. Abrir en Operar"
      : "Abrir en Operar";
    ind.setAttribute("role", "button");
    ind.setAttribute("tabindex", "0");
    ind.onclick = () => {
      if (!chipId) return;
      if (state.view === "operar" && !state.viewRun && state.operarFace === "live:" + chipId) return;
      openRun(chipId);
    };
    ind.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ind.click(); } };
  } else {
    ind.classList.add("hidden");
    ind.classList.remove("paused", "closing");
    ind.onclick = null;
    ind.onkeydown = null;
    ind.removeAttribute("title");
    ind.removeAttribute("tabindex");
    ind.removeAttribute("role");
  }
}

export function statusBadge(r) {
  if (r.live) {
    if (r.paused) return el("span", { class: "statusbadge paused" }, el("span", { class: "d" }), pauseReasonLabel(r.pause_reason, false, r.model) + pauseUntilBit(r));
    if (isClosing(r)) {
      const left = Number((r.doc_grace && r.doc_grace.left_s) || 0);
      const sub = left > 0 ? ` · ${Math.ceil(left / 60)} min` : "";
      return el("span", { class: "statusbadge closing", title: "Finalizando: el comprobador revisa consola y disco, corrige e informa. Cierra al terminar o al tope. Cancelar otra vez corta ya." }, el("span", { class: "d" }), "Finalizando" + sub);
    }
    return el("span", { class: "statusbadge running" }, el("span", { class: "d" }), "en curso");
  }
  const reason = r.reason || r.status || "ended";
  const cls = ["error", "timeout", "abort"].includes(reason) ? reason : "ended";
  return el("span", { class: "statusbadge " + cls, title: reason === "timeout" ? "Se agotó el timeout (el agente insistió hasta el final)" : "" }, el("span", { class: "d" }), reasonLabel(reason));
}
