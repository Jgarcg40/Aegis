// Punto de entrada. El resto vive en js/ (un módulo por área).
import { applyRoute, refreshHeader } from "./js/shell.js";

async function boot() {
  await refreshHeader({ skipSync: true });
  applyRoute();
  // Con la pestaña en segundo plano no se pide nada; al volver, se refresca en el acto
  setInterval(() => { if (!document.hidden) refreshHeader(); }, 5000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshHeader(); });
}
boot();
