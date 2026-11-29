// Punto de entrada. El resto vive en js/ (un módulo por área).
import { applyRoute, refreshHeader } from "./js/shell.js";

async function boot() {
  await refreshHeader({ skipSync: true });
  applyRoute();
  setInterval(refreshHeader, 5000);
}
boot();
