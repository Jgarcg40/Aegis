#!/bin/bash
# Instala Playwright + Chromium headless (/opt/ms-playwright), soporte X11/RDP
# (Xvfb, xdotool, scrot, freerdp3-x11) y plantillas Nuclei (/opt/nuclei-templates).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}"

apt_try() {
  local n=0
  while (( n < 3 )); do
    if apt-get "$@"; then
      return 0
    fi
    n=$((n + 1))
    echo "[aegis] apt reintento ${n}/3: $*" >&2
    sleep $((n * 3))
    apt-get update -qq || true
  done
  return 1
}

echo "[aegis] Actualizando índices apt (con reintentos)..."
apt_try update -qq

# X11 virtual + utilidades GUI + fuentes + librerías Chromium
BASE_PKGS=(
  xvfb
  xdotool
  scrot
  fonts-liberation
  fonts-dejavu-core
  libnss3
  libnspr4
  libdrm2
  libgbm1
  libxkbcommon0
  libxcomposite1
  libxdamage1
  libxfixes3
  libxrandr2
  libxshmfence1
  libpango-1.0-0
  libcairo2
  libdbus-1-3
  libexpat1
  libfontconfig1
  libx11-6
  libx11-xcb1
  libxcb1
  libxext6
  libxcursor1
  libxi6
  libxtst6
)

# Paquetes t64 / versiones alternativas (Debian Trixie/Kali Rolling con fallback)
ALT_PAIRS=(
  "freerdp3-x11:freerdp2-x11"
  "libatk1.0-0t64:libatk1.0-0"
  "libatk-bridge2.0-0t64:libatk-bridge2.0-0"
  "libcups2t64:libcups2"
  "libasound2t64:libasound2"
  "libatspi2.0-0t64:libatspi2.0-0"
  "libgtk-3-0t64:libgtk-3-0"
  "libglib2.0-0t64:libglib2.0-0"
)

EXTRA_PKGS=()
for pair in "${ALT_PAIRS[@]}"; do
  p_new="${pair%%:*}"
  p_old="${pair##*:}"
  if apt-cache show "$p_new" >/dev/null 2>&1; then
    EXTRA_PKGS+=("$p_new")
  elif apt-cache show "$p_old" >/dev/null 2>&1; then
    EXTRA_PKGS+=("$p_old")
  fi
done

echo "[aegis] Instalando Xvfb, xdotool, scrot, FreeRDP, fuentes y dependencias Chromium..."
apt_try install -y --no-install-recommends "${BASE_PKGS[@]}" "${EXTRA_PKGS[@]}"

echo "[aegis] Instalando Playwright (PyPI) en /usr/local/lib/..."
python3 -m pip install --no-cache-dir --break-system-packages --ignore-installed playwright

echo "[aegis] Descargando Chromium de Playwright en ${PLAYWRIGHT_BROWSERS_PATH}..."
mkdir -p "${PLAYWRIGHT_BROWSERS_PATH}"
/usr/local/bin/playwright install chromium

# Cliente OAST (Blind SSRF/XXE/XSS/RCE) en /opt/go/bin/interactsh-client
if command -v go >/dev/null 2>&1 && [[ ! -x /opt/go/bin/interactsh-client ]]; then
  echo "[aegis] Instalando interactsh-client en /opt/go/bin..."
  GOPATH=/opt/go go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest || echo "[aegis] aviso: interactsh-client omitido" >&2
  GOPATH=/opt/go go clean -cache -modcache 2>/dev/null || true
fi

# Pre-descarga no bloqueante de plantillas Nuclei en /opt/nuclei-templates
if [[ -x /opt/go/bin/nuclei ]]; then
  echo "[aegis] Pre-descargando plantillas Nuclei en /opt/nuclei-templates..."
  mkdir -p /opt/nuclei-templates
  /opt/go/bin/nuclei -ud /opt/nuclei-templates -ut -silent || echo "[aegis] aviso: nuclei -ut omitido (red/GitHub)" >&2
fi

echo "[aegis] Limpiando caché apt..."
rm -rf /var/lib/apt/lists/*

echo "[aegis] Verificando binario Playwright y arranque Chromium headless..."
/usr/local/bin/playwright --version
ls -la "${PLAYWRIGHT_BROWSERS_PATH}"
python3 - <<'PY'
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
    try:
        page = b.new_page()
        page.set_content("<h1>ok</h1>")
        assert page.locator("h1").inner_text() == "ok"
    finally:
        b.close()
print("[aegis] Smoke Chromium headless OK")
PY
