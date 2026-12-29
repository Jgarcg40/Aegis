# Kali headless + OpenCode + herramientas. Root dentro; muere al terminar el run.
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    OPENCODE_DISABLE_AUTOUPDATE=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    PATH=/opt/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

COPY install-tools.sh /tmp/install-tools.sh
COPY TOOLS.txt /opt/aegis/TOOLS.md
# Capa apt (Kali). Si OpenCode falla después, docker rebuild reutiliza esto.
RUN chmod +x /tmp/install-tools.sh \
    && /tmp/install-tools.sh apt
RUN /tmp/install-tools.sh opencode \
    && rm -f /tmp/install-tools.sh

# Capa Playwright + Chromium headless + Xvfb/RDP
COPY install-browser-rdp.sh /tmp/install-browser-rdp.sh
RUN chmod +x /tmp/install-browser-rdp.sh \
    && /tmp/install-browser-rdp.sh \
    && rm -f /tmp/install-browser-rdp.sh

COPY aegis-pw /usr/local/bin/aegis-pw
COPY aegis-rdp-gui /usr/local/bin/aegis-rdp-gui
COPY bash_audit.sh /etc/aegis/bash_audit.sh
COPY entrypoint.sh /usr/local/bin/aegis-entrypoint
RUN chmod 644 /etc/aegis/bash_audit.sh \
    && chmod 755 /usr/local/bin/aegis-entrypoint /usr/local/bin/aegis-pw /usr/local/bin/aegis-rdp-gui \
    && mkdir -p /workspace /run/aegis/brief /run/aegis/out

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/aegis-entrypoint"]
