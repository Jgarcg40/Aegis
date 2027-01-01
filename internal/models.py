from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse, urlunparse
from urllib.request import Request, urlopen

from internal.auth import has_provider, host_auth_path, load_auth
from internal.config import Config, ModelSpec


@dataclass
class ResolvedModel:
    spec: ModelSpec
    opencode_id: str
    endpoint: str
    env: dict[str, str]
    missing_keys: list[str]
    auth_provider: str = ""
    auth_via: str = ""  # oauth | api-key | local | missing


def resolve_model(
    cfg: Config,
    alias: str,
    *,
    model_id: str = "",
    endpoint: str = "",
) -> ResolvedModel:
    spec = cfg.model(alias)
    provider = spec.provider
    model = model_id or spec.model
    if not model:
        raise SystemExit(
            f"el alias {alias} no tiene model id; pasa --model-id o configúralo en aegis.yaml"
        )
    ep = _normalize_endpoint(endpoint or spec.endpoint, provider)
    env: dict[str, str] = {}
    missing: list[str] = []
    auth_via = "missing"
    auth = load_auth()

    if provider in {"ollama", "vllm"}:
        if not ep:
            raise SystemExit(
                f"{alias} requiere --endpoint (ej. 192.168.1.10:11434) o endpoint en aegis.yaml"
            )
        auth_via = "local"
    elif has_provider(auth, provider):
        auth_via = "oauth" if (auth.get(provider) or {}).get("type") == "oauth" else "api-key"
    else:
        for key in spec.env_keys:
            val = os.environ.get(key, "")
            if val:
                canon = "XAI_API_KEY" if provider == "xai" else "OPENAI_API_KEY"
                env[canon] = val
                env[key] = val
                auth_via = "api-key"
                break
        if auth_via == "missing" and spec.env_keys:
            missing = list(spec.env_keys)

    return ResolvedModel(
        spec=ModelSpec(
            alias=spec.alias,
            provider=provider,
            model=model,
            endpoint=ep,
            env_keys=spec.env_keys,
            context=spec.context,
            api=spec.api,
        ),
        opencode_id=f"{provider}/{model}",
        endpoint=ep,
        env=env,
        missing_keys=missing,
        auth_provider=provider,
        auth_via=auth_via,
    )


HARNESS_IDS = frozenset({"opencode", "codex", "claude", "cursor"})


def require_credentials(resolved: ResolvedModel) -> None:
    if resolved.spec.provider in {"ollama", "vllm"}:
        return
    if resolved.auth_via in {"oauth", "api-key"}:
        return
    path = host_auth_path()
    raise SystemExit(
        f"no hay sesión OpenCode para {resolved.spec.alias} ({resolved.spec.provider}).\n"
        f"En el host (TTY, un vez):\n"
        f"  aegis auth login {resolved.spec.alias}\n"
        f"Elige la suscripción OAuth (SuperGrok / ChatGPT Plus), no una API key.\n"
        f"Credenciales: {path}\n"
        f"Fallback opcional: variables {', '.join(resolved.missing_keys) or '(ninguna)'}."
    )


# Si pegan la URL que abre el navegador (/api/tags, /v1/models), la bajamos a
# la base OpenAI-compatible que usa OpenCode.
_ENDPOINT_LIST_SUFFIXES = ("/api/tags", "/v1/models", "/api/models")


def _normalize_endpoint(endpoint: str, provider: str) -> str:
    if not endpoint:
        return ""
    ep = endpoint.strip()
    if not ep.startswith(("http://", "https://")):
        default_port = "11434" if provider == "ollama" else "8000"
        if ":" not in ep:
            ep = f"{ep}:{default_port}"
        ep = f"http://{ep}"
    parsed = urlparse(ep)
    path = (parsed.path or "").rstrip("/")
    for suffix in _ENDPOINT_LIST_SUFFIXES:
        if path.endswith(suffix):
            path = path[: -len(suffix)]
            break
    else:
        if path.endswith("/models"):
            path = path[: -len("/models")]
    if not path or path == "/":
        path = "/v1"
    return urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))


def _display_endpoint(endpoint: str, provider: str) -> str:
    """Lo que se muestra y se guarda: solo host:puerto.

    Ollama 127.0.0.1:11434, vLLM 127.0.0.1:8000. /api/tags y /v1 se recortan.
    OpenCode sigue usando /v1 por dentro vía _normalize_endpoint.
    """
    ep = _normalize_endpoint(endpoint, provider)
    if not ep:
        return ""
    if provider in {"ollama", "vllm"}:
        u = urlparse(ep)
        # Solo se quita http://; un https:// se guarda tal cual (si no, se rebajaba a http)
        return f"https://{u.netloc}" if u.scheme == "https" else u.netloc
    return ep


def rewrite_loopback_for_bridge(endpoint: str) -> str:
    if not endpoint:
        return endpoint
    return (
        endpoint.replace("://127.0.0.1", "://host.docker.internal")
        .replace("://localhost", "://host.docker.internal")
        .replace("://[::1]", "://host.docker.internal")
    )


VLLM_DEFAULT_CONTEXT = 524288
VLLM_MAX_CONTEXT = 524288
VLLM_DEFAULT_OUTPUT = 32768


def _extract_model_context(item: dict) -> int:
    if not isinstance(item, dict):
        return 0
    caps = item.get("capabilities") if isinstance(item.get("capabilities"), dict) else {}
    limits = caps.get("limits") if isinstance(caps.get("limits"), dict) else {}
    for raw in (
        item.get("max_model_len"),
        item.get("context_length"),
        limits.get("context_window"),
    ):
        try:
            val = int(raw or 0)
        except (TypeError, ValueError):
            val = 0
        if val >= 1024:
            return val
    return 0


def _probe_vllm_context(endpoint: str, model: str, *, timeout: float = 2.0) -> int:
    """Consulta GET {endpoint}/models para detectar max_model_len real del servidor."""
    ep = (endpoint or "").rstrip("/")
    if not ep:
        return 0
    url = ep if ep.endswith("/models") else f"{ep}/models"
    try:
        req = Request(url, headers={"Accept": "application/json"})
        with urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return 0
    items = data.get("data") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items:
        return 0
    for it in items:
        if isinstance(it, dict) and str(it.get("id") or "") == model:
            ctx = _extract_model_context(it)
            if ctx:
                return ctx
    if len(items) == 1 and isinstance(items[0], dict):
        return _extract_model_context(items[0])
    return 0


def _resolve_vllm_limits(resolved: ResolvedModel) -> dict[str, int]:
    """Ventana de contexto para vLLM: override explícito > /v1/models (tope 524K) > 524K."""
    if resolved.spec.context >= 1024:
        ctx = resolved.spec.context
    else:
        detected = _probe_vllm_context(resolved.endpoint, resolved.spec.model)
        ctx = min(detected, VLLM_MAX_CONTEXT) if detected >= 1024 else VLLM_DEFAULT_CONTEXT
    out = min(VLLM_DEFAULT_OUTPUT, max(1024, ctx // 4))
    return {"context": ctx, "output": out}


def opencode_config(resolved: ResolvedModel, command_timeout_ms: int) -> dict:
    provider = resolved.spec.provider
    model = resolved.spec.model
    tools = {
        "bash": "allow",
        "read": "allow",
        "edit": "allow",
        "glob": "allow",
        "grep": "allow",
        "webfetch": "allow",
        "websearch": "allow",
        "question": "deny",
    }
    specialist = {**tools, "task": "deny"}
    # Grok (xAI) se niega si ve identity/spray/subagentes. El 19 funcionó
    # con un solo agente y task: deny — mismo perfil.
    grok_safe = provider == "xai"
    lead = {**tools, "task": "deny" if grok_safe else "allow"}
    agents: dict = {
        "aegis": {
            "description": (
                "Único agente del engagement Aegis. Sin subagentes."
                if grok_safe
                else "Lead del engagement: coordina identity/web/critic."
            ),
            "mode": "primary",
            "model": resolved.opencode_id,
            "prompt": "{file:./AGENTS.md}",
            "permission": lead,
        },
        "build": {"disable": True},
        "plan": {"disable": True},
        "general": {"disable": True},
        "explore": {"disable": True},
        "scout": {"disable": True},
    }
    if not grok_safe:
        agents["identity"] = {
            "description": "AD/Kerberos/creds. Foothold, no inventario.",
            "mode": "subagent",
            "model": resolved.opencode_id,
            "prompt": "{file:./.opencode/agent/identity.md}",
            "permission": specialist,
        }
        agents["web"] = {
            "description": "Foothold HTTP: RCE/SSRF/auth, no crawler eterno.",
            "mode": "subagent",
            "model": resolved.opencode_id,
            "prompt": "{file:./.opencode/agent/web.md}",
            "permission": specialist,
        }
        agents["critic"] = {
            "description": "Mata findings basura y fija el siguiente paso.",
            "mode": "subagent",
            "model": resolved.opencode_id,
            "prompt": "{file:./.opencode/agent/critic.md}",
            "permission": specialist,
        }
    cfg: dict = {
        "$schema": "https://opencode.ai/config.json",
        "model": resolved.opencode_id,
        "default_agent": "aegis",
        "permission": lead,
        "agent": agents,
        "server": {"hostname": "127.0.0.1"},
    }
    if provider == "vllm":
        npm_pkg = "@ai-sdk/openai-compatible" if resolved.spec.api == "chat" else "@ai-sdk/openai"
        cfg["provider"] = {
            "vllm": {
                "npm": npm_pkg,
                "name": "vllm (Aegis)",
                "options": {"baseURL": resolved.endpoint, "apiKey": "local"},
                "models": {
                    model: {
                        "name": model,
                        "limit": _resolve_vllm_limits(resolved),
                    }
                },
            }
        }
    elif provider == "ollama":
        model_entry: dict = {"name": model}
        if resolved.spec.context >= 1024:
            ctx = resolved.spec.context
            model_entry["limit"] = {
                "context": ctx,
                "output": min(VLLM_DEFAULT_OUTPUT, max(1024, ctx // 4)),
            }
        cfg["provider"] = {
            provider: {
                "npm": "@ai-sdk/openai-compatible",
                "name": f"{provider} (Aegis)",
                "options": {"baseURL": resolved.endpoint},
                "models": {model: model_entry},
            }
        }
    elif resolved.auth_via == "api-key" and provider == "xai" and resolved.env:
        xai = cfg.setdefault("provider", {}).setdefault("xai", {})
        xai.setdefault("options", {})["apiKey"] = "{env:XAI_API_KEY}"
    elif resolved.auth_via == "api-key" and provider == "openai" and resolved.env:
        cfg.setdefault("provider", {})
        cfg["provider"]["openai"] = {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}
    # timeout de bash lo consume OpenCode por env, no por json; se documenta aquí
    cfg["_aegis"] = {"command_timeout_ms": command_timeout_ms}
    return cfg


def write_opencode_config(path: Path, cfg: dict) -> None:
    path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
