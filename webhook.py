"""Notificaciones a webhooks (Slack / Mattermost / Discord / genérico).

El usuario pega la URL del webhook en el panel de Configuración; se guarda solo
en memoria (no se sube al repositorio). Ante un incidente crítico, Cyber4 hace un
POST JSON {"text": ...} — formato que aceptan Slack, Mattermost y Discord.

Para Telegram, usar una URL del tipo:
   https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>
y el mensaje viaja como campo "text" igualmente.
"""
import json
import urllib.request

# URL activa (se setea desde el panel; nunca se persiste en disco)
WEBHOOK_URL = ""

# Deduplicación simple para no spamear la misma IP
_enviadas = set()


def configurado() -> bool:
    return bool(WEBHOOK_URL)


def set_url(url: str) -> None:
    global WEBHOOK_URL
    WEBHOOK_URL = (url or "").strip()
    _enviadas.clear()


def _texto(inc: dict) -> str:
    return (
        "🚨 Cyber4 SOC — incidente {sev}\n"
        "IP: {ip}  ({pais})\n"
        "Técnica: {mitre}  ·  eventos: {ev}\n"
        "Tipos: {tipos}"
    ).format(
        sev=inc.get("severidad", "—"),
        ip=inc.get("ip", "—"),
        pais=inc.get("pais", "—"),
        mitre=inc.get("mitre", "—"),
        ev=inc.get("eventos", 0),
        tipos=", ".join(inc.get("tipos", []) or []),
    )


def enviar(inc: dict, forzar: bool = False) -> dict:
    """Publica el incidente en el webhook. Devuelve el estado (no lanza)."""
    if not WEBHOOK_URL:
        return {"ok": False, "motivo": "sin webhook configurado"}
    clave = inc.get("ip", "")
    if not forzar and clave in _enviadas:
        return {"ok": True, "motivo": "ya notificada (dedupe)"}
    payload = json.dumps({"text": _texto(inc)}).encode("utf-8")
    req = urllib.request.Request(
        WEBHOOK_URL, data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "Cyber4-SOC"},
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            _enviadas.add(clave)
            return {"ok": True, "status": r.status}
    except Exception as e:  # red caída, host no permitido, etc.
        return {"ok": False, "motivo": str(e)[:160]}
