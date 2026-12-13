# -*- coding: utf-8 -*-
"""
Cyber4 · alertas por correo
===========================
Cuando se detecta un incidente CRÍTICO, envía una alerta por email. Para que
funcione, el usuario configura su SMTP en variables de entorno (o en config
local). Si no está configurado, la alerta se registra en 'alertas.log' y se
muestra en la plataforma — nunca se pierde.

Configuración (ejemplo Gmail con contraseña de aplicación):
    export CYBER4_SMTP_HOST=smtp.gmail.com
    export CYBER4_SMTP_PORT=587
    export CYBER4_SMTP_USER=tucorreo@gmail.com
    export CYBER4_SMTP_PASS=xxxx xxxx xxxx xxxx   # contraseña de aplicación
    export CYBER4_ALERT_TO=destino@dominio.com
"""
import os
import smtplib
try:
    import config as CFG
except Exception:
    CFG = None
import ssl
from email.message import EmailMessage
from datetime import datetime

LOG = "alertas.log"
_enviadas = set()   # evita reenviar la misma alerta por IP


def _cfg(nombre_env, nombre_cfg, default=""):
    """Prioridad: variable de entorno > config.py > default."""
    v = os.environ.get(nombre_env)
    if v:
        return v
    if CFG is not None:
        return getattr(CFG, nombre_cfg, default) or default
    return default


def _configurado():
    return all(_cfg(e, c) for e, c in [
        ("CYBER4_SMTP_HOST", "SMTP_HOST"), ("CYBER4_SMTP_USER", "SMTP_USER"),
        ("CYBER4_SMTP_PASS", "SMTP_PASS"), ("CYBER4_ALERT_TO", "ALERT_TO")])


def _registrar(asunto, cuerpo):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {asunto}\n{cuerpo}\n{'-'*50}\n")


def enviar_alerta(incidente):
    """Envía (o registra) una alerta por un incidente crítico. Devuelve el estado."""
    ip = incidente["ip"]
    clave = f"{ip}:{incidente.get('severidad')}"
    if clave in _enviadas:
        return {"estado": "duplicada", "ip": ip}
    _enviadas.add(clave)

    asunto = f"🚨 Cyber4 ALERTA CRÍTICA · {ip}"
    cuerpo = (f"Se detectó un incidente CRÍTICO.\n\n"
              f"IP de origen : {ip}\n"
              f"Severidad    : {incidente.get('severidad')}\n"
              f"Eventos      : {incidente.get('eventos')}\n"
              f"Tipos        : {', '.join(incidente.get('tipos', []))}\n"
              f"MITRE        : {incidente.get('mitre')}\n"
              f"Hora         : {datetime.now():%Y-%m-%d %H:%M:%S}\n\n"
              f"Acción sugerida: bloquear la IP en el firewall de inmediato.\n")

    _registrar(asunto, cuerpo)

    if not _configurado():
        return {"estado": "registrada (SMTP no configurado)", "ip": ip}

    try:
        msg = EmailMessage()
        msg["Subject"] = asunto
        msg["From"] = _cfg("CYBER4_SMTP_USER", "SMTP_USER")
        msg["To"] = _cfg("CYBER4_ALERT_TO", "ALERT_TO")
        msg.set_content(cuerpo)
        host = _cfg("CYBER4_SMTP_HOST", "SMTP_HOST")
        port = int(_cfg("CYBER4_SMTP_PORT", "SMTP_PORT", "587"))
        with smtplib.SMTP(host, port, timeout=10) as s:
            s.starttls(context=ssl.create_default_context())
            s.login(_cfg("CYBER4_SMTP_USER", "SMTP_USER"), _cfg("CYBER4_SMTP_PASS", "SMTP_PASS"))
            s.send_message(msg)
        return {"estado": "enviada por correo", "ip": ip}
    except Exception as e:
        return {"estado": f"error SMTP: {e}", "ip": ip}
