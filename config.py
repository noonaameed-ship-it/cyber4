# -*- coding: utf-8 -*-
"""
Cyber4 · configuración central
==============================
Aquí se configura TODO en un solo lugar. Edita los valores y guarda.
(Las variables de entorno, si existen, tienen prioridad sobre esto.)
"""

# ───────────────────────── ALERTAS POR CORREO (SMTP) ─────────────────────────
# A dónde llegan las alertas de incidentes críticos:
ALERT_TO = "patrick.suazo.f@uni.pe"

# Cuenta DESDE la que se envían (la pones tú). Dos ejemplos típicos:
#
#  • Gmail (necesitas una "contraseña de aplicación", no tu clave normal):
#       SMTP_HOST = "smtp.gmail.com"; SMTP_PORT = 587
#       SMTP_USER = "tucorreo@gmail.com"
#       SMTP_PASS = "xxxx xxxx xxxx xxxx"   # contraseña de aplicación de Google
#
#  • Correo institucional UNI (si usa Microsoft 365 / Outlook):
#       SMTP_HOST = "smtp.office365.com"; SMTP_PORT = 587
#       SMTP_USER = "patrick.suazo.f@uni.pe"
#       SMTP_PASS = "tu-contraseña"
#
# Déjalos vacíos para que las alertas solo se registren en alertas.log
# (sin enviar correo) hasta que quieras activar el envío.
SMTP_HOST = ""
SMTP_PORT = 587
SMTP_USER = ""
SMTP_PASS = ""

# ───────────────────────── INGESTA DE LOGS ─────────────────────────
# Cómo llegan los logs de tus servidores a Cyber4:
#   "demo"  → tráfico simulado en vivo (por defecto, para la demostración)
#   "api"   → los servidores ENVÍAN sus logs por HTTP a POST /api/ingest
#             (ver agente.py: se instala en cada servidor y empuja sus logs)
INGESTA = "demo"
