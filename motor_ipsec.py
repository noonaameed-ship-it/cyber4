# -*- coding: utf-8 -*-
"""
Cyber4 · motor de detección IPsec / VPN
=======================================
Analiza los logs de IPsec de un router Mikrotik (RouterOS) y detecta
intrusiones sobre el túnel VPN: fuerza bruta al IKE, escaneo a los puertos
VPN, peers no autorizados, paquetes malformados y floods.

Misma filosofía que el motor web (motor.py): detección DETERMINISTA y
explicable. Cada hallazgo dice qué regla lo activó y qué debería revisar un
analista. No se afirma que haya compromiso: son indicios para revisión.

Entrada: líneas de `/log print` de RouterOS (texto) o dicts del API.
Salida: lista de eventos clasificados + incidentes correlacionados por IP.
"""
import re
from collections import defaultdict

# ───────────────────────── PATRÓN DE LÍNEA ─────────────────────────
# RouterOS `/log print` imprime:  TIEMPO  TOPICS  MENSAJE
# Ej:  dec/12 18:30:02 ipsec,error 203.0.113.9 phase1 negotiation failed ...
# El tiempo y el formato varían por versión, así que el parser es tolerante.
_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_TOPICS = re.compile(r"\b(ipsec[a-z0-9,_\-]*)", re.I)
# tiempo al inicio: "dec/12 18:30:02", "dec/12/2026 18:30:02",
# "2026-12-12 18:30:02" o solo "18:30:02"
_TIEMPO = re.compile(
    r"^\s*("
    r"[a-z]{3}/\d{1,2}(?:/\d{4})?\s+\d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{2}:\d{2}:\d{2}"
    r")\s+", re.I)


# ───────────────────────── FIRMAS DE INTRUSIÓN ─────────────────────────
# (nombre, patrón sobre el mensaje, técnica MITRE, nota honesta)
# El ORDEN importa: lo más específico primero.
FIRMAS = [
    ("exploit_malformado",
     re.compile(r"(payload malformed|invalid payload|malformed message|"
                r"parsing packet failed|failed to pre-process|"
                r"invalid hash|invalid cookie|invalid exchange|"
                r"invalid (next )?payload|packet shorter)", re.I),
     "T1190", "Paquete IKE malformado o inválido: posible intento de explotación/fuzzing."),

    ("auth_fallida",
     re.compile(r"(authentication failed|auth(?:entication)? fail|"
                r"pre-?shared key|psk mismatch|hash payload mismatch|"
                r"invalid_id_information|invalid id|no matching|"
                r"peer.*not matched|AUTHENTICATION_FAILED|"
                r"failed to get sainfo|no suitable proposal)", re.I),
     "T1110", "Autenticación IKE fallida: credencial/PSK incorrecta; repetición = fuerza bruta."),

    ("peer_no_autorizado",
     re.compile(r"(could not find (?:configuration|policy)|"
                r"no (?:config|configuration|peer|policy) (?:found|for)|"
                r"unknown (?:peer|identity)|respond new phase|"
                r"no proposal chosen|NO_PROPOSAL_CHOSEN|"
                r"initial-?contact|unrecognized)", re.I),
     "T1133", "Intento de negociar túnel desde un peer no configurado (acceso remoto no autorizado)."),

    ("negociacion_fallida",
     re.compile(r"(phase\s?1 negotiation failed|phase\s?2 negotiation failed|"
                r"negotiation failed|time ?up|timeout|give up|retransmit|"
                r"dropping|KA (?:remove|not received)|dead peer)", re.I),
     "T1499", "Negociación IPsec fallida o caída repetida: posible DoS, MITM o escaneo."),
]

# Herramientas / agentes sospechosos vistos en mensajes (si aparecen)
HERRAMIENTAS = re.compile(r"(ike-scan|nmap|masscan|zmap|hping)", re.I)

# Puertos de la VPN (para explicar el escaneo)
PUERTOS_VPN = {"500", "4500", "1701", "1723"}

# ───────────────────────── MITRE ATT&CK ─────────────────────────
MITRE_DESC = {
    "T1110": ("Fuerza bruta (Acceso a credenciales)",
              "El atacante prueba muchas claves o secretos (PSK) para adivinar las "
              "credenciales válidas del túnel VPN e iniciar sesión."),
    "T1133": ("Servicios remotos externos (Acceso inicial)",
              "Intenta usar el acceso remoto (VPN/IPsec) expuesto a internet para "
              "entrar a la red, probando levantar un túnel sin estar autorizado."),
    "T1046": ("Descubrimiento de servicios de red (Reconocimiento)",
              "Sondea los puertos de la VPN (UDP 500/4500) para descubrir si hay un "
              "servicio IPsec expuesto antes de atacarlo."),
    "T1190": ("Explotar aplicación/servicio público (Acceso inicial)",
              "Envía paquetes IKE malformados o inválidos para provocar fallos o "
              "aprovechar una vulnerabilidad del servicio VPN."),
    "T1499": ("Denegación de servicio de endpoint (Impacto)",
              "Satura el servicio IPsec con negociaciones o retransmisiones para "
              "degradarlo o tumbar el túnel; también puede indicar interferencia/MITM."),
}

# Técnica MITRE asociada a cada tipo de evento
MITRE = {
    "exploit_malformado": "T1190",
    "auth_fallida": "T1110",
    "peer_no_autorizado": "T1133",
    "negociacion_fallida": "T1499",
    "escaneo_vpn": "T1046",
}

# ───────────────────────── RECOMENDACIONES ─────────────────────────
RECOMENDACIONES = {
    "auth_fallida": [
        "Restringir en el firewall quién puede llegar a UDP 500/4500: permitir solo las IPs de tus peers conocidos y descartar el resto.",
        "Usar certificados (o PSK largos y aleatorios) y preferir IKEv2 sobre IKEv1 aggressive mode.",
        "Crear una address-list dinámica que bloquee automáticamente a la IP tras N intentos fallidos (equivalente a fail2ban en RouterOS).",
    ],
    "peer_no_autorizado": [
        "Definir explícitamente los peers permitidos y descartar cualquier negociación desde IPs no listadas.",
        "Limitar el servicio IPsec a las interfaces/redes que realmente lo necesitan.",
        "Revisar si la IP de origen corresponde a algún socio/oficina legítima antes de bloquear.",
    ],
    "exploit_malformado": [
        "Actualizar el firmware de RouterOS a la última versión estable (los paquetes malformados suelen buscar bugs conocidos).",
        "Bloquear de inmediato la IP de origen en el firewall.",
        "Habilitar el registro detallado de IPsec y vigilar si los intentos escalan.",
    ],
    "negociacion_fallida": [
        "Verificar si es un peer legítimo con mala configuración (MTU, propuestas) antes de asumir ataque.",
        "Aplicar rate-limit a UDP 500/4500 para mitigar floods de negociación.",
        "Si las caídas son constantes desde una IP desconocida, bloquearla y vigilar un posible MITM/DoS.",
    ],
    "escaneo_vpn": [
        "Ocultar el servicio: permitir IKE solo desde las IPs de tus peers; a todo lo demás, descartar silenciosamente.",
        "Registrar y agregar a una address-list a quien toque los puertos VPN sin ser peer conocido.",
        "Considerar mover la VPN detrás de port-knocking o cambiar de IKEv1 a IKEv2.",
    ],
}


def recomendaciones_detalladas(tipos):
    pasos, vistos = [], set()
    for t in tipos:
        for p in RECOMENDACIONES.get(t, []):
            if p not in vistos:
                vistos.add(p); pasos.append(p)
    return pasos or ["Revisar manualmente la actividad IPsec de la IP."]


# ───────────────────────── 1. INGESTA / PARSEO ─────────────────────────
def _parsear_linea(linea):
    """Convierte una línea de `/log print` en un dict normalizado, o None."""
    if not linea or not linea.strip():
        return None
    original = linea.rstrip("\n")
    resto = original.strip()

    # quitar un índice inicial de /log print (ej "12  ") si viene
    resto = re.sub(r"^\d+\s+", "", resto)

    # tiempo
    tiempo = ""
    mt = _TIEMPO.search(resto)
    if mt:
        tiempo = mt.group(1)
        resto = resto[mt.end():]

    # topics (deben contener ipsec para interesarnos)
    topics = ""
    mtp = _TOPICS.search(resto)
    if mtp:
        topics = mtp.group(1)
    if "ipsec" not in (topics.lower() + resto.lower()):
        return None  # no es un evento de IPsec

    # IP (primera que aparezca en el mensaje)
    ip = ""
    mip = _IP.search(resto)
    if mip:
        ip = mip.group(1)

    # puerto si viene como IP[puerto]
    puerto = ""
    mp = re.search(r"\d{1,3}(?:\.\d{1,3}){3}\[(\d+)\]", resto)
    if mp:
        puerto = mp.group(1)

    return {"tiempo": tiempo, "topics": topics, "ip": ip,
            "puerto": puerto, "mensaje": resto, "raw": original}


def ingesta(lineas):
    """lineas: lista de str (o un str con saltos de línea). Devuelve eventos."""
    if isinstance(lineas, str):
        lineas = lineas.splitlines()
    eventos, descartadas = [], 0
    for ln in lineas:
        d = _parsear_linea(ln)
        if d is None:
            descartadas += 1
            continue
        eventos.append(d)
    return eventos, {"procesados": len(eventos), "descartados": descartadas}


# ───────────────────────── 2. DETECCIÓN ─────────────────────────
def detectar(eventos):
    """Clasifica cada evento IPsec (categoría + evidencia).

    Solo los mensajes de error/advertencia pueden ser ataques; los de
    'info' (túnel estableciéndose con normalidad) se dejan como informativos
    para no generar falsos positivos con los peers legítimos.
    """
    for e in eventos:
        cat, ev = "informativo", ""
        msg = e["mensaje"]
        topics = e["topics"].lower()
        es_error = ("error" in topics or "warn" in topics or "crit" in topics)
        # ¿herramienta de escaneo nombrada? (cuenta aunque sea info)
        if HERRAMIENTAS.search(msg):
            cat, ev = "escaneo_vpn", "Herramienta de escaneo VPN detectada en el mensaje."
        elif es_error:
            for nombre, patron, _tec, nota in FIRMAS:
                if patron.search(msg):
                    cat, ev = nombre, nota
                    break
        # toque a puerto VPN sin más contexto = posible escaneo
        if cat == "informativo" and e["puerto"] in PUERTOS_VPN and "error" in e["topics"].lower():
            cat, ev = "escaneo_vpn", "Error en puerto VPN; posible sondeo del servicio."
        e["categoria"] = cat
        e["evidencia"] = ev
    return eventos


# ───────────────────────── 3+4. CORRELACIÓN + RIESGO ─────────────────────────
def _severidad(n, tipos, rutas_puertos):
    if "exploit_malformado" in tipos or n >= 30:
        return "Crítica"
    if "auth_fallida" in tipos and n >= 10:
        return "Alta"
    if "peer_no_autorizado" in tipos or n >= 15:
        return "Alta"
    if n >= 5 or "escaneo_vpn" in tipos:
        return "Media"
    return "Baja"


def correlacionar(eventos, servidor="mikrotik"):
    """Agrupa los eventos sospechosos por IP en incidentes."""
    sosp = [e for e in eventos if e["categoria"] != "informativo"]
    por_ip = defaultdict(list)
    for e in sosp:
        por_ip[e["ip"] or "desconocida"].append(e)

    incidentes = []
    for ip, g in por_ip.items():
        tipos = sorted({e["categoria"] for e in g})
        # escaneo por volumen de intentos a puertos VPN
        if len([e for e in g if e["puerto"] in PUERTOS_VPN]) >= 8:
            tipos = sorted(set(tipos + ["escaneo_vpn"]))
        n = len(g)
        sev = _severidad(n, tipos, None)
        tecnicas = sorted({MITRE.get(t) for t in tipos if MITRE.get(t)})
        incidentes.append({
            "ip": ip,
            "eventos": n,
            "servidor": servidor,
            "tipos": tipos,
            "severidad": sev,
            "mitre": ", ".join(tecnicas),
            "tecnicas": tecnicas,
            "inicio": g[0]["tiempo"],
            "fin": g[-1]["tiempo"],
            "puertos": sorted({e["puerto"] for e in g if e["puerto"]}),
            "evidencia": [{"tiempo": e["tiempo"], "topics": e["topics"],
                           "mensaje": e["mensaje"], "categoria": e["categoria"]}
                          for e in g[:50]],
            "recomendacion": recomendaciones_detalladas(tipos),
            "confianza": "Alta" if n >= 15 else "Media" if n >= 5 else "Baja",
        })
    orden = {"Crítica": 0, "Alta": 1, "Media": 2, "Baja": 3}
    incidentes.sort(key=lambda i: (orden[i["severidad"]], -i["eventos"]))
    return incidentes


def analizar(lineas, servidor="mikrotik"):
    """Flujo completo: ingesta -> detección -> correlación."""
    eventos, stats = ingesta(lineas)
    eventos = detectar(eventos)
    incidentes = correlacionar(eventos, servidor)
    stats["eventos_ataque"] = sum(1 for e in eventos if e["categoria"] != "informativo")
    stats["incidentes"] = len(incidentes)
    stats["criticos"] = sum(1 for i in incidentes if i["severidad"] == "Crítica")
    return eventos, stats, incidentes


if __name__ == "__main__":
    import sys
    datos = open(sys.argv[1], encoding="utf-8", errors="ignore").read() \
        if len(sys.argv) > 1 else ""
    ev, st, inc = analizar(datos)
    print(f"Eventos IPsec: {st['procesados']} · ataques: {st['eventos_ataque']} · "
          f"incidentes: {st['incidentes']} ({st['criticos']} críticos)")
    for i in inc:
        print(f"  [{i['severidad']:8}] {i['ip']:16} {i['eventos']:3} ev · "
              f"{', '.join(i['tipos'])} · MITRE {i['mitre']}")
