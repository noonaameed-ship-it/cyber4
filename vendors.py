"""Normalizadores multi-vendor: traducen el log de cada fabricante a un
evento canónico común que el motor de Cyber4 ya sabe correlacionar.

Evento canónico (mismo esquema que motor_ipsec):
    {tiempo, topics, ip, puerto, mensaje, categoria, evidencia, vendor}

Categorías canónicas (se mapean a MITRE en motor_ipsec.correlacionar):
    exploit_malformado (T1190) · auth_fallida (T1110) · peer_no_autorizado (T1133)
    negociacion_fallida (T1499) · escaneo_vpn (T1046)

Añadir un fabricante = escribir un parser aquí. El motor no cambia.
Fuente recomendada para todos: Syslog push (no requiere crear usuarios).
"""
import re

_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_PORT_BR = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}\[(\d+)\]")
_HORA = re.compile(r"(\d{2}:\d{2}:\d{2})")


def _ev(tiempo, ip, puerto, categoria, mensaje, vendor, evidencia="", topics=""):
    return {"tiempo": tiempo, "topics": topics or ("ipsec,error" if categoria != "informativo" else "ipsec"),
            "ip": ip or "", "puerto": puerto or "", "mensaje": mensaje,
            "categoria": categoria, "evidencia": evidencia, "vendor": vendor}


# ───────────────────────── detección de fabricante ─────────────────────────
def detectar_vendor(lineas):
    muestra = "\n".join(lineas[:40]).lower()
    if re.search(r"\bdevname=|\blogid=|type=\"?event\"?|subtype=\"?vpn\"?", muestra):
        return "fortigate"
    if "filterlog" in muestra or "pf:" in muestra:
        return "pfsense"
    if ",threat," in muestra or ",traffic," in muestra or "pan-os" in muestra or "paloalto" in muestra:
        return "paloalto"
    if re.search(r"eventid[=: ]?4\d{3}|microsoft-windows-security|an account failed to log on", muestra):
        return "windows"
    if "%asa-" in muestra or "%crypto" in muestra or "%ike" in muestra or re.search(r"%\w+-\d-", muestra):
        return "cisco"
    if "charon" in muestra or "strongswan" in muestra or "racoon" in muestra:
        return "strongswan"
    if "aruba" in muestra or "arubaos" in muestra or re.search(r"\bcx\b.*port|port-security|portaccess", muestra):
        return "aruba"
    if re.search(r"\bipsec[, ]|/log|mikrotik|routeros", muestra):
        return "mikrotik"
    if "vmkernel" in muestra or "hostd" in muestra or "esxi" in muestra:
        return "esxi"
    return "generico"


# ───────────────────────── FortiGate (FortiOS) ─────────────────────────
def _kv(linea):
    d = {}
    for m in re.finditer(r'(\w+)=(?:"([^"]*)"|(\S+))', linea):
        d[m.group(1).lower()] = (m.group(2) if m.group(2) is not None else m.group(3))
    return d


def _fortigate(linea):
    d = _kv(linea)
    if not d:
        return None
    msg = (d.get("msg", "") + " " + d.get("logdesc", "")).strip()
    low = (msg + " " + d.get("action", "") + " " + d.get("subtype", "")).lower()
    ip = d.get("remip") or d.get("srcip") or d.get("dstip") or ""
    puerto = d.get("remport") or ("500" if "vpn" in low or "ipsec" in low else "")
    hora = d.get("time", "") or ""
    status = d.get("status", "").lower()
    accion = d.get("action", "").lower()
    es_vpn = ("vpn" in d.get("subtype", "").lower() or "ipsec" in low or "ike" in low)

    cat = "informativo"
    if es_vpn:
        if re.search(r"malform|invalid payload|parse|notify.*invalid", low):
            cat = "exploit_malformado"
        elif re.search(r"psk|pre-?shared|authentication|peer.?auth|xauth|"
                       r"ssl.?vpn login|ssl-login|login fail|user failed", low) and \
                re.search(r"fail|error|mismatch|invalid|denied|permission", low + status):
            cat = "auth_fallida"
        elif re.search(r"unknown gateway|invalid peer|no matching gateway|peer.*not", low):
            cat = "peer_no_autorizado"
        elif re.search(r"no proposal|proposal|phase.?1|phase.?2|negotiat|no sa|dpd", low) and \
                re.search(r"fail|error|down|timeout|failure", low + status):
            cat = "negociacion_fallida"
        elif status in ("failure", "error") or re.search(r"fail|error", low):
            cat = "negociacion_fallida"
    # escaneo de puertos / anomalía de red  (T1046)
    if cat == "informativo" and \
            (re.search(r"port.?scan|scan detected|tcp_port_scan|port sweep|anomaly", low)
             or "anomaly" in d.get("subtype", "").lower()
             or "scan" in d.get("attack", "").lower()):
        cat = "escaneo_vpn"
        puerto = d.get("dstport", "") or puerto
    # intentos de login (admin / SSL-VPN) por fuerza bruta.
    # Capturamos el fallo por acción, por estado o por el propio logdesc,
    # sin marcar los login NORMALes ("Authentication logon", status=logon/success).
    if cat == "informativo":
        exito = re.search(r"logon|success|logout", status)
        fallo = re.search(r"fail|denied|incorrect|invalid|lock", status + low)
        pinta_login = (accion in ("login", "auth") or
                       re.search(r"login fail|admin login|authentication fail|"
                                 r"ssl.?vpn login|login failed|failed to log", low))
        if pinta_login and fallo and not exito:
            cat = "auth_fallida"
            puerto = puerto or "22"
    # tráfico BLOQUEADO contra el propio firewall (local-in = sondeo/escaneo real)  (T1046)
    if cat == "informativo" and "traffic" in d.get("type", "").lower():
        subt = d.get("subtype", "").lower()
        if accion in ("deny", "block", "drop", "blocked") and "local" in subt:
            cat = "escaneo_vpn"
            puerto = d.get("dstport", "") or puerto
    if cat == "informativo":
        return None
    return _ev(hora, ip, puerto, cat, msg or linea.strip(), "fortigate")


# ───────────────────────── Cisco ASA / IOS ─────────────────────────
def _cisco(linea):
    low = linea.lower()
    if "ipsec" not in low and "ike" not in low and "crypto" not in low and "isakmp" not in low:
        return None
    ip = (_IP.search(linea) or [None, ""])[1] if _IP.search(linea) else ""
    ip = _IP.search(linea).group(1) if _IP.search(linea) else ""
    hora = (_HORA.search(linea).group(1) if _HORA.search(linea) else "")
    cat = "informativo"
    if re.search(r"malform|invalid|unexpected", low):
        cat = "exploit_malformado"
    elif re.search(r"auth.*fail|pre-shared|psk|phase 1.*fail|retransmit|no proposal|proposal", low):
        cat = "negociacion_fallida" if "proposal" in low or "phase 1" in low else "auth_fallida"
    elif re.search(r"fail|drop|deny", low):
        cat = "negociacion_fallida"
    if cat == "informativo":
        return None
    return _ev(hora, ip, "500", cat, linea.strip(), "cisco")


# ───────────────────────── strongSwan / Linux (charon) ─────────────────────────
def _strongswan(linea):
    low = linea.lower()
    if "ike" not in low and "ipsec" not in low and "charon" not in low:
        return None
    ip = _IP.search(linea).group(1) if _IP.search(linea) else ""
    puerto = _PORT_BR.search(linea).group(1) if _PORT_BR.search(linea) else "500"
    hora = (_HORA.search(linea).group(1) if _HORA.search(linea) else "")
    cat = "informativo"
    if re.search(r"malformed|parsing|invalid", low):
        cat = "exploit_malformado"
    elif re.search(r"auth.*fail|authentication failed|no shared key|peer not", low):
        cat = "auth_fallida"
    elif re.search(r"no matching proposal|no proposal|no acceptable", low):
        cat = "negociacion_fallida"
    elif re.search(r"retransmit|timeout|giving up", low):
        cat = "negociacion_fallida"
    if cat == "informativo":
        return None
    return _ev(hora, ip, puerto, cat, linea.strip(), "strongswan")


# ───────────────────────── Aruba CX / ESXi / genérico (auth, SSH) ─────────────────────────
def _generico(linea):
    low = linea.lower()
    ip = _IP.search(linea).group(1) if _IP.search(linea) else ""
    hora = (_HORA.search(linea).group(1) if _HORA.search(linea) else "")
    cat = "informativo"
    if re.search(r"failed password|authentication fail|invalid user|login incorrect|"
                 r"login failure|login failed|access denied|auth.*fail|failed login|"
                 r"sec_login|login_failed|ssh2?_.*fail|%ssh.*fail|aaa.*fail|"
                 r"user .* from .* via (ssh|telnet|winbox|ftp)|bad password", low):
        cat = "auth_fallida"
        if re.search(r"via (ssh)", low):
            puerto = "22"
    elif re.search(r"port-security|mac.*violation|portaccess.*deny|lockout|"
                   r"possible break-?in|too many authentication|dropped|denied", low):
        cat = "escaneo_vpn"
    elif re.search(r"ipsec|ike|phase.?1|phase.?2", low) and re.search(r"fail|error|deny", low):
        cat = "negociacion_fallida"
    if cat == "informativo":
        return None
    puerto = "22" if cat == "auth_fallida" else ""
    return _ev(hora, ip, puerto, cat, linea.strip(), "generico")


# ───────────────────────── Palo Alto (PAN-OS) ─────────────────────────
def _paloalto(linea):
    low = linea.lower()
    ip = _IP.search(linea).group(1) if _IP.search(linea) else ""
    hora = (_HORA.search(linea).group(1) if _HORA.search(linea) else "")
    cat = "informativo"
    if ",threat," in low or "vulnerability" in low or "spyware" in low:
        cat = "exploit_malformado"
    elif re.search(r"brute|auth.*fail|login", low):
        cat = "auth_fallida"
    elif ("deny" in low or "drop" in low) and ("scan" in low or "recon" in low):
        cat = "escaneo_vpn"
    elif "deny" in low or "drop" in low:
        cat = "negociacion_fallida"
    if cat == "informativo":
        return None
    return _ev(hora, ip, "", cat, linea.strip()[:200], "paloalto")


# ───────────────────────── pfSense (filterlog) ─────────────────────────
def _pfsense(linea):
    low = linea.lower()
    if "filterlog" not in low and "block" not in low:
        return None
    ips = _IP.findall(linea)
    ip = ips[0] if ips else ""
    hora = (_HORA.search(linea).group(1) if _HORA.search(linea) else "")
    cat = "escaneo_vpn" if "block" in low else "informativo"
    if cat == "informativo":
        return None
    return _ev(hora, ip, "", cat, linea.strip()[:200], "pfsense")


# ───────────────────────── Windows (Security event log) ─────────────────────────
def _windows(linea):
    low = linea.lower()
    ip = _IP.search(linea).group(1) if _IP.search(linea) else ""
    hora = (_HORA.search(linea).group(1) if _HORA.search(linea) else "")
    cat = "informativo"
    if "4625" in linea or "failed to log on" in low or "logon failure" in low:
        cat = "auth_fallida"
    elif "4740" in linea or "account was locked" in low:
        cat = "auth_fallida"
    if cat == "informativo":
        return None
    return _ev(hora, ip, "3389", cat, linea.strip()[:200], "windows")


_PARSERS = {"fortigate": _fortigate, "cisco": _cisco, "strongswan": _strongswan,
            "paloalto": _paloalto, "pfsense": _pfsense, "windows": _windows,
            "aruba": _generico, "esxi": _generico, "generico": _generico}


def _mikrotik(lineas):
    import motor_ipsec
    ipsec_lns = [l for l in lineas if "ipsec" in l.lower()]
    otras = [l for l in lineas if "ipsec" not in l.lower()]
    eventos = []
    if ipsec_lns:
        ev, _ = motor_ipsec.ingesta(ipsec_lns)
        eventos.extend(motor_ipsec.detectar(ev))
    for l in otras:                      # login failures, port-scan, etc. (no-IPsec)
        e = _generico(l)
        if e:
            eventos.append(e)
    for e in eventos:
        e["vendor"] = "mikrotik"
    return eventos


def normalizar(lineas, vendor="auto"):
    """Devuelve (eventos_canonicos, vendor_detectado).

    En modo 'auto' detecta el fabricante LÍNEA POR LÍNEA, así varios equipos
    (FortiGate + Aruba + ESXi + Mikrotik) pueden mandar a la vez y se
    reconocen todos juntos — multivendor real.
    """
    if isinstance(lineas, str):
        lineas = lineas.splitlines()
    lineas = [l for l in lineas if l and l.strip()]
    if vendor != "auto":
        if vendor == "mikrotik":
            return _mikrotik(lineas), vendor
        parser = _PARSERS.get(vendor, _generico)
        return [e for e in (parser(l) for l in lineas) if e], vendor
    # auto: por línea
    eventos, mikro = [], []
    for ln in lineas:
        v = detectar_vendor([ln])
        if v == "mikrotik":
            mikro.append(ln)
            continue
        e = _PARSERS.get(v, _generico)(ln)
        if e is None and v != "generico":
            e = _generico(ln)         # 2ª pasada: ataques generales (login fallido, escaneo)
        if e:
            e["vendor"] = v           # etiqueta el fabricante real (aruba/esxi/cisco…)
            eventos.append(e)
    if mikro:
        eventos.extend(_mikrotik(mikro))
    return eventos, "auto (multi)"


def analizar(lineas, servidor="dispositivo", vendor="auto"):
    """Flujo multi-vendor: normaliza y correlaciona con el motor existente."""
    import motor_ipsec
    eventos, vend = normalizar(lineas, vendor)
    incidentes = motor_ipsec.correlacionar(eventos, servidor)
    procesados = len(eventos)
    stats = {"procesados": procesados,
             "eventos_ataque": sum(1 for e in eventos if e["categoria"] != "informativo"),
             "incidentes": len(incidentes),
             "criticos": sum(1 for i in incidentes if i["severidad"] == "Crítica"),
             "vendor": vend}
    return eventos, stats, incidentes, vend
