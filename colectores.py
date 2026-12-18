"""Capa de colectores: fuentes intercambiables para el motor IPsec.

El motor de detección (motor_ipsec) no cambia; solo cambia de dónde llegan los
eventos y cómo se responde. Fuentes disponibles:

  • SSH     → mikrotik.py (pull por CLI, universal; ya existente)
  • Syslog  → receptor push en tiempo real (este módulo, solo stdlib)
  • API     → RouterOS REST v7 (estado estructurado + BLOQUEO real de IP)
  • SNMPv3  → salud del túnel y contadores (opcional, requiere pysnmp)

Diseño: todo es best-effort y degrada con elegancia (como nube.py). Ninguna
credencial se persiste aquí; se reciben por parámetro desde el formulario local.
"""
import base64
import json
import re
import socket
import ssl
import threading
import urllib.request
from collections import deque
from datetime import datetime


# ════════════════════════════ 1. SYSLOG (push) ════════════════════════════
class ReceptorSyslog:
    """Servidor UDP que recibe logs del RouterOS en tiempo real y los bufferiza.

    En el Mikrotik:
        /system logging action add name=cyber4 target=remote \
            remote=<ip-del-colector> remote-port=5514
        /system logging add topics=ipsec action=cyber4
    """

    def __init__(self, maxlen=5000):
        self.buffer = deque(maxlen=maxlen)
        self.recibidas = 0
        self.puerto = None
        self.activo = False
        self._sock = None
        self._hilo = None
        self.fuentes = {}          # IP de origen del syslog -> nº de datagramas (tus equipos)

    @staticmethod
    def _normalizar(datagrama: str) -> str:
        """Quita la cabecera BSD/RFC5424 y deja '<hh:mm:ss> <mensaje>'."""
        s = datagrama.strip()
        s = re.sub(r"^<\d+>", "", s)                      # prioridad <30>
        # Conserva el host (identifica al fabricante en Aruba/ESXi/Cisco…):
        # "Mon DD HH:MM:SS host resto"  ó  "2026-..T..Z host resto"
        hora, host = "", ""
        m = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+)?(\d{2}:\d{2}:\d{2})\s+(\S+)\s+", s)
        if m:
            hora, host = m.group(2), m.group(3)
            s = s[m.end():]
        else:
            m2 = re.match(r"^\S*T(\d{2}:\d{2}:\d{2})\S*\s+(\S+)\s+", s)
            if m2:
                hora, host = m2.group(1), m2.group(2)
                s = s[m2.end():]
        if not hora:
            hora = datetime.now().strftime("%H:%M:%S")
        return f"{hora} {host} {s}".strip()

    # Ruido rutinario que NO es ataque (debug del túnel sano); se ignora.
    _RUIDO = re.compile(r"ipsec,debug|,debug,packet|adding payload|"
                        r"processing payload|outgoing plain packet|"
                        r"received packet|KA ", re.I)

    # Tráfico normal de FortiGate (action=accept/start/close…) que inunda el buffer
    # cuando se activa el logging de tráfico. Lo ignoramos: conservamos SOLO lo
    # denegado (escaneos/ataques) y todos los eventos (login, VPN, sistema).
    _FGT_TRAFICO = re.compile(r'type="?traffic"?', re.I)
    _FGT_DENEGADO = re.compile(r'action="?(deny|block|drop|blocked)"?', re.I)

    def _aceptar(self, linea):
        if self._RUIDO.search(linea):
            return False
        if self._FGT_TRAFICO.search(linea) and not self._FGT_DENEGADO.search(linea):
            return False   # tráfico normal (accept): ruido, no ataque
        return True

    def _loop(self):
        while self.activo:
            try:
                data, addr = self._sock.recvfrom(8192)
            except socket.timeout:
                continue            # sin datos en 1s: seguir escuchando (no cerrar)
            except OSError:
                break               # socket cerrado de verdad (detener)
            src = addr[0] if addr else "?"
            for raw in data.decode("utf-8", "ignore").splitlines():
                if raw.strip() and self._aceptar(raw):
                    self.buffer.append(self._normalizar(raw))
                    self.recibidas += 1
                    self.fuentes[src] = self.fuentes.get(src, 0) + 1

    def iniciar(self, puerto=5514):
        if self.activo:
            return {"activo": True, "puerto": self.puerto, "ya": True}
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", int(puerto)))
        s.settimeout(1.0)
        self._sock = s
        self.puerto = int(puerto)
        self.activo = True
        self._hilo = threading.Thread(target=self._loop, daemon=True)
        self._hilo.start()
        return {"activo": True, "puerto": self.puerto}

    def detener(self):
        self.activo = False
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass
        self._sock = None
        return {"activo": False}

    def estado(self):
        return {"activo": self.activo, "puerto": self.puerto,
                "recibidas": self.recibidas, "en_buffer": len(self.buffer)}

    def lineas(self):
        return list(self.buffer)

    def inyectar(self, lineas):
        """Mete líneas directamente al buffer (prueba sin red/firewall)."""
        for raw in lineas:
            if raw and raw.strip() and self._aceptar(raw):
                self.buffer.append(self._normalizar(raw))
                self.recibidas += 1
        return len(lineas)

    def limpiar(self):
        """Vacía el buffer y reinicia el contador (para resetear entre demos)."""
        self.buffer.clear()
        self.recibidas = 0
        self.fuentes = {}
        return {"ok": True}

    def analizar(self, servidor="syslog", vendor="auto"):
        import vendors
        lns = self.lineas()
        eventos, stats, incidentes, vend = vendors.analizar(lns, servidor=servidor,
                                                            vendor=vendor)
        # desglose por fabricante (para ver todas las fuentes a la vez)
        por_vendor = {}
        for e in eventos:
            v = e.get("vendor", "desconocido")
            por_vendor[v] = por_vendor.get(v, 0) + 1
        return {"contexto": {"identidad": servidor, "peers_activos": [],
                             "fuente": "syslog", "vendor": vend,
                             "vendores": por_vendor, "fuentes_ip": dict(self.fuentes),
                             "recibidas": self.recibidas},
                "stats": stats, "eventos": eventos,
                "incidentes": incidentes, "lineas": lns}


# instancia única para toda la app
SYSLOG = ReceptorSyslog()


# ════════════════════════════ 2. RouterOS REST API (v7) ════════════════════════════
class ErrorAPI(Exception):
    pass


def _rest(host, usuario, password, ruta, metodo="GET", cuerpo=None,
          puerto=443, tls=True, timeout=10):
    """Llama a la REST API de RouterOS v7. Devuelve el JSON decodificado."""
    esquema = "https" if tls else "http"
    url = f"{esquema}://{host}:{puerto}/rest/{ruta.lstrip('/')}"
    datos = json.dumps(cuerpo).encode() if cuerpo is not None else None
    req = urllib.request.Request(url, data=datos, method=metodo)
    cred = base64.b64encode(f"{usuario}:{password}".encode()).decode()
    req.add_header("Authorization", "Basic " + cred)
    req.add_header("Content-Type", "application/json")
    # RouterOS suele usar certificado autofirmado
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=ctx if tls else None) as r:
            cuerpo_resp = r.read().decode("utf-8", "ignore")
            return json.loads(cuerpo_resp) if cuerpo_resp.strip() else {}
    except urllib.error.HTTPError as e:
        raise ErrorAPI(f"HTTP {e.code}: {e.reason}")
    except Exception as e:                                   # noqa: BLE001
        raise ErrorAPI(str(e)[:160])


def api_estado(host, usuario, password, puerto=443, tls=True):
    """Estado estructurado del router por REST: identidad, peers IPsec, logs."""
    ident = _rest(host, usuario, password, "system/identity", puerto=puerto, tls=tls)
    peers = _rest(host, usuario, password, "ip/ipsec/active-peers",
                  puerto=puerto, tls=tls)
    try:
        logs = _rest(host, usuario, password, "log", puerto=puerto, tls=tls)
    except ErrorAPI:
        logs = []
    nombre = ident.get("name") if isinstance(ident, dict) else None
    lineas = []
    for e in (logs or []):
        t = e.get("time", "")
        topics = e.get("topics", "")
        msg = e.get("message", "")
        if "ipsec" in (topics + msg).lower():
            lineas.append(f"{t} {topics} {msg}".strip())
    return {"identidad": nombre or host, "peers": peers or [], "lineas": lineas}


def fortigate_monitor(host, token, puerto=443):
    """Pull por API al FortiGate (FortiOS REST v2): estado de túneles IPsec +
    eventos VPN. Útil cuando alcanzas el FGT (p. ej. por VPN) y él no te alcanza
    a ti. Requiere un token de API REST creado en el FortiGate.

    Devuelve (lineas, contexto) listo para el motor multivendor.
    """
    base = f"https://{host}:{puerto}/api/v2"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def get(path):
        # FortiOS: el token va como ?access_token= (más compatible que el header)
        sep = "&" if "?" in path else "?"
        url = base + path + sep + "access_token=" + token
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token,
                                                   "User-Agent": "Cyber4-SOC"})
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))

    # 1) estado de túneles IPsec (fiable en todas las versiones)
    tuneles = []
    try:
        d = get("/monitor/vpn/ipsec")
        for t in d.get("results", []):
            p1 = (t.get("proxyid") or [{}])[0]
            up = str(p1.get("status", t.get("status", ""))).lower() in ("up", "1", "true")
            tuneles.append({"nombre": t.get("name", "?"), "peer": t.get("rgwy", ""),
                            "arriba": up,
                            "rx": t.get("incoming_bytes", 0),
                            "tx": t.get("outgoing_bytes", 0)})
    except Exception as e:  # noqa: BLE001
        tuneles_err = str(e)[:140]
    else:
        tuneles_err = None

    # 2) eventos desde el log (best-effort; distintas fuentes según el equipo).
    #    Traemos VPN (túneles/IKE), system (login de admin) y user (SSL-VPN / auth):
    #    así se ven también los intentos de fuerza bruta contra el propio FortiGate.
    campos = ("date", "time", "logid", "type", "subtype", "level", "action",
              "status", "result", "reason", "remip", "srcip", "dstip",
              "logdesc", "msg", "user", "ui", "method")
    # Cada subtipo se busca donde EXISTA: VPN suele estar en memoria, pero el
    # login de admin (system) y SSL-VPN (user) muchas veces están solo en disco.
    # Por eso probamos memory→disk→fortianalyzer POR CADA subtipo, no una sola vez.
    lineas = []
    fuentes_usadas = set()
    for sub in ("vpn", "system", "user"):
        for fuente in ("memory", "disk", "fortianalyzer"):
            try:
                d = get(f"/log/{fuente}/event/{sub}?rows=200")
            except Exception:
                continue
            filas = d.get("results", []) or []
            if not filas:
                continue
            for row in filas:
                kv = " ".join(f'{k}="{v}"' for k, v in row.items() if k in campos)
                if kv:
                    lineas.append(kv)
            fuentes_usadas.add(f"{sub}:{fuente}")
            break  # este subtipo ya se encontró; pasa al siguiente
    fuente_ok = ",".join(sorted(fuentes_usadas)) or None

    ident = f"FortiGate {host}"
    return lineas, {"identidad": ident, "peers_activos": [], "tuneles": tuneles,
                    "tuneles_error": tuneles_err, "fuentes_log": fuente_ok,
                    "n_lineas": len(lineas)}


def api_bloquear(host, usuario, password, ip, lista="cyber4-bloqueo",
                 puerto=443, tls=True, comentario="bloqueado por Cyber4 SOC"):
    """Respuesta real: añade la IP a una address-list del firewall por API."""
    cuerpo = {"list": lista, "address": ip, "comment": comentario}
    _rest(host, usuario, password, "ip/firewall/address-list",
          metodo="PUT", cuerpo=cuerpo, puerto=puerto, tls=tls)
    return {"ok": True, "ip": ip, "lista": lista, "via": "RouterOS REST API"}


# ════════════════════════════ 3. SNMPv3 (salud, opcional) ════════════════════════════
def snmp_disponible():
    try:
        import pysnmp  # noqa: F401
        return True
    except Exception:
        return False


def snmp_salud(host, usuario, auth_pass, priv_pass, puerto=161,
               auth="SHA", priv="AES"):
    """Lee contadores básicos por SNMPv3 (authPriv). Requiere pysnmp."""
    if not snmp_disponible():
        return {"disponible": False,
                "motivo": "pysnmp no instalado (pip install pysnmp)"}
    try:
        from pysnmp.hlapi import (getCmd, SnmpEngine, UsmUserData, UdpTransportTarget,
                                  ContextData, ObjectType, ObjectIdentity,
                                  usmHMACSHAAuthProtocol, usmAesCfb128Protocol)
        user = UsmUserData(usuario, auth_pass, priv_pass,
                           authProtocol=usmHMACSHAAuthProtocol,
                           privProtocol=usmAesCfb128Protocol)
        oids = {"sysName": "1.3.6.1.2.1.1.5.0", "sysUpTime": "1.3.6.1.2.1.1.3.0"}
        out = {}
        for nombre, oid in oids.items():
            it = getCmd(SnmpEngine(), user,
                        UdpTransportTarget((host, int(puerto)), timeout=4, retries=1),
                        ContextData(), ObjectType(ObjectIdentity(oid)))
            errI, errS, errX, binds = next(it)
            if errI or errS:
                return {"disponible": True, "ok": False,
                        "motivo": str(errI or errS)}
            for k, v in binds:
                out[nombre] = str(v)
        return {"disponible": True, "ok": True, **out}
    except Exception as e:                                   # noqa: BLE001
        return {"disponible": True, "ok": False, "motivo": str(e)[:160]}
