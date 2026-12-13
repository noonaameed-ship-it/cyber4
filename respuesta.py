"""Capa de respuesta (SOAR) multivendor.

Idea de SOC: el playbook dice "bloquea esta IP"; cada fabricante tiene su
*connector* que lo ejecuta a su manera. La lógica es común, el *cómo* es por vendor.

Dos modos para CUALQUIER equipo:
  • comandos(ip, vendor)      -> comandos CLI listos para pegar (siempre disponible)
  • bloquear_api(...)         -> lo ejecuta por API cuando el equipo la expone
                                 (hoy: RouterOS y FortiGate)

Así Cyber4 nunca dice "solo RouterOS": si no hay API, genera los comandos del equipo.
"""
import base64
import json
import ssl
import urllib.request

LISTA = "cyber4-bloqueo"

# Fabricantes soportados por el catálogo de comandos
VENDORS = ["routeros", "fortigate", "cisco_asa", "cisco_ios", "aruba_cx",
           "paloalto", "pfsense", "linux"]

NOMBRE = {"routeros": "Mikrotik RouterOS", "fortigate": "FortiGate",
          "cisco_asa": "Cisco ASA", "cisco_ios": "Cisco IOS",
          "aruba_cx": "Aruba CX", "paloalto": "Palo Alto", "pfsense": "pfSense",
          "linux": "Linux (iptables)"}


# ───────────────────────── catálogo de comandos (cualquier vendor) ─────────────────────────
def comandos(ip, vendor, lista=LISTA):
    v = (vendor or "").lower()
    if v in ("mikrotik", "routeros"):
        return [
            f"/ip firewall address-list add list={lista} address={ip} comment=\"Cyber4 SOC\"",
            f"/ip firewall filter add chain=input src-address-list={lista} action=drop place-before=0",
        ]
    if v == "fortigate":
        return [
            "config firewall address",
            f'    edit "cyber4_{ip}"',
            f"        set subnet {ip}/32",
            "    next",
            "end",
            "config firewall addrgrp",
            f'    edit "{lista}"',
            f'        append member "cyber4_{ip}"',
            "    next",
            "end",
            f'# (usa el grupo "{lista}" en una policy de DENY entrante)',
        ]
    if v == "cisco_asa":
        return [f"shun {ip}",
                f"object-group network {lista}",
                f" network-object host {ip}"]
    if v == "cisco_ios":
        return [f"ip access-list extended {lista}",
                f" deny ip host {ip} any",
                " permit ip any any"]
    if v == "aruba_cx":
        return [f"access-list ip {lista}",
                f"    deny any {ip}/255.255.255.255 any",
                "    exit"]
    if v == "paloalto":
        return [f"set address cyber4_{ip} ip-netmask {ip}/32",
                f"set address-group {lista} static cyber4_{ip}",
                f"# aplica una security rule deny con origen {lista}"]
    if v == "pfsense":
        return [f"easyrule block wan {ip}",
                f"# o: pfctl -t {lista} -T add {ip}"]
    if v == "linux":
        return [f"iptables -A INPUT -s {ip} -j DROP",
                f"ip route add blackhole {ip}"]
    return [f"# Fabricante '{vendor}' no catalogado. Bloqueo genérico:",
            f"# Deniega el tráfico entrante desde {ip} en tu firewall."]


def catalogo(ip, lista=LISTA):
    """Comandos de bloqueo para TODOS los fabricantes soportados."""
    return {v: {"nombre": NOMBRE[v], "comandos": comandos(ip, v, lista)} for v in VENDORS}


# ───────────────────────── connectors por API (ejecución real) ─────────────────────────
def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def _routeros_block(host, usuario, password, ip, puerto=443, lista=LISTA):
    import colectores
    return colectores.api_bloquear(host, usuario, password, ip,
                                   lista=lista, puerto=puerto)


def _fortigate_block(host, token, ip, puerto=443, lista=LISTA):
    """FortiGate REST API: crea el address y lo añade al grupo de bloqueo.

    Requiere un token de API REST (admin de solo-lo-necesario) creado en el FGT:
      System > Administrators > Create New > REST API Admin.
    """
    base = f"https://{host}:{puerto}/api/v2/cmdb/firewall"
    hdr = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}

    def call(ruta, cuerpo, metodo="POST"):
        req = urllib.request.Request(base + ruta, data=json.dumps(cuerpo).encode(),
                                     headers=hdr, method=metodo)
        with urllib.request.urlopen(req, timeout=8, context=_ctx()) as r:
            return r.status

    nombre = f"cyber4_{ip}"
    # 1) address object (ignora error si ya existe)
    try:
        call("/address", {"name": nombre, "subnet": f"{ip} 255.255.255.255"})
    except urllib.error.HTTPError as e:
        if e.code not in (424, 500):  # ya existe u otro no fatal
            raise
    # 2) asegura el grupo y añade el miembro
    try:
        call("/addrgrp", {"name": lista, "member": [{"name": nombre}]})
    except urllib.error.HTTPError:
        call(f"/addrgrp/{lista}", {"member": [{"name": nombre}]}, metodo="PUT")
    return {"ok": True, "ip": ip, "lista": lista, "via": "FortiGate REST API"}


def bloquear_api(vendor, ip, host, usuario="", password="", token="",
                 puerto=443, lista=LISTA):
    v = (vendor or "").lower()
    try:
        if v in ("mikrotik", "routeros"):
            return _routeros_block(host, usuario, password, ip, puerto, lista)
        if v == "fortigate":
            if not token:
                return {"ok": False, "error": "FortiGate requiere un token de API REST."}
            return _fortigate_block(host, token, ip, puerto, lista)
        return {"ok": False, "error": f"No hay connector de API para '{vendor}'. "
                                      "Usa los comandos de bloqueo."}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:180]}
