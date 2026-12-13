"""Inventario de activos + enriquecimiento.

En un SOC, cada incidente se enriquece con el contexto del activo afectado:
qué equipo es, de qué área, quién lo administra y qué tan crítico es. Así el
analista no ve solo "api-01", ve "api-01 · Producción · crítico · dueño: Patrick".

El inventario vive en inventario.json (editable desde Configuración). Si no
existe, se usan los valores por defecto del laboratorio.
"""
import json
import os

ARCHIVO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inventario.json")

# Inventario por defecto del laboratorio (se puede editar en la app)
_DEFECTO = {
    "web-01":  {"ip": "10.0.0.11", "area": "Producción", "dueno": "Infra", "criticidad": "Alta", "tipo": "Servidor web"},
    "web-02":  {"ip": "10.0.0.12", "area": "Producción", "dueno": "Infra", "criticidad": "Alta", "tipo": "Servidor web"},
    "api-01":  {"ip": "10.0.0.21", "area": "Producción", "dueno": "Backend", "criticidad": "Crítica", "tipo": "API"},
    "tienda-01": {"ip": "10.0.0.31", "area": "E-commerce", "dueno": "Ventas", "criticidad": "Crítica", "tipo": "Tienda"},
    "FGT-OFI": {"ip": "192.168.15.1", "area": "Perímetro", "dueno": "Redes", "criticidad": "Crítica", "tipo": "Firewall FortiGate"},
    "MK-SIE":  {"ip": "10.0.30.1", "area": "VPN", "dueno": "Redes", "criticidad": "Alta", "tipo": "Router Mikrotik"},
}

_cache = None


def cargar():
    global _cache
    if _cache is not None:
        return _cache
    try:
        with open(ARCHIVO, encoding="utf-8") as f:
            _cache = json.load(f)
    except Exception:
        _cache = dict(_DEFECTO)
    return _cache


def guardar(datos):
    global _cache
    _cache = datos
    try:
        with open(ARCHIVO, "w", encoding="utf-8") as f:
            json.dump(datos, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False


def activo(clave):
    """Busca un activo por nombre o por IP. Devuelve su ficha o None."""
    if not clave:
        return None
    inv = cargar()
    if clave in inv:
        return {"nombre": clave, **inv[clave]}
    for nombre, d in inv.items():
        if d.get("ip") == clave:
            return {"nombre": nombre, **d}
    return None


def enriquecer_incidente(inc):
    """Añade la ficha del activo afectado (por servidor/destino) al incidente."""
    a = activo(inc.get("servidor")) or activo(inc.get("destino"))
    if a:
        inc["activo"] = a
    return inc
