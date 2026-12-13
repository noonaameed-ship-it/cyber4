# -*- coding: utf-8 -*-
"""
Cyber4 · geolocalización ligera de IPs (offline)
================================================
Mapea una IP a país + coordenadas, sin servicios externos. Usa anclas reales
para las IPs conocidas de los escenarios y un reparto determinista (por hash)
para cualquier otra, de modo que el mapa mundial siempre tenga dónde dibujar.

No pretende ser un GeoIP exacto: es suficiente para visualizar el origen de
los ataques en la demostración y con tráfico real.
"""
import hashlib

# Sede defendida (servidores del proyecto) — Lima, Perú
SEDE = {"nombre": "Lima · Cyber4", "lat": -12.05, "lon": -77.04}

# Anclas: IPs conocidas de los escenarios -> país y coordenadas aproximadas
ANCLAS = {
    "185.220.101.47": ("Alemania", 51.1, 10.4),
    "185.220.101.5":  ("Alemania", 51.1, 10.4),
    "203.0.113.77":   ("Brasil", -15.8, -47.9),
    "203.0.113.200":  ("Brasil", -15.8, -47.9),
    "103.75.201.4":   ("India", 20.6, 78.9),
    "45.141.84.12":   ("Rusia", 55.75, 37.62),
    "91.219.236.18":  ("Ucrania", 50.45, 30.52),
    "193.142.58.21":  ("Países Bajos", 52.37, 4.90),
    "193.169.255.7":  ("Rusia", 55.75, 37.62),
    "80.94.95.112":   ("Rumanía", 44.43, 26.10),
    "103.152.118.44": ("Vietnam", 21.03, 105.85),
}

# Países para el reparto determinista de IPs desconocidas (coords de su capital)
PAISES = [
    ("Estados Unidos", 38.9, -77.0), ("China", 39.9, 116.4), ("Rusia", 55.75, 37.62),
    ("Brasil", -15.8, -47.9), ("India", 28.6, 77.2), ("Alemania", 52.52, 13.40),
    ("Países Bajos", 52.37, 4.90), ("Reino Unido", 51.51, -0.13), ("Francia", 48.85, 2.35),
    ("Nigeria", 9.08, 7.40), ("Vietnam", 21.03, 105.85), ("Corea del Sur", 37.57, 126.98),
    ("Irán", 35.69, 51.39), ("Turquía", 39.93, 32.86), ("México", 19.43, -99.13),
    ("Indonesia", -6.21, 106.85), ("Ucrania", 50.45, 30.52), ("Rumanía", 44.43, 26.10),
    ("Canadá", 45.42, -75.70), ("Sudáfrica", -25.75, 28.19),
]


def _hash(ip):
    return int(hashlib.md5(ip.encode()).hexdigest(), 16)


def localizar(ip):
    """Devuelve {ip, pais, lat, lon}. Determinista."""
    if ip in ANCLAS:
        pais, lat, lon = ANCLAS[ip]
    else:
        h = _hash(ip or "0")
        pais, lat, lon = PAISES[h % len(PAISES)]
        # pequeño desplazamiento estable para que no se encimen
        lat += ((h >> 8) % 100 - 50) / 25.0
        lon += ((h >> 16) % 100 - 50) / 12.0
    return {"ip": ip, "pais": pais, "lat": round(lat, 3), "lon": round(lon, 3)}


def puntos_de_incidentes(incidentes):
    """Convierte incidentes en puntos geo para el mapa (con severidad y eventos)."""
    out = []
    for i in incidentes:
        g = localizar(i.get("ip", ""))
        g["sev"] = i.get("sev") or i.get("severidad") or "Media"
        g["eventos"] = i.get("ev") or i.get("eventos") or 0
        g["mitre"] = i.get("mitre", "")
        out.append(g)
    return out
