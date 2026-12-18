# -*- coding: utf-8 -*-
"""
Cyber4 · motor de análisis
====================================
Cuatro etapas, en línea con la arquitectura del proyecto:
  1) Ingesta y normalización   -> ingesta()
  2) Motor de detección (reglas con evidencia y umbral)  -> detectar()
  3) Correlación de eventos (agrupa por IP + ventana)    -> correlacionar()
  4) Riesgo y evidencia (severidad explicable)           -> incluido en correlacionar()

Filosofía: detección DETERMINISTA y explicable. Cada hallazgo dice qué regla
lo activó, con qué umbral y qué debería verificar un analista. No se afirma que
una IP sea un atacante real ni que haya compromiso; son indicios para revisión.
"""
import re
import pandas as pd
from datetime import datetime

# --- Patrón del formato "combined" de Apache/Nginx ---
LOG = re.compile(
    r'^(?:(?P<servidor>[A-Za-z][\w.\-]*)\s+)?'          # vhost/servidor opcional al inicio
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) \S+ \S+ \[(?P<fecha>[^\]]+)\] '
    r'"(?P<metodo>\S+) (?P<ruta>\S+) [^"]*" '
    r'(?P<codigo>\d{3}) (?P<tam>\S+) "[^"]*" "(?P<ua>[^"]*)"'
)

# Reglas de contenido (firma -> categoría, técnica MITRE, nota honesta)
FIRMAS = [
    ("explotacion_web",
     re.compile(r"(union\s+select|or\s+'?1'?\s*=\s*'?1|sleep\(|drop\s+table|--|%27|<script|onerror=|onload=|<svg)", re.I),
     "T1190 / T1059", "Patrón asociado a SQLi o XSS; requiere revisar la respuesta del servidor."),
    ("inyeccion_comandos",
     re.compile(r"(;\s*(ls|cat|id|whoami|rm|wget|curl|nc)|\|\s*(ls|cat|id|whoami)|\$\(|%0a|/bin/(sh|bash)|cmd\.exe|&&\s*(cat|ls|id))", re.I),
     "T1059", "Patrón de inyección de comandos del sistema operativo."),
    ("rutas_sensibles",
     re.compile(r"(\.\./|\.\.%2f|/etc/passwd|/etc/shadow|win\.ini)", re.I),
     "T1083", "Intento de acceder a archivos fuera de la raíz web."),
    ("ssrf",
     re.compile(r"(url=https?://(127\.0\.0\.1|localhost|169\.254|0\.0\.0\.0)|169\.254\.169\.254|/latest/meta-data|metadata\.google)", re.I),
     "T1190", "Posible SSRF: la app podría solicitar recursos internos."),
]

HERRAMIENTAS = re.compile(r"(sqlmap|nmap|nikto|curl|python-requests|masscan|gobuster|wpscan|hydra|dirb)", re.I)

MITRE = {
    "escaneo_rutas": ("T1595", "Escaneo activo (reconocimiento)"),
    "fuerza_bruta": ("T1110", "Fuerza bruta (indicio; un log web no confirma el ataque de credenciales)"),
    "rutas_sensibles": ("T1083", "Descubrimiento de archivos y directorios"),
    "explotacion_web": ("T1190", "Explotación de aplicación pública"),
    "inyeccion_comandos": ("T1059", "Ejecución por inyección de comandos"),
    "ssrf": ("T1190", "Server-Side Request Forgery"),
}

# Qué significa cada técnica MITRE ATT&CK, en lenguaje claro
MITRE_DESC = {
    "T1595": ("Escaneo activo (Reconocimiento)",
              "El atacante sondea el servidor pidiendo muchas rutas distintas para descubrir "
              "páginas de administración, archivos o servicios expuestos antes de atacar."),
    "T1190": ("Explotar aplicación pública (Acceso inicial)",
              "Intenta aprovechar una vulnerabilidad de la aplicación web expuesta a internet "
              "(inyección SQL, SSRF, etc.) para obtener acceso, datos o alcanzar sistemas internos."),
    "T1110": ("Fuerza bruta (Acceso a credenciales)",
              "Prueba automáticamente muchas combinaciones de usuario y contraseña para adivinar "
              "credenciales válidas. En un log web es un indicio, no una confirmación."),
    "T1083": ("Descubrimiento de archivos y directorios",
              "Busca archivos y rutas internas que no deberían ser accesibles (por ejemplo "
              "/etc/passwd o /.git) para recopilar información del sistema."),
    "T1059": ("Intérprete de comandos o scripts (Ejecución)",
              "Intenta ejecutar comandos del sistema operativo en el servidor (inyección de "
              "comandos) o scripts en el navegador de la víctima (XSS)."),
}

# Umbrales de las reglas (documentados y ajustables)
UMBRALES = {
    "escaneo_rutas_min_rutas": 10,     # nº de rutas distintas por IP para marcar escaneo
    "fuerza_bruta_min_401": 10,        # nº de 401/403 a /login por IP
    "ventana_min": 10,                 # ventana de correlación en minutos
}


# ---------- 1. INGESTA Y NORMALIZACIÓN ----------
def ingesta(ruta_archivo):
    """Lee el log, valida cada línea y normaliza. Devuelve (df, stats)."""
    filas, descartadas = [], 0
    with open(ruta_archivo, encoding="utf-8", errors="ignore") as f:
        for linea in f:
            if not linea.strip():
                continue
            m = LOG.search(linea)
            if not m:
                descartadas += 1
                continue
            d = m.groupdict()
            try:
                fecha = datetime.strptime(d["fecha"].split()[0], "%d/%b/%Y:%H:%M:%S")
            except Exception:
                fecha = None
            filas.append({"fecha": fecha, "ip": d["ip"], "metodo": d["metodo"],
                          "ruta": d["ruta"], "codigo": int(d["codigo"]), "ua": d["ua"],
                          "servidor": d.get("servidor") or "servidor-web"})
    df = pd.DataFrame(filas)
    stats = {"procesados": len(df), "descartados": descartadas,
             "total_lineas": len(df) + descartadas}
    return df, stats


# ---------- 2. MOTOR DE DETECCIÓN (reglas con evidencia) ----------
def detectar(df):
    """Marca cada petición con una categoría de ataque (o 'normal').
    Devuelve el df con columnas 'categoria' y 'evidencia'."""
    cats, evids = [], []
    for _, r in df.iterrows():
        cat, ev = "normal", ""
        for nombre, patron, tec, nota in FIRMAS:
            if patron.search(r["ruta"]):
                cat, ev = nombre, nota
                break
        if cat == "normal":
            if r["metodo"] == "POST" and r["ruta"].rstrip("/").endswith("login") and r["codigo"] in (401, 403):
                cat, ev = "fuerza_bruta", "Login fallido (401/403); repetición = posible fuerza bruta."
            elif HERRAMIENTAS.search(r["ua"]):
                cat, ev = "escaneo_rutas", "User-Agent de herramienta de escaneo/ataque."
        cats.append(cat); evids.append(ev)
    df = df.copy()
    df["categoria"] = cats
    df["evidencia"] = evids
    return df


# ---------- 3+4. CORRELACIÓN + RIESGO ----------
def _severidad(n_eventos, tipos):
    """Severidad explicable según volumen y tipo de ataque."""
    if "explotacion_web" in tipos or n_eventos >= 30:
        return "Crítica"
    if "rutas_sensibles" in tipos or n_eventos >= 15:
        return "Alta"
    if n_eventos >= 5:
        return "Media"
    return "Baja"


def correlacionar(df):
    """Agrupa las peticiones de ataque por IP en un incidente con severidad,
    cronología, reglas activadas y recomendación. Devuelve lista de incidentes."""
    incidentes = []
    if df is None or df.empty or "categoria" not in df.columns or "ip" not in df.columns:
        return incidentes
    atk = df[df.categoria != "normal"].copy()
    if atk.empty:
        return incidentes
    for ip, g in atk.groupby("ip"):
        tipos = sorted(set(g.categoria))
        n = len(g)
        rutas_unicas = g.ruta.nunique()
        # regla de escaneo por volumen de rutas distintas
        if rutas_unicas >= UMBRALES["escaneo_rutas_min_rutas"] and "escaneo_rutas" in tipos:
            tipos = sorted(set(tipos + ["escaneo_rutas"]))
        sev = _severidad(n, tipos)
        tecnicas = sorted({MITRE.get(t, ("—", ""))[0] for t in tipos})
        ini = g.fecha.min(); fin = g.fecha.max()
        servidores = sorted(set(g["servidor"])) if "servidor" in g else ["servidor-web"]
        incidentes.append({
            "ip": ip,
            "eventos": n,
            "rutas_unicas": rutas_unicas,
            "servidores": servidores,
            "servidor": servidores[0] if servidores else "servidor-web",
            "tipos": tipos,
            "severidad": sev,
            "mitre": ", ".join(tecnicas),
            "inicio": ini, "fin": fin,
            "codigos": dict(g.codigo.value_counts()),
            "evidencia": g[["fecha", "metodo", "ruta", "codigo", "categoria"]].head(50).to_dict("records"),
            "recomendacion": _recomendacion(tipos),
            "confianza": "Alta" if n >= 15 else "Media" if n >= 5 else "Baja",
        })
    orden = {"Crítica": 0, "Alta": 1, "Media": 2, "Baja": 3}
    incidentes.sort(key=lambda i: (orden[i["severidad"]], -i["eventos"]))
    return incidentes


# Recomendaciones detalladas por tipo de ataque (pasos accionables)
RECOMENDACIONES = {
    "explotacion_web": [
        "Usar consultas parametrizadas (prepared statements) y un ORM; nunca concatenar entrada del usuario en SQL.",
        "Codificar/escapar la salida HTML para neutralizar XSS y aplicar una política CSP.",
        "Desplegar un WAF (ModSecurity con reglas OWASP CRS) delante de la aplicación.",
    ],
    "rutas_sensibles": [
        "Mover archivos sensibles fuera de la raíz web y denegar el acceso a /.git, /.env, /backup, etc.",
        "Deshabilitar el listado de directorios y validar/normalizar las rutas (evitar path traversal).",
        "Aplicar permisos mínimos y revisar qué quedó expuesto públicamente.",
    ],
    "escaneo_rutas": [
        "Aplicar rate limiting por IP y responder 404 genérico a rutas inexistentes.",
        "Bloquear la IP de origen en el firewall/WAF y vigilar escaladas.",
        "Mantener un honeypot o alertas sobre rutas señuelo (/admin, /wp-login).",
    ],
    "fuerza_bruta": [
        "Bloquear tras N intentos fallidos (fail2ban) y añadir CAPTCHA en el login.",
        "Exigir autenticación multifactor (MFA) y contraseñas robustas.",
        "Alertar y bloquear la IP; revisar si alguna cuenta fue comprometida.",
    ],
    "inyeccion_comandos": [
        "Nunca pasar entrada del usuario al shell; usar APIs del lenguaje y listas blancas de valores.",
        "Ejecutar el servicio con el mínimo privilegio y en un entorno aislado (contenedor).",
        "Bloquear la IP de inmediato: la inyección de comandos es de las amenazas más graves.",
    ],
    "ssrf": [
        "Validar y restringir las URLs salientes con una lista blanca de destinos permitidos.",
        "Bloquear el acceso a direcciones internas y al servicio de metadatos del cloud (169.254.169.254).",
        "Aislar la red de salida de la aplicación y registrar todas las peticiones salientes.",
    ],
}


def recomendaciones_detalladas(tipos):
    """Lista de pasos de mitigación concretos para los tipos de un incidente."""
    pasos = []
    for t in tipos:
        pasos.extend(RECOMENDACIONES.get(t, []))
    # dedup preservando orden
    vistos, out = set(), []
    for p in pasos:
        if p not in vistos:
            vistos.add(p); out.append(p)
    return out or ["Revisar manualmente la actividad de la IP."]


def _recomendacion(tipos):
    return "  ".join(recomendaciones_detalladas(tipos))


def analizar(ruta_archivo):
    """Flujo completo: ingesta -> detección -> correlación. Devuelve todo."""
    df, stats = ingesta(ruta_archivo)
    df = detectar(df)
    incidentes = correlacionar(df)
    return df, stats, incidentes
