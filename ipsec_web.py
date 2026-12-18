# -*- coding: utf-8 -*-
"""
Cyber4 · módulo web IPsec / VPN
===============================
Página integrada en el servidor (/ipsec). El usuario escribe las credenciales
de su Mikrotik una vez, Cyber4 se conecta por SSH, trae los logs de IPsec, los
analiza y muestra las intrusiones con gráficos, explicación MITRE, peers
activos, recomendaciones y reglas de bloqueo para RouterOS.

Dos modos separados: "Monitoreo real" (router) y "Demostración" (escenarios).

Seguridad: las credenciales NUNCA se suben al repositorio. Solo se guardan en
este equipo si el usuario marca "recordar", en credenciales_mikrotik.json
(ignorado por .gitignore). La contraseña nunca se devuelve al cliente.
"""
import os
import re
import json
import math
from collections import Counter
from flask import request, jsonify, Response

import motor_ipsec
import mikrotik

CRED_FILE = "credenciales_mikrotik.json"
DIR_EJEMPLOS = "logs_ipsec"


# ───────────────────────── credenciales locales ─────────────────────────
def _guardar_cred(d):
    try:
        with open(CRED_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f)
    except Exception:
        pass


def _cargar_cred():
    try:
        with open(CRED_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _borrar_cred():
    try:
        os.remove(CRED_FILE)
    except Exception:
        pass


# ───────────────────────── peers activos (RouterOS) ─────────────────────────
def _parse_peers(lineas):
    peers = []
    for ln in lineas or []:
        pares = dict(re.findall(r'([a-z0-9\-]+)=("[^"]*"|\S+)', ln))
        if not pares:
            continue
        g = lambda k: (pares.get(k, "") or "").strip('"')
        remote = g("remote-address") or g("address")
        if not remote:
            continue
        peers.append({
            "remote": remote,
            "state": g("state") or "—",
            "uptime": g("uptime") or "—",
            "side": g("side") or "",
            "rx": g("rx-bytes"), "tx": g("tx-bytes"),
        })
    return peers


# ───────────────────────── agregaciones para gráficos ─────────────────────────
def _agregados(eventos, incidentes):
    cat = Counter()
    for e in eventos:
        c = e["categoria"]
        cat["normal" if c == "informativo" else c] += 1

    atk = [e for e in eventos if e["categoria"] != "informativo"]
    top = Counter((e["ip"] or "desconocida") for e in atk).most_common(8)

    n = len(eventos)
    bins = min(30, max(1, n))
    size = max(1, math.ceil(n / bins)) if n else 1
    labels, norm, ata = [], [], []
    for b in range(0, n, size):
        chunk = eventos[b:b + size]
        labels.append((chunk[0]["tiempo"] or str(b))[-8:])
        norm.append(sum(1 for e in chunk if e["categoria"] == "informativo"))
        ata.append(sum(1 for e in chunk if e["categoria"] != "informativo"))

    sev = Counter(i["severidad"] for i in incidentes)
    return {
        "categorias": dict(cat),
        "top_ips": top,
        "serie": {"labels": labels, "normal": norm, "ataque": ata},
        "severidad": {k: sev.get(k, 0) for k in ("Crítica", "Alta", "Media", "Baja")},
    }


def _salud(incidentes):
    pen = {"Crítica": 25, "Alta": 12, "Media": 5, "Baja": 2}
    s = 100 - sum(pen.get(i["severidad"], 0) for i in incidentes)
    return max(0, min(100, s))


def _mitre_detectado(incidentes):
    codes = []
    for i in incidentes:
        for c in i.get("tecnicas", []):
            if c not in codes:
                codes.append(c)
    return {c: list(motor_ipsec.MITRE_DESC.get(c, (c, ""))) for c in codes}


def _estado(stats):
    if stats.get("criticos"):
        return "CRÍTICO", "#ff5d6c"
    if stats.get("incidentes"):
        return "ATENCIÓN", "#ffb02e"
    return "NORMAL", "#35d08a"


def _respuesta(fuente, contexto, stats, incidentes, eventos, lineas=None):
    estado, color = _estado(stats)
    contexto = contexto or {}
    tuneles = contexto.get("tuneles")
    if tuneles is not None:
        # modo FortiGate por API: los "peers activos" son los túneles que están arriba
        peers = [{"remote": t.get("peer") or t.get("nombre") or "—",
                  "nombre": t.get("nombre") or "", "state": "established",
                  "uptime": "—", "side": "",
                  "rx": t.get("rx", ""), "tx": t.get("tx", "")}
                 for t in tuneles if t.get("arriba")]
        n_tuneles = len(tuneles)
    else:
        peers = _parse_peers(contexto.get("peers_activos", []))
        n_tuneles = None
    proc = max(1, stats.get("procesados", 0))
    log = [l for l in (lineas or []) if l and l.strip()][-500:]
    return {
        "fuente": fuente,
        "estado": estado, "estado_color": color,
        "salud": _salud(incidentes),
        "tasa": round(100 * stats.get("eventos_ataque", 0) / proc, 1),
        "contexto": {"identidad": contexto.get("identidad", ""),
                     "n_peers": len(peers), "n_tuneles": n_tuneles},
        "peers": peers,
        "stats": stats,
        "agg": _agregados(eventos, incidentes),
        "mitre": _mitre_detectado(incidentes),
        "incidentes": incidentes,
        "log": log,
    }


# ───────────────────────── reglas de bloqueo RouterOS ─────────────────────────
def reglas_routeros(ips):
    if not ips:
        return "# Sin IPs que bloquear."
    out = ["# Cyber4 · reglas de bloqueo para RouterOS (Mikrotik)",
           "# Pega esto en la terminal del router. Bloquea a los atacantes IPsec.",
           ""]
    for ip in ips:
        out.append(f'/ip firewall address-list add list=cyber4_block address={ip} '
                   f'comment="Cyber4 IPsec attacker"')
    out.append("")
    out.append('/ip firewall filter add chain=input src-address-list=cyber4_block '
               'action=drop comment="Cyber4: drop IPsec attackers" place-before=0')
    out.append('/ip firewall raw add chain=prerouting src-address-list=cyber4_block '
               'action=drop comment="Cyber4: drop early"')
    return "\n".join(out)


# ───────────────────────── registro de rutas ─────────────────────────
def registrar(app):

    @app.route("/ipsec")
    def ipsec_pagina():
        cred = _cargar_cred()
        html = _PAGINA.replace("/*CRED*/", json.dumps({
            "host": cred.get("host", ""), "usuario": cred.get("usuario", ""),
            "puerto": cred.get("puerto", 22), "recordar": bool(cred),
        }))
        if request.args.get("embed"):   # embebido dentro de la app unificada
            html = html.replace("</head>",
                "<style>header{display:none!important}.wrap{margin:10px auto}</style></head>")
        if request.args.get("theme") == "light":
            html = html.replace("<html lang=es>", "<html lang=es data-theme=light>")
        return Response(html, mimetype="text/html")

    @app.route("/api/ipsec/ejemplos")
    def ipsec_ejemplos():
        if not os.path.isdir(DIR_EJEMPLOS):
            return jsonify([])
        return jsonify(sorted(f for f in os.listdir(DIR_EJEMPLOS) if f.endswith(".log")))

    @app.route("/api/ipsec/demo")
    def ipsec_demo():
        f = os.path.basename(request.args.get("f", "06_mixto_realista.log"))
        ruta = os.path.join(DIR_EJEMPLOS, f)
        if not (f.endswith(".log") and os.path.exists(ruta)):
            return jsonify({"error": "Ejemplo no encontrado."}), 404
        texto = open(ruta, encoding="utf-8", errors="ignore").read()
        ev, stats, inc = motor_ipsec.analizar(texto, servidor=f.replace(".log", ""))
        return jsonify(_respuesta(f"Ejemplo: {f}",
                                  {"identidad": f.replace('.log', ''), "peers_activos": []},
                                  stats, inc, ev, texto.splitlines()))

    @app.route("/api/ipsec/pull", methods=["POST"])
    def ipsec_pull():
        d = request.get_json(force=True, silent=True) or {}
        host = (d.get("host") or "").strip()
        usuario = (d.get("usuario") or "").strip()
        password = d.get("password") or ""
        puerto = d.get("puerto") or 22
        if not host or not usuario:
            return jsonify({"error": "Faltan host y usuario."}), 400
        if d.get("recordar"):
            _guardar_cred({"host": host, "usuario": usuario, "puerto": puerto,
                           "password": password})
        else:
            _borrar_cred()
        try:
            r = mikrotik.analizar_router(host, usuario, password, puerto)
        except mikrotik.ErrorMikrotik as e:
            return jsonify({"error": str(e)}), 200
        except Exception as e:                               # noqa: BLE001
            return jsonify({"error": f"Error inesperado: {e}"}), 200
        return jsonify(_respuesta(f"Router {r['contexto'].get('identidad') or host}",
                                  r["contexto"], r["stats"], r["incidentes"], r["eventos"],
                                  r.get("lineas")))

    @app.route("/api/ipsec/reglas")
    def ipsec_reglas():
        ips = request.args.getlist("ip")
        return Response(reglas_routeros(ips), mimetype="text/plain",
                        headers={"Content-Disposition":
                                 "attachment; filename=cyber4_reglas_mikrotik.txt"})

    @app.route("/api/ipsec/olvidar")
    def ipsec_olvidar():
        _borrar_cred()
        return jsonify({"ok": True})


# ───────────────────────── la página (HTML) ─────────────────────────
_PAGINA = r"""<!doctype html><html lang=es><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Cyber4 · VPN / IPsec</title>
<script src="/echarts.min.js"></script>
<style>
:root{--gran:#4fd9ff;--grana2:#ff5d6e;--teal:#4fd9ff;--bg:#080a0f;--bg2:#0e0e11;
--card:#111826;--card2:#0e1420;--line:#1c2638;--tx:#e9eff9;--mut:#8493ab;--inp:#0b1322}
:root[data-theme=light]{--teal:#0c8fb3;--bg:#f4f7fb;--bg2:#eef2f8;--card:#ffffff;
--card2:#f3f6fb;--line:#dde5ef;--tx:#17202e;--mut:#5a6b82;--inp:#f3f6fb}
:root[data-theme=light] body{background:radial-gradient(1200px 500px at 70% -10%,#e7eefb 0,var(--bg) 55%)!important}
:root[data-theme=light] input,:root[data-theme=light] select,
:root[data-theme=light] .mitre,:root[data-theme=light] .tag{background:var(--inp)!important}
:root[data-theme=light] .inc{background:#f7fafd!important}
:root[data-theme=light] pre{background:#eef2f8!important;color:#38506e!important}
*{box-sizing:border-box}html,body{margin:0}
body{background:radial-gradient(1200px 500px at 70% -10%,#17233b 0,var(--bg) 55%);
color:var(--tx);font-family:system-ui,Segoe UI,Arial;line-height:1.5;min-height:100vh}
/* header */
header{position:sticky;top:0;z-index:20;background:rgba(11,17,28,.82);
backdrop-filter:blur(8px);border-bottom:1px solid var(--line);
padding:12px 22px;display:flex;align-items:center;gap:13px}
.brand{display:flex;align-items:center;gap:12px;text-decoration:none;color:var(--tx)}
.brand:hover{opacity:.9}.brand b{font-size:18px;letter-spacing:.3px}
.brand .sub{display:block;color:var(--mut);font-size:12px;margin-top:-2px}
.nav{margin-left:auto;display:flex;gap:16px;align-items:center}
.nav a{color:var(--mut);text-decoration:none;font-size:14px;padding:6px 10px;border-radius:8px}
.nav a:hover{color:var(--tx);background:#18243a}
.wrap{max-width:1180px;margin:20px auto;padding:0 18px}
/* tabs */
.tabs{display:inline-flex;background:var(--card2);border:1px solid var(--line);
border-radius:12px;padding:4px;margin-bottom:16px}
.tab{padding:9px 18px;border-radius:9px;cursor:pointer;color:var(--mut);font-size:14px;font-weight:600}
.tab.on{background:var(--gran);color:#fff}
.card{background:var(--card);border:1px solid var(--line);border-radius:15px;padding:18px 20px;margin-bottom:16px}
h2{margin:0 0 4px;font-size:16px}.hint{color:var(--mut);font-size:13px;margin:0 0 14px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:640px){.grid2{grid-template-columns:1fr}}
label{display:block;font-size:12.5px;color:var(--mut);margin:0 0 5px}
input,select{width:100%;background:var(--inp);border:1px solid var(--line);border-radius:10px;
padding:11px 13px;color:var(--tx);font-size:14px}
.row{display:flex;gap:11px;align-items:center;flex-wrap:wrap;margin-top:15px}
button{background:var(--gran);color:#fff;border:0;border-radius:10px;padding:12px 20px;
font-size:14px;font-weight:600;cursor:pointer;transition:.15s}
button:hover{filter:brightness(1.08)}button.sec{background:#223052}
button:disabled{opacity:.5;cursor:default}
.chk{display:flex;align-items:center;gap:7px;color:var(--mut);font-size:13px}.chk input{width:auto}
/* resultado */
.topline{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:12px}
.estado{display:inline-block;padding:5px 15px;border-radius:16px;font-weight:800;color:#0b1320;font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:10px}
@media(max-width:860px){.kpis{grid-template-columns:repeat(3,1fr)}}
@media(max-width:480px){.kpis{grid-template-columns:repeat(2,1fr)}}
.kpi{background:linear-gradient(180deg,#132033,#0e1726);border:1px solid var(--line);
border-radius:13px;padding:13px 10px;text-align:center}
.kpi b{display:block;font-size:24px;line-height:1.1}.kpi span{font-size:11px;color:var(--mut)}
.charts{display:grid;grid-template-columns:1.1fr 1fr;gap:14px;margin-top:14px}
@media(max-width:860px){.charts{grid-template-columns:1fr}}
.chart{background:var(--card2);border:1px solid var(--line);border-radius:13px;padding:12px 14px}
.chart h3{margin:0 0 6px;font-size:13px;color:var(--mut);font-weight:600}
.ch{width:100%;height:230px}
table{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:6px}
td,th{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.inc{border:1px solid var(--line);border-left-width:5px;border-radius:12px;padding:12px 15px;margin:10px 0;background:#111b2a}
.inc h3{margin:0;font-size:15px;display:flex;justify-content:space-between;align-items:center;cursor:pointer;gap:8px}
.pill{font-size:11px;padding:3px 10px;border-radius:12px;font-weight:700;white-space:nowrap}
.meta{color:var(--mut);font-size:12.5px;margin:7px 0}
.det{display:none;margin-top:10px;border-top:1px dashed var(--line);padding-top:10px}.det.open{display:block}
.mitre{background:#0b1322;border-radius:9px;padding:9px 12px;margin:7px 0;font-size:13px}.mitre b{color:var(--teal)}
ul{margin:6px 0 2px 18px}li{margin:3px 0;font-size:13px}
.tag{font-size:11px;color:var(--mut);background:#0b1322;border:1px solid var(--line);border-radius:7px;padding:2px 8px;margin-right:5px;display:inline-block}
.msg{color:var(--mut);font-size:13px}.err{color:#ff8a95}
.spin{display:inline-block;width:15px;height:15px;border:2px solid #ffffff55;border-top-color:#fff;border-radius:50%;animation:sp .7s linear infinite;vertical-align:-3px;margin-right:7px}
@keyframes sp{to{transform:rotate(360deg)}}
.hide{display:none}
/* animación del viaje de paquetes */
.flow{animation:dash 1.1s linear infinite}@keyframes dash{to{stroke-dashoffset:-32}}
.atk{animation:dash2 .7s linear infinite}@keyframes dash2{to{stroke-dashoffset:-20}}
.pulse{animation:pl 1.5s ease-in-out infinite}@keyframes pl{0%,100%{opacity:.55}50%{opacity:1}}
.tunnel-wrap{background:linear-gradient(180deg,#0f1a2c,#0c1420);border:1px solid var(--line);border-radius:13px;padding:8px 6px}
</style></head><body>
<header>
  <a class=brand href="/">
    <svg width=38 height=38 viewBox="0 0 48 48" fill="none" aria-hidden="true">
      <defs><linearGradient id="g1" x1=0 y1=0 x2=1 y2=1>
        <stop offset=0 stop-color="#ff5d6c" /><stop offset=1 stop-color="#1aa89a" /></linearGradient></defs>
      <path d="M24 3l17 6.2v11.4C41 31 34 40 24 44 14 40 7 31 7 20.6V9.2L24 3z"
        fill="#0f1826" stroke="url(#g1)" stroke-width="2.6" />
      <path d="M14 25.5h4.3l2.7-7.6L25.4 32l2.9-8.1 2 1.6H34" stroke="url(#g1)"
        stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
    <span><b>Cyber4</b><span class=sub>VPN · IPsec Threat Monitor</span></span>
  </a>
  <nav class=nav>
    <a href="/" style='display:inline-flex;align-items:center;gap:6px'><svg viewBox='0 0 24 24' width=14 height=14 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M3 11l9-8 9 8M5 10v10h14V10' /></svg>Inicio</a>
    <a href="/app">Dashboard web</a>
  </nav>
</header>

<div class=wrap>
  <div class=tabs>
    <div class="tab on" id=tabReal onclick="modo('real')" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M9 2v6M15 2v6M7 8h10v4a5 5 0 0 1-10 0zM12 17v5' /></svg>Monitoreo real</div>
    <div class="tab" id=tabSyslog onclick="modo('syslog')" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M4 7h16M4 12h16M4 17h10' /><circle cx=19 cy=17 r=2 /></svg>Syslog (push)</div>
    <div class="tab" id=tabApi onclick="modo('api')" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M8 3H5v18h3M16 3h3v18h-3M9 12h6' /></svg>API / Respuesta</div>
    <div class="tab" id=tabDemo onclick="modo('demo')" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M8 5v14l11-7z' fill='currentColor' stroke='none' /></svg>Demostración</div>
  </div>

  <!-- MODO REAL -->
  <div class=card id=panelReal>
    <h2>Conectar por SSH (Mikrotik / RouterOS)</h2>
    <p class=hint>Este modo es <b>SSH para Mikrotik</b>: se conecta al router, trae los logs de IPsec y los analiza.
      Para <b>FortiGate, Aruba o ESXi</b> usa la pestaña <b>Syslog (push)</b> — detecta todos los fabricantes a la vez.
      Las credenciales no se suben al repositorio; solo se guardan en este equipo si marcas "recordar".</p>
    <div class=grid2>
      <div><label>Host / IP del router</label><input id=host placeholder="192.168.88.1"></div>
      <div><label>Puerto SSH</label><input id=puerto placeholder="22" value="22"></div>
      <div><label>Usuario</label><input id=usuario placeholder="admin" autocomplete=off></div>
      <div><label>Contraseña</label><input id=password type=password autocomplete=off></div>
    </div>
    <div class=row>
      <button id=btnGo onclick="conectar()" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M9 2v6M15 2v6M7 8h10v4a5 5 0 0 1-10 0zM12 17v5' /></svg>Conectar y analizar</button>
      <label class=chk><input type=checkbox id=recordar> Recordar en este equipo</label>
    </div>
    <p id=msgReal class=msg style="margin-top:12px"></p>
  </div>

  <!-- MODO DEMO -->
  <div class="card hide" id=panelDemo>
    <h2>Demostración</h2>
    <p class=hint>Prueba el análisis con escenarios de log IPsec sintéticos, sin router.
      Útil para exponer o para ver cómo se ve un ataque.</p>
    <div class=row style="margin-top:4px">
      <select id=ejemplo style="max-width:320px"></select>
      <button onclick="demo()" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M8 5v14l11-7z' fill='currentColor' stroke='none' /></svg>Analizar escenario</button>
    </div>
    <p id=msgDemo class=msg style="margin-top:12px"></p>
  </div>

  <!-- MODO SYSLOG (push) -->
  <div class="card hide" id=panelSyslog>
    <h2>Syslog en vivo (push) · multi-vendor</h2>
    <p class=hint>Cualquier equipo <b>empuja</b> sus logs en tiempo real a Cyber4 (no hay polling ni usuarios que crear).
      Cyber4 <b>auto-detecta el fabricante</b> y normaliza. Arranca el receptor y configura tu equipo:</p>
    <div class=row style="margin-top:4px">
      <div><label>Fabricante</label><select id=sysVendor style="max-width:200px">
        <option value=auto>Auto-detectar (todos)</option><option value=fortigate>FortiGate</option>
        <option value=mikrotik>Mikrotik</option><option value=aruba>Aruba CX</option>
        <option value=esxi>VMware ESXi</option><option value=cisco>Cisco ASA/IOS</option>
        <option value=paloalto>Palo Alto</option><option value=pfsense>pfSense</option>
        <option value=windows>Windows</option><option value=strongswan>strongSwan/Linux</option></select></div>
      <div><label>Puerto de escucha (UDP)</label><input id=sysPort value="5514" style="max-width:120px"></div>
      <button id=btnSysOn onclick="syslogOn()" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M8 5v14l11-7z' fill='currentColor' stroke='none' /></svg>Iniciar receptor</button>
      <button id=btnSysOff onclick="syslogOff()" class=sec>Detener</button>
      <button id=btnEscenario onclick="syslogEscenario()" title="Lanza una campaña de ataque completa (5 técnicas MITRE) por el motor real — para presentar" style="background:linear-gradient(90deg,#ff5d6e,#ff8a5d);color:#fff;font-weight:700;display:inline-flex;align-items:center;gap:7px"><svg viewBox='0 0 24 24' width=15 height=15 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d='M13 2L3 14h7l-1 8 10-12h-7z' fill='currentColor' stroke='none'/></svg>Lanzar ataque (demo)</button>
      <button onclick="syslogDemo()" class=sec title="Inyecta eventos de ejemplo multivendor sin usar la red">Inyectar ejemplo</button>
      <button onclick="syslogLimpiar()" class=sec title="Vacía el buffer para empezar limpio">Limpiar buffer</button></div>
    <div style="margin-top:10px;display:flex;align-items:center;gap:14px;flex-wrap:wrap">
      <span id=sysEstado style="display:inline-flex;align-items:center;gap:7px;font-weight:700;font-size:13px;color:var(--mut)"><span id=sysDot style="width:9px;height:9px;border-radius:50%;background:#64748b"></span>Detenido</span>
      <span id=msgSyslog class=msg></span></div>
    <div id=sysFuentes style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap"></div>
    <p class=hint style="margin-top:12px"><b>Cómo configurar el envío</b> (reemplaza &lt;IP&gt; por la IP de este equipo):</p>
    <pre style="background:#0b1119;border:1px solid var(--line);border-radius:10px;padding:12px;font-size:11.5px;overflow:auto;color:#9fb3cf"># FortiGate
config log syslogd setting
  set status enable
  set server &lt;IP&gt;
  set port 5514
  set format default
end

# Mikrotik (RouterOS)
/system logging action add name=cyber4 target=remote remote=&lt;IP&gt; remote-port=5514
/system logging add topics=ipsec action=cyber4

# Aruba CX
logging &lt;IP&gt; udp 5514

# VMware ESXi
esxcli system syslog config set --loghost='udp://&lt;IP&gt;:5514'
esxcli system syslog reload</pre>
  </div>

  <!-- MODO API / RESPUESTA -->
  <div class="card hide" id=panelApi>
    <h2>RouterOS API · estado y respuesta</h2>
    <p class=hint>Usa la <b>REST API (RouterOS v7)</b> para traer estado estructurado y,
      sobre todo, <b>bloquear la IP directamente en el router</b> (cierra el ciclo detección→respuesta).
      En el router: <span class=mono>/ip service enable www-ssl</span>.</p>
    <div class=grid2>
      <div><label>Host / IP</label><input id=apiHost placeholder="10.0.30.1"></div>
      <div><label>Puerto (HTTPS)</label><input id=apiPort value="443" style="max-width:120px"></div>
      <div><label>Usuario</label><input id=apiUser placeholder="admin" autocomplete=off></div>
      <div><label>Contraseña</label><input id=apiPass type=password autocomplete=off></div>
    </div>
    <div class=row style="margin-top:4px">
      <button id=btnApi onclick="apiEstado()" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M8 3H5v18h3M16 3h3v18h-3M9 12h6' /></svg>Traer estado por API</button>
      <span id=msgApi class=msg></span></div>
    <p class=hint style="margin-top:10px">Para bloquear por API, abre un incidente en los resultados y usa <b>Bloquear por API</b>.</p>
    <hr style="border:0;border-top:1px solid var(--line);margin:18px 0">
    <h2>FortiGate por API · monitoreo remoto</h2>
    <p class=hint>Cuando alcanzas tu FortiGate (p. ej. por VPN) pero él no te alcanza a ti, <b>Cyber4 le hace pull</b>:
      trae el estado de los túneles IPsec y los eventos VPN, y los analiza. Crea un token en el FGT:
      <b>System → Administrators → Create New → REST API Admin</b> (perfil de solo lectura basta).</p>
    <div class=grid2>
      <div><label>Host / IP del FortiGate</label><input id=fgtHost placeholder="192.168.15.1"></div>
      <div><label>Puerto (HTTPS)</label><input id=fgtPort value="443" style="max-width:120px"></div>
      <div style="grid-column:1/-1"><label>API token (REST API Admin)</label><input id=fgtToken type=password placeholder="token del FortiGate" autocomplete=off></div>
    </div>
    <div class=row style="margin-top:4px">
      <button id=btnFgt onclick="fgtMonitor()" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d='M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z' /></svg>Monitorear FortiGate</button>
      <button id=btnAtacar onclick="atacarReal()" title="Cyber4 lanza un ataque REAL contra tu propio FortiGate desde esta máquina (autorizado)" style="background:linear-gradient(90deg,#ff5d6e,#ff8a5d);color:#fff;font-weight:700;display:inline-flex;align-items:center;gap:7px"><svg viewBox='0 0 24 24' width=14 height=14 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx=12 cy=12 r=9 /><path d='M12 7v5l3 2' /></svg>Atacar mi FortiGate (real)</button>
      <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--mut)"><input type=checkbox id=fgtAuto style="width:auto"> auto-refresco (10s)</label>
      <span id=msgFgt class=msg></span></div>
    <div id=fgtTuneles style="margin-top:12px;display:flex;gap:10px;flex-wrap:wrap"></div>
  </div>

  <div id=resultado></div>
</div>

<script>
const CRED = /*CRED*/;
let charts = [];
function q(s){return document.querySelector(s)}
function esc(s){return (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
const SEVCOL={'Crítica':'#ff5d6c','Alta':'#ffb02e','Media':'#4da3ff','Baja':'#8c9bb8'};
const CATCOL={'escaneo_vpn':'#4da3ff','auth_fallida':'#ffb02e','peer_no_autorizado':'#b98bff',
  'exploit_malformado':'#ff5d6c','negociacion_fallida':'#38c7b8','normal':'#2b3850'};

(function(){ if(CRED.host)q('#host').value=CRED.host;
  if(CRED.usuario)q('#usuario').value=CRED.usuario;
  if(CRED.puerto)q('#puerto').value=CRED.puerto;
  if(CRED.recordar)q('#recordar').checked=true; })();

fetch('/api/ipsec/ejemplos').then(r=>r.json()).then(list=>{
  q('#ejemplo').innerHTML=list.map(f=>`<option value="${f}">${f.replace('.log','').replace(/_/g,' ')}</option>`).join('');
});

let sysTimer=null;
function modo(m){
  const tabs={real:'tabReal',demo:'tabDemo',syslog:'tabSyslog',api:'tabApi'};
  const pans={real:'panelReal',demo:'panelDemo',syslog:'panelSyslog',api:'panelApi'};
  for(const k in tabs)q('#'+tabs[k]).classList.toggle('on',k===m);
  for(const k in pans)q('#'+pans[k]).classList.toggle('hide',k!==m);
  q('#resultado').innerHTML=''; disposeCharts();
  if(m!=='syslog'&&sysTimer){clearInterval(sysTimer);sysTimer=null;}
  if(m!=='api'&&fgtTimer){clearInterval(fgtTimer);fgtTimer=null;}
}
/* ---- Syslog push ---- */
function sysDot(on){const d=q('#sysDot'),e=q('#sysEstado'),b=q('#btnSysOn');
  if(d)d.style.background=on?'#2ddf9b':'#64748b';
  if(d&&on)d.style.boxShadow='0 0 0 4px rgba(45,223,155,.18)';else if(d)d.style.boxShadow='none';
  if(e){e.childNodes[1]&&(e.childNodes[1].nodeValue=on?'Escuchando UDP 5514':'Detenido');e.style.color=on?'#2ddf9b':'var(--mut)';}
  if(b){b.classList.toggle('on',on);b.textContent=on?'● Escuchando':'▶ Iniciar receptor';}}
async function syslogOn(){const puerto=q('#sysPort').value||5514;
  setMsg('#msgSyslog','<span class=spin></span>Arrancando receptor…');
  try{const r=await fetch('/api/ipsec/syslog/iniciar',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({puerto})});
    const d=await r.json();
    if(!d.ok){sysDot(false);setMsg('#msgSyslog','No se pudo abrir el puerto '+puerto+': '+esc(d.error||''),true);return;}
    sysDot(true);setMsg('#msgSyslog','Receptor activo. Ahora envía logs o corre el script de ataque.');
    if(sysTimer)clearInterval(sysTimer);sysTimer=setInterval(syslogPoll,2500);syslogPoll();
  }catch(e){sysDot(false);setMsg('#msgSyslog','Error de red al iniciar: '+e,true);}}
async function syslogOff(){if(sysTimer){clearInterval(sysTimer);sysTimer=null;}
  await fetch('/api/ipsec/syslog/detener',{method:'POST'});sysDot(false);setMsg('#msgSyslog','Receptor detenido.');}
async function syslogDemo(){await fetch('/api/ipsec/syslog/demo',{method:'POST'});
  if(!sysTimer){sysTimer=setInterval(syslogPoll,2500);}syslogPoll();}
async function syslogEscenario(){const b=q('#btnEscenario');if(b){b.disabled=true;b.style.opacity=.6;}
  try{const r=await fetch('/api/demo_total',{method:'POST'});const d=await r.json();
    setMsg('#msgSyslog','⚡ Ataque lanzado · '+(d.ipsec_inyectadas||0)+' eventos IPsec + '+(d.eventos_panel||0)+' en el panel ('+((d.ips||[]).join(', '))+'). Todo el dashboard se llenó.');
  }catch(e){setMsg('#msgSyslog','Error al lanzar escenario: '+e,true);}
  if(!sysTimer){sysTimer=setInterval(syslogPoll,2500);}syslogPoll();
  if(b){b.disabled=false;b.style.opacity=1;}}
async function syslogLimpiar(){await fetch('/api/ipsec/syslog/limpiar',{method:'POST'});
  q('#resultado').innerHTML='';const f=q('#sysFuentes');if(f)f.innerHTML='';syslogPoll();}
const VNOM={fortigate:'FortiGate',mikrotik:'Mikrotik',aruba:'Aruba CX',esxi:'VMware ESXi',cisco:'Cisco',paloalto:'Palo Alto',pfsense:'pfSense',windows:'Windows',strongswan:'strongSwan',generico:'Genérico'};
async function syslogPoll(){const v=q('#sysVendor')?q('#sysVendor').value:'auto';
  const r=await fetch('/api/ipsec/syslog/estado?vendor='+encodeURIComponent(v));const d=await r.json();
  const st=d.receptor||{};if(st.activo!==undefined)sysDot(!!st.activo);
  setMsg('#msgSyslog','recibidas '+(st.recibidas||0)+' · en buffer '+(st.en_buffer||0));
  const fb=q('#sysFuentes');
  if(fb){const ent=Object.entries(d.vendores||{});
    fb.innerHTML=ent.length?'<b style="font-size:12px;color:var(--mut);align-self:center">Fuentes detectadas:</b> '+ent.sort((a,b)=>b[1]-a[1]).map(([k,n])=>`<span style="background:rgba(79,217,255,.14);color:var(--teal);font-weight:700;font-size:12px;border-radius:7px;padding:4px 10px">${esc(VNOM[k]||k)} · ${n} ev</span>`).join(' '):'';}
  if(d.analisis)pintar(d.analisis);}
/* ---- RouterOS API ---- */
async function apiEstado(){const host=q('#apiHost').value.trim(),usuario=q('#apiUser').value.trim();
  if(!host||!usuario){setMsg('#msgApi','Faltan host y usuario.',true);return;}
  q('#btnApi').disabled=true;setMsg('#msgApi','<span class=spin></span>Consultando la API REST…');
  try{const r=await fetch('/api/ipsec/api/estado',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({host,usuario,password:q('#apiPass').value,puerto:q('#apiPort').value||443})});
    const d=await r.json();
    if(!d.ok){setMsg('#msgApi','Error de API: '+esc(d.error||''),true);}
    else{setMsg('#msgApi','OK · '+(d.n_peers_api||0)+' peers activos · '+esc(d.contexto.identidad||''));pintar(d);}
  }catch(e){setMsg('#msgApi','Error de red: '+e,true);}
  q('#btnApi').disabled=false;}
let fgtTimer=null;
async function fgtMonitor(){const host=q('#fgtHost').value.trim(),token=q('#fgtToken').value;
  if(!host||!token){setMsg('#msgFgt','Faltan host y token.',true);return;}
  q('#btnFgt').disabled=true;setMsg('#msgFgt','<span class=spin></span>Conectando al FortiGate…');
  try{const r=await fetch('/api/ipsec/fortigate/monitor',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({host,token,puerto:q('#fgtPort').value||443})});
    const d=await r.json();
    if(!d.ok){setMsg('#msgFgt','Error: '+esc(d.error||''),true);}
    else{const tun=d.tuneles||[];const arriba=tun.filter(t=>t.arriba).length;
      setMsg('#msgFgt','OK · '+tun.length+' túnel(es), '+arriba+' arriba · '+(d.n_lineas||0)+' líneas de log'+(d.fuentes_log?' ['+esc(d.fuentes_log)+']':' [sin logs de evento]')+(d.tuneles_error?' · (sin estado de túneles: '+esc(d.tuneles_error)+')':''));
      const tb=q('#fgtTuneles');
      tb.innerHTML=tun.map(t=>`<span style="background:${t.arriba?'rgba(45,223,155,.14)':'rgba(255,93,110,.14)'};color:${t.arriba?'#2ddf9b':'#ff5d6e'};border-radius:8px;padding:6px 12px;font-size:12.5px;font-weight:700">${esc(t.nombre)} ${t.arriba?'▲ arriba':'▼ abajo'}${t.peer?' · '+esc(t.peer):''}</span>`).join('');
      pintar(d);}
  }catch(e){setMsg('#msgFgt','Error de red: '+e,true);}
  q('#btnFgt').disabled=false;
  const on=q('#fgtAuto')&&q('#fgtAuto').checked;
  if(on&&!fgtTimer)fgtTimer=setInterval(fgtMonitor,10000);
  if(!on&&fgtTimer){clearInterval(fgtTimer);fgtTimer=null;}}
async function atacarReal(){const b=q('#btnAtacar');const host=q('#fgtHost').value.trim()||'192.168.15.1';
  const puerto=q('#fgtPort').value||4443;
  const gateway=prompt('Gateway SSL-VPN de tu FortiClient (IP:puerto) — ahí se genera el "SSL VPN login fail" real.\nEjemplo: 186.96.185.79:7200','186.96.185.79:7200');
  if(gateway===null)return;
  const vpn_user=prompt('Tu usuario de VPN (para que el intento sea realista):','p.suazo')||'p.suazo';
  if(!confirm('Cyber4 lanzará un ataque REAL (fuerza bruta de login SSL-VPN + escaneo) contra TU FortiGate.\n\nGateway SSL-VPN: '+gateway+'\nSolo equipo propio autorizado. ¿Continuar?'))return;
  if(b){b.disabled=true;b.style.opacity=.6;}
  setMsg('#msgFgt','<span class=spin></span>Atacando el SSL-VPN '+esc(gateway)+'… (fuerza bruta + escaneo)');
  try{const r=await fetch('/api/atacar_real',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({host,puerto,usuario:'admin',gateway,vpn_user})});const d=await r.json();
    setMsg('#msgFgt', d.ok?('🎯 '+esc(d.mensaje)):('Error: '+esc(d.error||'')));
    // tras el ataque, monitorea para ver si el FGT reenvió algo
    if(q('#fgtToken').value){setTimeout(fgtMonitor,6000);}
  }catch(e){setMsg('#msgFgt','Error de red: '+e,true);}
  if(b){b.disabled=false;b.style.opacity=1;}}
function bloquearApi(ip,btn){const host=q('#apiHost').value.trim(),usuario=q('#apiUser').value.trim();
  if(!host||!usuario){alert('Primero carga el estado en la pestaña API (host/usuario/clave).');return;}
  if(btn){btn.disabled=true;btn.textContent='Bloqueando…';}
  fetch('/api/ipsec/api/bloquear',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({host,usuario,password:q('#apiPass').value,puerto:q('#apiPort').value||443,ip})})
   .then(r=>r.json()).then(d=>{if(btn){btn.disabled=false;
     if(d.ok){btn.innerHTML="<svg viewBox='0 0 24 24' width=13 height=13 fill=none stroke=currentColor stroke-width=2.4 stroke-linecap=round stroke-linejoin=round><path d='M20 6L9 17l-5-5' /></svg>Bloqueada en el router";btn.style.background='#2ddf9b';btn.style.color='#04121a';}
     else{btn.textContent='Error: '+(d.error||'');}}});}
function setMsg(el,t,err){q(el).innerHTML=t; q(el).className=err?'err':'msg';}
function disposeCharts(){charts.forEach(c=>{try{c.dispose()}catch(e){}}); charts=[];}

async function conectar(){
  const host=q('#host').value.trim(), usuario=q('#usuario').value.trim();
  if(!host||!usuario){setMsg('#msgReal','Faltan host y usuario.',true);return;}
  q('#btnGo').disabled=true; setMsg('#msgReal','<span class=spin></span>Conectando por SSH y trayendo los logs de IPsec…');
  try{
    const r=await fetch('/api/ipsec/pull',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({host,usuario,password:q('#password').value,puerto:q('#puerto').value||22,recordar:q('#recordar').checked})});
    const d=await r.json();
    if(d.error){setMsg('#msgReal','<svg viewBox="0 0 24 24" width=13 height=13 style="vertical-align:-2px" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M12 3l9 16H3zM12 9v4M12 16.5h.01" /></svg> '+esc(d.error),true);} else {setMsg('#msgReal','Fuente: '+esc(d.fuente));}
    pintar(d);
  }catch(e){setMsg('#msgReal','Error de red: '+e,true);}
  q('#btnGo').disabled=false;
}
async function demo(){
  setMsg('#msgDemo','<span class=spin></span>Analizando escenario…');
  const r=await fetch('/api/ipsec/demo?f='+encodeURIComponent(q('#ejemplo').value));
  const d=await r.json(); setMsg('#msgDemo','Fuente: '+esc(d.fuente||'')); pintar(d);
}

function gaugeOpt(v){return{series:[{type:'gauge',min:0,max:100,radius:'96%',center:['50%','58%'],
  progress:{show:true,width:12,itemStyle:{color:v>=70?'#35d08a':v>=40?'#ffb02e':'#ff5d6c'}},
  axisLine:{lineStyle:{width:12,color:[[1,'#1c2840']]}},axisTick:{show:false},splitLine:{show:false},
  axisLabel:{show:false},pointer:{width:4,itemStyle:{color:'#cfe'}},
  anchor:{show:true,size:10,itemStyle:{color:'#cfe'}},
  detail:{valueAnimation:true,fontSize:30,color:'#e9eff8',offsetCenter:[0,'32%'],formatter:'{value}'},
  title:{show:false},data:[{value:v}]}]};}

function pintar(d){
  disposeCharts();
  if(d.error){q('#resultado').innerHTML=''; return;}
  const s=d.stats, ctx=d.contexto||{}, ips=d.incidentes.map(i=>i.ip);
  // peers
  const peersRows=(d.peers||[]).map(p=>`<tr><td><svg viewBox='0 0 24 24' width=13 height=13 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><rect x=5 y=11 width=14 height=9 rx=2 /><path d='M8 11V7a4 4 0 0 1 8 0v4' /></svg> ${esc(p.remote)}</td>
    <td><span class=dot style="background:${p.state==='established'?'#35d08a':'#ffb02e'}"></span>${esc(p.state)}</td>
    <td>${esc(p.uptime)}</td><td>${esc(p.side||'—')}</td></tr>`).join('');
  const peersCard=(d.peers&&d.peers.length)?`<div class=card><h2>Túneles IPsec activos (${d.peers.length})</h2>
    <table><tr><th>Peer remoto</th><th>Estado</th><th>Uptime</th><th>Rol</th></tr>${peersRows}</table></div>`:'';
  // mitre
  let mitre='';
  for(const [c,v] of Object.entries(d.mitre||{}))
    mitre+=`<div class=mitre><b>${esc(c)}</b> — ${esc(v[0])}<br><span class=msg>${esc(v[1])}</span></div>`;
  // incidentes
  let incs=d.incidentes.map((i,idx)=>{
    const col=SEVCOL[i.severidad]||'#888';
    const recs=(i.recomendacion||[]).map(x=>`<li>${esc(x)}</li>`).join('');
    const evid=(i.evidencia||[]).slice(0,12).map(e=>`<tr><td>${esc(e.tiempo)}</td>
      <td><span class=tag>${esc(e.categoria)}</span></td><td class=msg>${esc(e.mensaje)}</td></tr>`).join('');
    const tecs=(i.tecnicas||[]).map(c=>`<span class=tag>${esc(c)}</span>`).join('');
    return `<div class=inc style="border-left-color:${col}">
      <h3 onclick="document.getElementById('det${idx}').classList.toggle('open')">
        <span><svg viewBox='0 0 24 24' width=13 height=13 style='vertical-align:-2px;' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><circle cx=12 cy=12 r=9 /><path d='M3 12h18M12 3c2.6 2.4 4 5.6 4 9s-1.4 6.6-4 9c-2.6-2.4-4-5.6-4-9s1.4-6.6 4-9z' /></svg> ${esc(i.ip)} ${tecs}</span>
        <span class=pill style="background:${col}22;color:${col};border:1px solid ${col}">${esc(i.severidad)}</span></h3>
      <div class=meta>${i.eventos} eventos · ${esc(i.tipos.join(', '))} · MITRE ${esc(i.mitre)} · confianza ${esc(i.confianza)} · puertos ${esc((i.puertos||[]).join(', ')||'—')}</div>
      <div class=det id=det${idx}>
        <div class=row style="gap:10px;margin-bottom:10px"><button class=sec onclick="bloquearIp('${i.ip}',this)" style="background:#ff5d6e;color:#fff;display:inline-flex;align-items:center;gap:6px"><svg viewBox='0 0 24 24' width=13 height=13 fill=none stroke=currentColor stroke-width=2><circle cx=12 cy=12 r=9 /><path d='M5.6 5.6l12.8 12.8' /></svg>Bloquear ${esc(i.ip)}</button>
          <button class=sec onclick="location.href='/api/ipsec/reglas?ip=${encodeURIComponent(i.ip)}'" style='display:inline-flex;align-items:center;gap:6px'><svg viewBox='0 0 24 24' width=13 height=13 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d='M12 3v12M8 11l4 4 4-4M4 19h16' /></svg>Reglas RouterOS</button>
          <button class=sec onclick="bloquearApi('${i.ip}',this)" style="background:#4fd9ff;color:#04121a;display:inline-flex;align-items:center;gap:6px"><svg viewBox='0 0 24 24' width=13 height=13 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d='M8 3H5v18h3M16 3h3v18h-3M9 12h6' /></svg>Bloquear por API</button>
          <button class=sec onclick="verComandos('${i.ip}')" style='display:inline-flex;align-items:center;gap:6px'><svg viewBox='0 0 24 24' width=13 height=13 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d='M8 9l3 3-3 3M13 15h3' /><rect x=3 y=4 width=18 height=16 rx=2 /></svg>Comandos de bloqueo (multivendor)</button></div>
        <b style="color:${col}">Recomendaciones de mitigación</b><ul>${recs}</ul>
        <b style="color:${col}">Evidencia (muestras del log)</b>
        <table><tr><th>Hora</th><th>Tipo</th><th>Mensaje</th></tr>${evid}</table>
      </div></div>`;
  }).join('');
  if(!d.incidentes.length) incs='<div class=card><b style="color:#35d08a;display:inline-flex;align-items:center;gap:6px"><svg viewBox="0 0 24 24" width=15 height=15 fill=none stroke=currentColor stroke-width=2.4 stroke-linecap=round stroke-linejoin=round><path d="M20 6L9 17l-5-5" /></svg>Sin incidentes.</b> No se detectaron intrusiones IPsec en estos logs.</div>';
  const reglas = ips.length? `<button class=sec onclick="location.href='/api/ipsec/reglas?${ips.map(ip=>'ip='+encodeURIComponent(ip)).join('&')}'" style='display:inline-flex;align-items:center;gap:7px'><svg viewBox='0 0 24 24' width=14 height=14 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d='M12 3v12M8 11l4 4 4-4M4 19h16' /></svg>Descargar reglas de bloqueo (RouterOS)</button>`:'';
  const tunnelCard = buildTunnel(d);
  const atkips=d.incidentes.map(i=>i.ip);
  const loglines=d.log||[];
  const logCard=loglines.length?`<div class=card>
    <h2>Log analizado · ${loglines.length} líneas <span style="color:var(--mut);font-weight:400;font-size:12px">· datos reales recibidos del router</span></h2>
    <div style="background:#05070c;border:1px solid var(--line);border-radius:12px;padding:12px 14px;max-height:340px;overflow:auto;font-family:'JetBrains Mono',ui-monospace,Menlo,monospace;font-size:12px;line-height:1.75">
    ${loglines.map((l,n)=>{const atk=atkips.some(ip=>ip&&l.indexOf(ip)>=0)||/error|fail|malformed|denied|no proposal|unauthor/i.test(l);
      return `<div style="white-space:nowrap;color:${atk?'#ff93a0':'#79b89f'}"><span style="color:#48607d">${String(n+1).padStart(4,' ')}</span>  ${esc(l)}</div>`;}).join('')}
    </div>
    <p class=hint style="margin-top:8px">En rojo, las líneas que dispararon una detección. Es el log tal cual se recibió — nada inventado.</p></div>`:'';

  q('#resultado').innerHTML=`
    <div class=card>
      <div class=topline>
        <h2 style="margin:0">Resultado</h2>
        <span class=estado style="background:${d.estado_color}">${esc(d.estado)}</span>
        <span class=msg>Router <b style="color:#e9eff8">${esc(ctx.identidad||'—')}</b> · ${ctx.n_tuneles!=null?(ctx.n_peers||0)+' de '+ctx.n_tuneles+' túneles arriba':(ctx.n_peers||0)+' túneles activos'}</span>
        <span style="margin-left:auto">${reglas}</span>
      </div>
      <div class=kpis>
        <div class=kpi><b>${s.procesados}</b><span>Eventos IPsec</span></div>
        <div class=kpi><b style="color:#ffb02e">${s.eventos_ataque}</b><span>Eventos de ataque</span></div>
        <div class=kpi><b>${s.incidentes}</b><span>Incidentes</span></div>
        <div class=kpi><b style="color:#ff5d6c">${s.criticos}</b><span>Críticos</span></div>
        <div class=kpi><b>${ctx.n_peers||0}</b><span>Peers activos</span></div>
        <div class=kpi><b>${d.tasa}%</b><span>Tasa de ataque</span></div>
      </div>
      <div class=charts>
        <div class=chart><h3>Salud de la VPN</h3><div class=ch id=cSalud></div></div>
        <div class=chart><h3>Actividad IPsec en el tiempo</h3><div class=ch id=cSerie></div></div>
        <div class=chart><h3>Tipos de evento de ataque</h3><div class=ch id=cTipos></div></div>
        <div class=chart><h3>Top IPs atacantes</h3><div class=ch id=cTop></div></div>
      </div>
    </div>
    ${tunnelCard}
    ${peersCard}
    ${mitre?`<div class=card><h2>Técnicas MITRE ATT&CK detectadas</h2>${mitre}</div>`:''}
    ${incs}
    ${logCard}`;

  dibujarCharts(d);
}

function verComandos(ip){fetch('/api/responder/catalogo?ip='+encodeURIComponent(ip)).then(r=>r.json()).then(d=>{
  const V=d.vendores||{};const keys=Object.keys(V);
  let ov=document.getElementById('cmdOv');if(ov)ov.remove();
  ov=document.createElement('div');ov.id='cmdOv';
  ov.style.cssText='position:fixed;inset:0;background:rgba(2,6,14,.72);z-index:9999;display:flex;align-items:center;justify-content:center;padding:20px';
  const opts=keys.map(k=>`<option value="${k}">${esc(V[k].nombre)}</option>`).join('');
  ov.innerHTML=`<div style="background:var(--card);border:1px solid var(--line);border-radius:16px;max-width:680px;width:100%;padding:20px;max-height:85vh;overflow:auto">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px"><b style="font-size:16px">Comandos de bloqueo · <span class=mono>${esc(ip)}</span></b>
      <span onclick="document.getElementById('cmdOv').remove()" style="cursor:pointer;color:var(--mut);font-size:20px">&times;</span></div>
    <p class=hint style="margin:0 0 10px">Elige el fabricante del equipo donde quieres bloquear. Cópialo y pégalo en su consola. Cyber4 es multivendor: funciona en cualquiera.</p>
    <select id=cmdVendor onchange="cmdShow('${esc(ip)}')" style="max-width:260px;margin-bottom:10px">${opts}</select>
    <pre id=cmdPre style="background:#0b1119;border:1px solid var(--line);border-radius:10px;padding:14px;font-size:12.5px;overflow:auto;color:#cfe0f5;white-space:pre-wrap"></pre>
    <button class=sec onclick="cmdCopy()" style="margin-top:8px">Copiar</button></div>`;
  document.body.appendChild(ov);window._cmdCat=V;cmdShow(ip);});}
function cmdShow(ip){const k=document.getElementById('cmdVendor').value;const V=window._cmdCat||{};
  document.getElementById('cmdPre').textContent=(V[k]?V[k].comandos.join('\n'):'');}
function cmdCopy(){const t=document.getElementById('cmdPre').textContent;navigator.clipboard&&navigator.clipboard.writeText(t);}
function bloquearIp(ip,btn){fetch('/api/bloquear?ip='+encodeURIComponent(ip)).then(r=>r.json()).then(d=>{if(btn){btn.innerHTML="<svg viewBox='0 0 24 24' width=13 height=13 fill=none stroke=currentColor stroke-width=2.4 stroke-linecap=round stroke-linejoin=round><path d='M20 6L9 17l-5-5' /></svg>"+ip+' bloqueada';btn.style.background='#2ddf9b';btn.style.color='#04121a';}});}
function buildTunnel(d){
  const ctx=d.contexto||{};
  const p0=(d.peers&&d.peers[0])||{};
  const peer=p0.remote||'Oficina / peer';
  const peerNom=(p0.nombre&&p0.nombre.trim())||'Oficina';
  const router=ctx.identidad||'Mi router';
  const AC='#4fd9ff', EN='#2ddf9b', BL='#5b9bff', RD='#ff5d6e';
  const hint=(d.peers&&d.peers.length)
    ? `Tus datos salen en claro de la LAN, <b>${esc(router)}</b> los <b style="color:${EN}">cifra (ESP)</b> y viajan por el túnel <b style="color:${EN}">${esc(peerNom)}</b> hasta el otro extremo (${esc(peer)}). Los intentos de intrusión chocan con el firewall y no entran al túnel.`
    : `Tus datos salen en claro de la LAN, el router los <b style="color:${EN}">cifra (ESP)</b> y viajan por un túnel seguro hasta el otro extremo. Los intentos de intrusión chocan con el firewall y no entran al túnel.`;
  const atks=(d.incidentes||[]).slice(0,3);
  const ax=[430,515,600];
  const pkM=(id,c,n,dur,rev)=>{let o='';for(let k=0;k<n;k++){const kp=rev?'keyPoints="1;0" keyTimes="0;1" calcMode="linear"':'';o+=`<circle r=4 fill="${c}" filter="url(#g2)"><animateMotion dur="${dur}s" begin="${(k*dur/n).toFixed(2)}s" repeatCount="indefinite" ${kp}><mpath xlink:href="#${id}" href="#${id}" /></animateMotion></circle>`;}return o;};
  const pkP=(path,c,n,dur)=>{let o='';for(let k=0;k<n;k++)o+=`<circle r=3.4 fill="${c}" filter="url(#g2)"><animateMotion dur="${dur}s" begin="${(k*dur/n).toFixed(2)}s" repeatCount="indefinite" path="${path}" /></circle>`;return o;};
  let attackers='';
  atks.forEach((i,k)=>{const x=ax[k]||430,y=276,col=SEVCOL[i.severidad]||RD,id='atk'+k;
    attackers+=`<path id="${id}" d="M${x} ${y-12} Q ${x} 210 300 174" fill=none stroke="${col}" stroke-width="1.2" stroke-dasharray="4 5" opacity=".4" />
      <polygon points="${x},${y-12} ${x+9},${y+6} ${x-9},${y+6}" fill="${col}22" stroke="${col}" stroke-width="1.4" />
      <text x="${x}" y="${y+20}" fill="${col}" font-size="10" text-anchor="middle">${esc(i.ip)}</text>
      <circle r=3.2 fill="${col}" filter="url(#g2)"><animateMotion dur="1.6s" begin="${(k*0.4).toFixed(2)}s" repeatCount="indefinite" keyPoints="0;0.8" keyTimes="0;1" calcMode="linear"><mpath xlink:href="#${id}" href="#${id}" /></animateMotion></circle>`;});
  const drop=atks.length?`<g><circle cx="300" cy="150" r="13" fill="#ff5d6e22" stroke="${RD}" stroke-width="1.5" /><path d="M296 146l8 8M304 146l-8 8" stroke="${RD}" stroke-width="2" stroke-linecap="round" /><text x="300" y="120" fill="#ff93a0" font-size="10" text-anchor="middle">DROP</text></g>`:'';
  return `<div class=card>
   <h2>Viaje de los paquetes IPsec</h2>
   <p class=hint>${hint}</p>
   <div class=tunnel-wrap>
   <svg viewBox="0 0 1000 320" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" style="width:100%;height:auto">
     <defs>
       <linearGradient id="tg" x1=0 y1=0 x2=1 y2=0><stop offset=0 stop-color="${AC}" /><stop offset=1 stop-color="${EN}" /></linearGradient>
       <filter id="g2" x=-60% y=-60% width=220% height=220%><feGaussianBlur stdDeviation="2.4" result="b" /><feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
     </defs>
     <path id="tun" d="M266 150 C440 52 560 52 734 150" fill=none stroke="url(#tg)" stroke-width="22" opacity=".14" stroke-linecap="round" />
     <path d="M266 150 C440 52 560 52 734 150" fill=none stroke="url(#tg)" stroke-width="1.6" stroke-dasharray="7 9" class="flow" />
     <g><rect x="482" y="34" width="36" height="24" rx="6" fill="#0e1420" stroke="${EN}" stroke-width="1.4" /><path d="M491 44 a9 9 0 0 1 18 0 v3" fill=none stroke="${EN}" stroke-width="1.5" /><rect x="494" y="44" width="12" height="9" rx="2" fill="${EN}" /><text x="500" y="82" fill="var(--mut)" font-size="11" text-anchor="middle">ESP · IKEv2 · AES-256</text></g>
     <g><rect x="34" y="128" width="54" height="44" rx="9" fill="var(--card2)" stroke="var(--line)" /><text x="61" y="155" fill="#9fb3cf" font-size="11" text-anchor="middle">LAN</text><text x="61" y="190" fill="var(--mut)" font-size="11" text-anchor="middle">Tu red</text></g>
     <path id="l1" d="M88 150 H230" stroke="var(--line)" stroke-width="1.6" opacity=".5" />
     <g><rect x="230" y="122" width="62" height="56" rx="10" fill="var(--card2)" stroke="url(#tg)" stroke-width="1.7" /><g transform="translate(245 134) scale(1.35)" stroke="#4fd9ff" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="12" width="18" height="8" rx="2" /><path d="M11 16h6" /><path d="M7 16h0" stroke-width="2.4" /><path d="M8 12V8M16 12V8M6 6l2 2M18 6l-2 2" /></g><text x="261" y="200" fill="#c7d4e6" font-size="10.5" text-anchor="middle">${esc(router)}</text></g>
     ${drop}
     <text x="500" y="150" fill="#44546f" font-size="12" text-anchor="middle">internet</text>
     <ellipse cx="500" cy="150" rx="150" ry="8" fill=none stroke="#17202e" stroke-dasharray="3 7" />
     <g><rect x="708" y="122" width="62" height="56" rx="10" fill="var(--card2)" stroke="url(#tg)" stroke-width="1.7" /><g transform="translate(723 134) scale(1.35)" stroke="#2ddf9b" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="3" width="14" height="18" rx="1.5" /><path d="M9 7h2M13 7h2M9 11h2M13 11h2M10 21v-3h4v3" /></g><text x="739" y="200" fill="#c7d4e6" font-size="10.5" text-anchor="middle">${esc(peerNom)}</text></g>
     <path id="l2" d="M770 150 H912" stroke="var(--line)" stroke-width="1.6" opacity=".5" />
     <g><rect x="912" y="128" width="54" height="44" rx="9" fill="var(--card2)" stroke="var(--line)" /><text x="939" y="155" fill="#9fb3cf" font-size="11" text-anchor="middle">LAN</text><text x="939" y="190" fill="var(--mut)" font-size="10" text-anchor="middle">${esc(peer)}</text></g>
     ${pkP('M88 150 H230', BL, 3, 2.0)}
     ${pkM('tun', EN, 3, 2.6, false)}${pkM('tun', AC, 3, 2.6, true)}
     ${pkP('M912 150 H770', BL, 3, 2.0)}
     ${attackers}
   </svg></div>
   <div class=row style="gap:18px;margin-top:10px">
     <span class=msg><span class=dot style="background:${BL}"></span>Tráfico en claro (LAN)</span>
     <span class=msg><span class=dot style="background:${EN}"></span>Cifrado en el túnel (ESP)</span>
     ${atks.length?`<span class=msg><span class=dot style="background:${RD}"></span>Intrusión bloqueada en el firewall</span>`:''}
   </div>
  </div>`;
}

function dibujarCharts(d){
  if(typeof echarts==='undefined') return;
  const mk=(id,opt)=>{const el=document.getElementById(id);if(!el)return;
    const c=echarts.init(el,null,{renderer:'canvas'});c.setOption(opt);charts.push(c);};
  const base={grid:{left:40,right:16,top:20,bottom:28},
    textStyle:{color:'#8ba0bd'},tooltip:{trigger:'axis',backgroundColor:'#0e1726',borderColor:'#223049',textStyle:{color:'#e9eff8'}}};
  // salud
  mk('cSalud',gaugeOpt(d.salud));
  // serie temporal
  const se=d.agg.serie;
  mk('cSerie',Object.assign({},base,{tooltip:{trigger:'axis',backgroundColor:'#0e1726',borderColor:'#223049',textStyle:{color:'#e9eff8'}},
    legend:{data:['Normal','Ataque'],textStyle:{color:'#8ba0bd'},top:0,right:0},
    xAxis:{type:'category',data:se.labels,axisLine:{lineStyle:{color:'#223049'}},axisLabel:{fontSize:9,interval:Math.ceil(se.labels.length/6)}},
    yAxis:{type:'value',splitLine:{lineStyle:{color:'#1a2740'}}},
    series:[
      {name:'Normal',type:'line',smooth:true,symbol:'none',areaStyle:{color:'#1aa89a22'},lineStyle:{color:'#1aa89a',width:2},data:se.normal},
      {name:'Ataque',type:'line',smooth:true,symbol:'none',areaStyle:{color:'#ff5d6c22'},lineStyle:{color:'#ff5d6c',width:2},data:se.ataque}]}));
  // tipos (dona)
  const cats=Object.entries(d.agg.categorias).filter(([k])=>k!=='normal');
  mk('cTipos',{tooltip:{trigger:'item',backgroundColor:'#0e1726',borderColor:'#223049',textStyle:{color:'#e9eff8'}},
    legend:{type:'scroll',bottom:0,textStyle:{color:'#8ba0bd',fontSize:11}},
    series:[{type:'pie',radius:['45%','72%'],center:['50%','44%'],avoidLabelOverlap:true,
      itemStyle:{borderColor:'#0f1826',borderWidth:2},label:{show:false},
      data: cats.length? cats.map(([k,v])=>({name:k.replace(/_/g,' '),value:v,itemStyle:{color:CATCOL[k]||'#4da3ff'}}))
                       : [{name:'sin ataques',value:1,itemStyle:{color:'#2b3850'}}]}]});
  // top ips (barras horizontales)
  const top=d.agg.top_ips;
  mk('cTop',Object.assign({},base,{grid:{left:110,right:20,top:12,bottom:24},
    tooltip:{trigger:'axis',axisPointer:{type:'shadow'},backgroundColor:'#0e1726',borderColor:'#223049',textStyle:{color:'#e9eff8'}},
    xAxis:{type:'value',splitLine:{lineStyle:{color:'#1a2740'}}},
    yAxis:{type:'category',data:top.map(t=>t[0]).reverse(),axisLabel:{fontSize:11,color:'#c7d4e6'},axisLine:{lineStyle:{color:'#223049'}}},
    series:[{type:'bar',data:top.map(t=>t[1]).reverse(),barWidth:'55%',
      itemStyle:{color:'#ff5d6c',borderRadius:[0,5,5,0]}}]}));
  if(!top.length){const el=document.getElementById('cTop');if(el)el.innerHTML='<p class=msg style="text-align:center;margin-top:90px">Sin IPs atacantes</p>';}
}
window.addEventListener('resize',()=>charts.forEach(c=>{try{c.resize()}catch(e){}}));
</script>
</body></html>"""
