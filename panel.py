# -*- coding: utf-8 -*-
"""
Cyber4 · app unificada (SOC) — consola de operaciones
=====================================================
Producto SOC con barra lateral de secciones, iconos de línea, tema grafito
profesional (acento cyan) + modo claro, y datos en movimiento: contadores
animados, flujo de eventos en vivo, sparklines, consola animada, mapa mundial.

Secciones: Resumen · Mapa de amenazas · Tráfico web · VPN/IPsec · MITRE ·
Consola en vivo · Cómo funciona. Consume /api/panel.
"""
from flask import request, jsonify, Response, send_file
import os, sys
import geoip


def _recurso(nombre):
    """Resuelve un archivo de datos en desarrollo y empaquetado (PyInstaller)."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, nombre)


def _snapshot_real():
    """Construye el panel SOLO con datos reales (syslog), mismo formato que el demo.

    En modo REAL no hay nada simulado: si no han llegado logs de tus equipos,
    los contadores están en cero. Cuando llegan, el dashboard se llena de verdad.
    """
    import colectores, mitigacion, motor
    from collections import Counter
    r = colectores.SYSLOG.analizar(vendor="auto")
    st = r["stats"]
    NOMBRE_DEV = {"mikrotik": "Mikrotik", "fortigate": "FortiGate", "aruba": "Aruba CX",
                  "esxi": "VMware ESXi", "cisco": "Cisco", "paloalto": "Palo Alto",
                  "pfsense": "pfSense", "windows": "Windows", "strongswan": "strongSwan",
                  "generico": "Equipo"}
    # activos = TUS equipos reales (los que mandan syslog), por su IP de origen
    fuentes_ip = r["contexto"].get("fuentes_ip", {})
    try:
        import inventario
        inv = inventario.cargar()
    except Exception:
        inv = {}
    ip2dev = {d.get("ip"): n for n, d in inv.items() if d.get("ip")}
    activos_real = []
    for ip, cnt in sorted(fuentes_ip.items(), key=lambda x: -x[1]):
        nombre = ip2dev.get(ip) or ip        # nombre del inventario o la IP
        activos_real.append({"nombre": nombre, "ip": ip, "peticiones": cnt,
                             "ataques": 0, "incidentes": 0, "criticos": 0,
                             "salud": 100, "estado": "Sensando"})
    if not activos_real:                      # fallback: por fabricante detectado
        for v, cnt in r["contexto"].get("vendores", {}).items():
            activos_real.append({"nombre": NOMBRE_DEV.get(v, v), "peticiones": cnt,
                                 "ataques": 0, "incidentes": 0, "criticos": 0,
                                 "salud": 100, "estado": "Sensando"})

    def mapinc(i):
        rec = i.get("recomendacion", [])
        if not isinstance(rec, list):
            rec = [rec] if rec else []
        return {"ip": i["ip"], "sev": i["severidad"], "ev": i["eventos"],
                "conf": i.get("confianza", "Media"), "tipos": i.get("tipos", []),
                "tecnicas": i.get("tecnicas", []), "mitre": i.get("mitre", ""),
                "servidor": i.get("servidor", "externo"), "rutas": i.get("puertos", []),
                "recs": rec, "evidencia": i.get("evidencia", [])}

    incidentes = [mapinc(i) for i in r["incidentes"]]
    por_tipo = Counter()
    tecs = set()
    for i in incidentes:
        for t in i["tipos"]:
            por_tipo[t] += 1
        for t in i["tecnicas"]:
            tecs.add(t)
    MX = [("Reconocimiento", "T1595", "Escaneo activo", "escaneo_vpn"),
          ("Acceso inicial", "T1110", "Fuerza bruta", "auth_fallida"),
          ("Acceso inicial", "T1190", "Exploit de servicio público", "exploit_malformado"),
          ("Acceso inicial", "T1133", "Servicio remoto externo", "peer_no_autorizado"),
          ("Impacto", "T1499", "Denegación de servicio", "negociacion_fallida")]
    desc = getattr(motor, "MITRE_DESC", {})
    mitre = [{"tactica": t, "tecnica": tec, "nombre": n, "observado": tec in tecs,
              "desc": (desc.get(tec, ("", ""))[1] if isinstance(desc.get(tec), tuple) else "")}
             for t, tec, n, _c in MX]
    crit = sum(1 for i in incidentes if i["sev"] == "Crítica")
    health = max(5, 100 - crit * 18 - (len(incidentes) - crit) * 7)
    bloq = sorted(getattr(mitigacion, "BLOQUEADAS", []) or [])
    rec_st = colectores.SYSLOG.estado()
    return {"stats": {"procesados": st["procesados"], "ataques": st["eventos_ataque"],
                      "incidentes": len(incidentes), "criticos": crit,
                      "ips": len({i["ip"] for i in incidentes}), "health": health},
            "incidentes": incidentes, "por_tipo": dict(por_tipo), "timeline": [],
            "anomalas": [], "feed": [], "mitre": mitre, "activos": activos_real,
            "bloqueadas": bloq, "recibidas": rec_st.get("recibidas", 0),
            "receptor_activo": rec_st.get("activo", False),
            "vendores": r["contexto"].get("vendores", {})}


def registrar(app, vivo):

    @app.route("/")
    def landing():
        return Response(_LANDING, mimetype="text/html")

    @app.route("/app")
    def panel_home():
        theme = request.args.get("theme", "")
        html = _PAGINA
        if theme in ("light", "dark"):
            html = html.replace("<html lang=es>", f"<html lang=es data-theme={theme}>")
        return Response(html, mimetype="text/html")

    @app.route("/world.json")
    def world_json():
        return send_file(_recurso("world.json"))

    @app.route("/media/<path:nombre>")
    def media(nombre):
        import os
        ruta = _recurso(os.path.join("media", os.path.basename(nombre)))
        if os.path.exists(ruta):
            return send_file(ruta)
        return ("no encontrado", 404)

    @app.route("/api/panel")
    def api_panel():
        real = not getattr(vivo, "sim_on", True)
        data = _snapshot_real() if real else vivo.snapshot()
        geo = geoip.puntos_de_incidentes(data.get("incidentes", []))
        try:
            import inventario
            for i in data.get("incidentes", []):
                inventario.enriquecer_incidente(i)
            inv = inventario.cargar()
        except Exception:
            inv = {}
        return jsonify({"web": data, "geo": geo, "sede": geoip.SEDE,
                        "inventario": inv, "modo": "real" if real else "demo"})

    @app.route("/api/modo", methods=["GET", "POST"])
    def api_modo():
        if request.method == "POST":
            d = request.get_json(force=True, silent=True) or {}
            if d.get("modo") == "real":
                vivo.modo_real()
            else:
                vivo.modo_demo()
        return jsonify({"modo": "demo" if getattr(vivo, "sim_on", True) else "real"})

    @app.route("/api/inventario", methods=["GET", "POST"])
    def api_inventario():
        import inventario
        if request.method == "POST":
            d = request.get_json(force=True, silent=True) or {}
            ok = inventario.guardar(d)
            return jsonify({"ok": ok, "inventario": inventario.cargar()})
        return jsonify({"inventario": inventario.cargar()})


_PAGINA = r"""<!doctype html><html lang=es><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Cyber4 · SOC</title>
<script src="/echarts.min.js"></script>
<style>
:root{--bg:#080a0f;--bg2:#0b0d13;--panel:#0e1119;--panel2:#0c0e15;--elev:#141824;
--line:#1a1f2b;--line2:#273041;--ink:#f3f6fb;--ink2:#c7d1e0;--mut:#7c8798;
--acc:#4fd9ff;--acc2:#22d3ee;--accSoft:rgba(79,217,255,.12);
--red:#ff5d6e;--amb:#ffb340;--grn:#34d399;--blue:#5b9bff;--vio:#a78bfa;
--sh:0 10px 30px -18px rgba(0,0,0,.7)}
:root[data-theme=light]{--bg:#f3f6fb;--bg2:#ffffff;--panel:#ffffff;--panel2:#f6f8fc;--elev:#ffffff;
--line:#e7ebf3;--line2:#d6dde9;--ink:#0c1220;--ink2:#2a3650;--mut:#64718a;
--acc:#0aa8d6;--acc2:#0891b2;--accSoft:rgba(10,168,214,.10);
--red:#e23b50;--amb:#c7820b;--grn:#0ea06b;--blue:#2f6fe0;--sh:0 10px 28px -20px rgba(20,40,80,.3)}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter','Segoe UI',system-ui,Arial;color:var(--ink);min-height:100vh;display:flex;
background:radial-gradient(900px 500px at 82% -8%,rgba(79,217,255,.07),transparent),var(--bg);
-webkit-font-smoothing:antialiased;transition:background .25s}
::-webkit-scrollbar{width:9px;height:9px}::-webkit-scrollbar-thumb{background:var(--line2);border-radius:6px}
a{text-decoration:none;color:inherit}
/* sidebar */
.side{width:236px;flex-shrink:0;background:var(--bg2);border-right:1px solid var(--line);
display:flex;flex-direction:column;padding:16px 12px;gap:3px;position:sticky;top:0;height:100vh;overflow:auto}
.logo{display:flex;align-items:center;gap:11px;padding:4px 8px 16px;cursor:pointer}
.logo .mk{width:34px;height:34px;color:var(--acc);flex-shrink:0}
.logo b{font-size:17px;letter-spacing:.3px;font-weight:800}.logo .tg{font-size:9.5px;color:var(--mut);letter-spacing:1.4px;font-weight:600}
.grp{font-size:10px;color:var(--mut);font-weight:700;letter-spacing:1.2px;padding:14px 10px 6px;text-transform:uppercase}
.item{display:flex;align-items:center;gap:12px;padding:9px 11px;border-radius:10px;color:var(--mut);
font-size:13.5px;font-weight:500;cursor:pointer;transition:.14s;position:relative}
.item .ic{width:19px;height:19px;flex-shrink:0;display:grid;place-items:center}
.item .ic svg{width:19px;height:19px;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
.item:hover{background:var(--panel);color:var(--ink)}
.item.on{background:var(--accSoft);color:var(--acc);font-weight:600}
.item.on::before{content:"";position:absolute;left:-12px;top:8px;bottom:8px;width:3px;border-radius:0 3px 3px 0;background:var(--acc)}
.item .badge{margin-left:auto;background:var(--red);color:#fff;font-size:10px;font-weight:700;border-radius:20px;padding:1px 7px;min-width:18px;text-align:center}
.side .foot{margin-top:auto;padding-top:12px;border-top:1px solid var(--line)}
/* shell */
main{flex:1;min-width:0;display:flex;flex-direction:column;height:100vh;overflow:hidden}
.top{display:flex;align-items:center;gap:14px;padding:13px 26px;border-bottom:1px solid var(--line);background:var(--bg2);position:relative}
.top h1{font-size:17px;font-weight:800;letter-spacing:-.2px}.crumb{color:var(--mut);font-size:12.5px}
.search{display:flex;align-items:center;gap:8px;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:7px 12px;width:230px;color:var(--mut)}
.search input{background:none;border:0;outline:0;color:var(--ink);font-size:13px;width:100%}
.chipbar{margin-left:auto;display:flex;align-items:center;gap:9px}
.chip{display:flex;align-items:center;gap:7px;background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:6px 11px;font-size:12px;color:var(--ink2)}
.chip b{color:var(--ink);font-variant-numeric:tabular-nums}
.live{display:flex;align-items:center;gap:7px;color:var(--grn);font-size:11.5px;font-weight:700;letter-spacing:.4px}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--grn);box-shadow:0 0 0 0 rgba(52,211,153,.6);animation:pl 1.5s infinite}
@keyframes pl{0%{box-shadow:0 0 0 0 rgba(52,211,153,.5)}70%{box-shadow:0 0 0 7px rgba(52,211,153,0)}100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}}
.tbtn{width:36px;height:36px;border-radius:10px;border:1px solid var(--line);background:var(--panel);color:var(--mut);cursor:pointer;display:grid;place-items:center;transition:.15s}
.tbtn:hover{color:var(--ink);border-color:var(--line2)}
.tbtn.on{color:#04121a;background:var(--acc);border-color:var(--acc)}
.tbtn svg,.chip svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.chip svg{color:var(--acc);opacity:.9}
.scroll{flex:1;overflow:auto;padding:22px 26px}
.sec{display:none}.sec.on{display:block;animation:fade .32s ease}
@keyframes fade{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
/* grid + cards */
.bento{display:grid;grid-template-columns:repeat(12,1fr);gap:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:16px 18px;position:relative;box-shadow:var(--sh)}
.card.pad0{padding:0;overflow:hidden}
.card h3{font-size:11px;color:var(--mut);font-weight:700;margin-bottom:12px;letter-spacing:.8px;text-transform:uppercase;display:flex;align-items:center;gap:8px}
.col2{grid-column:span 2}.col3{grid-column:span 3}.col4{grid-column:span 4}.col5{grid-column:span 5}.col6{grid-column:span 6}.col7{grid-column:span 7}.col8{grid-column:span 8}.col12{grid-column:span 12}
@media(max-width:1050px){.col2,.col3,.col4,.col5,.col6,.col7,.col8{grid-column:span 6}}
@media(max-width:620px){.col2,.col3,.col4,.col5,.col6,.col7,.col8{grid-column:span 12}}
/* kpi con glow de color */
.kpi{border:1px solid transparent;background:
 linear-gradient(var(--panel),var(--panel)) padding-box,
 linear-gradient(135deg,var(--kc,var(--acc)),transparent 70%) border-box}
.kpi::after{content:"";position:absolute;inset:0;border-radius:16px;box-shadow:0 0 50px -24px var(--kc,var(--acc));pointer-events:none;animation:breathe 5s ease-in-out infinite}
@keyframes breathe{0%,100%{opacity:.55}50%{opacity:1}}
.kpi .n{font-size:34px;font-weight:800;line-height:1;letter-spacing:-1px;font-variant-numeric:tabular-nums}
.kpi .l{color:var(--mut);font-size:11px;margin-top:5px;text-transform:uppercase;letter-spacing:.6px;font-weight:600}
.kpi .foot{display:flex;align-items:center;justify-content:space-between;margin-top:12px}
.delta{font-size:11.5px;font-weight:700}.spark{width:88px;height:26px}
.ch{width:100%;height:230px}.ch.sm{height:152px}.ch.big{height:62vh;min-height:440px}
.pill{font-size:10.5px;padding:3px 9px;border-radius:20px;font-weight:700;white-space:nowrap;letter-spacing:.2px}
/* tabla */
.tbl{width:100%;border-collapse:collapse;font-size:12.5px}
.tbl th{text-align:left;color:var(--mut);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;padding:8px 10px;border-bottom:1px solid var(--line)}
.tbl td{padding:10px;border-bottom:1px solid var(--line);vertical-align:middle}
.tbl tr:last-child td{border-bottom:0}.tbl tbody tr{transition:background .15s}.tbl tbody tr:hover{background:var(--panel2)}
.mono{font-family:'JetBrains Mono',ui-monospace,Menlo,monospace}
.flag{font-size:15px;margin-right:6px}
.mini{height:6px;border-radius:4px;background:var(--line);overflow:hidden;min-width:60px}.mini>i{display:block;height:100%;transition:width .5s}
.srv{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.srv .r{display:flex;justify-content:space-between;align-items:center}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.tag{font-size:10.5px;color:var(--mut);background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:2px 7px;margin-right:4px;display:inline-block}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--mut);font-size:12px;margin-top:10px}
/* consola */
.console{background:#05070c;border:1px solid var(--line);border-radius:12px;padding:12px 15px;font-family:'JetBrains Mono',ui-monospace,Menlo,monospace;font-size:12.5px;height:64vh;overflow:auto}
.cl{padding:3px 0;white-space:nowrap}.cl.in{animation:slin .4s ease}@keyframes slin{from{opacity:0;transform:translateX(-8px)}to{opacity:1;transform:none}}
.cl .t{color:#48607d}.cl .ip{color:#73b4ff}.cl.atk{color:#ff93a0}.cl.ok{color:#79b89f}.cl .b{background:#131c2d;border-radius:4px;padding:0 5px;margin-left:4px}
/* pipeline */
.pipe{display:flex;align-items:stretch;gap:0;flex-wrap:wrap}
.stage{flex:1;min-width:150px;background:var(--panel2);border:1px solid var(--line);border-radius:14px;padding:16px;text-align:center}
.stage .e{color:var(--acc)}.stage .e svg{width:26px;height:26px;stroke:currentColor;fill:none;stroke-width:1.6}
.stage h4{margin:9px 0 5px;font-size:14px}.stage p{color:var(--mut);font-size:12px;line-height:1.45}
.arrow{align-self:center;color:var(--acc);font-size:20px;padding:0 6px;animation:ar 1.5s infinite}
@keyframes ar{0%,100%{opacity:.3;transform:translateX(0)}50%{opacity:1;transform:translateX(3px)}}
.mitreG{display:flex;align-items:stretch;gap:0;overflow-x:auto;padding-bottom:8px}
.kcarrow{align-self:center;color:var(--acc);padding:0 10px;flex-shrink:0;font-size:18px;animation:ar 1.6s infinite}
.cur2{color:var(--acc);animation:blink 1s steps(1) infinite}
.mcell{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:13px;border-top:3px solid var(--line2);min-width:190px;flex:1}
.mcell.on{border-top-color:var(--red);box-shadow:0 0 30px -18px var(--red)}
.mcell .tac{color:var(--mut);font-size:11px}.mcell .tec{font-weight:800;margin:3px 0;font-size:15px;color:var(--acc)}.mcell .d{color:var(--mut);font-size:11.5px;margin-top:6px}
iframe{width:100%;height:calc(100vh - 118px);border:0;border-radius:14px;background:var(--bg)}
.scanbar{position:absolute;left:0;right:0;bottom:-1px;height:1px;background:linear-gradient(90deg,transparent,var(--acc),transparent);animation:scan 5s linear infinite;opacity:.6}
@keyframes scan{0%{transform:translateX(-35%);opacity:0}25%{opacity:.7}75%{opacity:.7}100%{transform:translateX(35%);opacity:0}}
/* ======= SOC war-room FX ======= */
.scroll{position:relative}
.scroll::before{content:"";position:absolute;inset:0;background-image:linear-gradient(var(--grid,rgba(79,217,255,.04)) 1px,transparent 1px),linear-gradient(90deg,var(--grid,rgba(79,217,255,.04)) 1px,transparent 1px);background-size:40px 40px;pointer-events:none;animation:grid 24s linear infinite;z-index:0}
@keyframes grid{to{background-position:40px 40px}}
.sec{position:relative;z-index:1}
body::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:60;background:repeating-linear-gradient(0deg,rgba(0,0,0,.13) 0 1px,transparent 1px 3px);opacity:.28;mix-blend-mode:overlay}
.logo b{text-shadow:0 0 16px rgba(79,217,255,.45)}.top h1{text-shadow:0 0 14px rgba(79,217,255,.16)}
.cl.atk{text-shadow:0 0 10px rgba(255,93,110,.35)}
/* ticker de amenazas */
.ticker{height:32px;display:flex;align-items:center;overflow:hidden;background:var(--bg2);border-bottom:1px solid var(--line);position:relative}
.ticker::before{content:"LIVE FEED";position:absolute;left:0;top:0;bottom:0;display:flex;align-items:center;padding:0 14px;background:var(--bg2);color:var(--red);font:700 10.5px/1 'JetBrains Mono',ui-monospace,monospace;letter-spacing:1.3px;z-index:2;border-right:1px solid var(--line)}
.ticker .in{display:inline-flex;gap:30px;white-space:nowrap;padding-left:120px;animation:tick 34s linear infinite;font:12px/1 'JetBrains Mono',ui-monospace,monospace;color:var(--ink2)}
.ticker .in:hover{animation-play-state:paused}
@keyframes tick{from{transform:translateX(50%)}to{transform:translateX(-100%)}}
.ticker .ev b{color:var(--acc)}.ticker .ev.c b{color:var(--red)}
/* secuencia de arranque */
#boot{position:fixed;inset:0;background:#05070c;z-index:9999;display:flex;align-items:center;justify-content:center;transition:opacity .5s}
#boot pre{font:13px/1.75 'JetBrains Mono',ui-monospace,monospace;color:var(--acc);text-shadow:0 0 12px rgba(79,217,255,.4)}
#boot .cur{animation:blink 1s steps(1) infinite}@keyframes blink{50%{opacity:0}}
/* alerta critica */
body.alert .scanbar{background:linear-gradient(90deg,transparent,var(--red),transparent);opacity:1}
body.alert::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:55;box-shadow:inset 0 0 130px -42px var(--red);animation:alertp 1.9s ease-in-out infinite}
@keyframes alertp{0%,100%{opacity:.22}50%{opacity:.68}}
/* radar sweep en el mapa */
.mapradar{position:absolute;left:0;right:0;top:48px;bottom:54px;pointer-events:none;overflow:hidden;z-index:2}
.mapradar span{position:absolute;left:18%;top:70%;width:260%;height:260%;transform-origin:0 0;background:conic-gradient(from 0deg,rgba(79,217,255,.16),rgba(79,217,255,.02) 46deg,transparent 60deg);animation:sweep 4s linear infinite;mix-blend-mode:screen}
@keyframes sweep{to{transform:rotate(360deg)}}
/* entrada escalonada de tarjetas */
.sec.on .bento>.card{animation:cardin .5s ease both}
.sec.on .bento>.card:nth-child(1){animation-delay:.02s}.sec.on .bento>.card:nth-child(2){animation-delay:.06s}.sec.on .bento>.card:nth-child(3){animation-delay:.10s}.sec.on .bento>.card:nth-child(4){animation-delay:.14s}.sec.on .bento>.card:nth-child(5){animation-delay:.18s}.sec.on .bento>.card:nth-child(n+6){animation-delay:.22s}
@keyframes cardin{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}
.kpi:hover::after{box-shadow:0 0 60px -18px var(--kc,var(--acc))}
/* modal de incidente */
.modal{position:fixed;inset:0;background:rgba(4,7,12,.74);backdrop-filter:blur(4px);z-index:1000;display:none;align-items:flex-start;justify-content:center;padding:44px 20px;overflow:auto}
.modal.on{display:flex;animation:fade .2s}
.mcard{background:var(--panel);border:1px solid var(--line2);border-radius:18px;max-width:740px;width:100%;padding:22px 26px;box-shadow:0 40px 90px -30px #000}
.mcard .x{float:right;cursor:pointer;color:var(--mut);font-size:20px;line-height:1}
.mcard h2{font-size:19px;margin-bottom:4px}
.mcard h4{font-size:11px;color:var(--mut);text-transform:uppercase;letter-spacing:.6px;margin:16px 0 7px}
.mitrebox{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:10px 13px;margin:6px 0;font-size:12.5px}
.mitrebox b{color:var(--acc)}
.actbtns{display:flex;gap:10px;margin:14px 0 4px}
.ab{border:0;border-radius:10px;padding:10px 18px;font-weight:700;font-size:13px;cursor:pointer}
.ab.block{background:var(--red);color:#fff}.ab.block.done{background:var(--grn);color:#04121a}
.ab.rules{background:var(--panel2);color:var(--ink);border:1px solid var(--line2)}
.atkn{animation:revealA .55s both}@keyframes revealA{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
</style></head><body>
<div class=modal id=modal onclick="if(event.target===this)closeMod()"><div class=mcard id=mcard></div></div>
<div id=boot><pre id=bootln></pre></div>
<aside class=side>
  <div class=logo onclick="go('resumen')">
    <svg class=mk viewBox="0 0 40 40" fill=none><path d="M20 3l14.7 8.5v17L20 37 5.3 28.5v-17L20 3z" stroke="currentColor" stroke-width=2.2 stroke-linejoin=round /><path d="M20 12v16M12.5 15.75l15 8.5M27.5 15.75l-15 8.5" stroke="currentColor" stroke-width=1.4 opacity=.55 /><circle cx=20 cy=20 r=3.4 fill="currentColor" /></svg>
    <div><b>Cyber4</b><div class=tg>SOC · 100% LOCAL</div></div>
  </div>
  <div class=grp>Monitoreo</div>
  <a class="item on" data-s=resumen onclick="go('resumen')"><span class=ic><svg viewBox="0 0 24 24"><rect x=3 y=3 width=7 height=7 rx=1.6 /><rect x=14 y=3 width=7 height=7 rx=1.6 /><rect x=3 y=14 width=7 height=7 rx=1.6 /><rect x=14 y=14 width=7 height=7 rx=1.6 /></svg></span>Resumen</a>
  <a class=item data-s=mapa onclick="go('mapa')"><span class=ic><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=9 /><path d="M3 12h18" /><path d="M12 3c2.6 2.4 4 5.6 4 9s-1.4 6.6-4 9c-2.6-2.4-4-5.6-4-9s1.4-6.6 4-9z" /></svg></span>Mapa de amenazas</a>
  <a class=item data-s=web onclick="go('web')"><span class=ic><svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" /></svg></span>Tráfico web<span class=badge id=navWeb>0</span></a>
  <a class=item data-s=triaje onclick="go('triaje')"><span class=ic><svg viewBox="0 0 24 24"><path d="M3 12h4l2 6 4-14 2 8h6" /></svg></span>Triaje IA<span class=badge id=navTri>0</span></a>
  <a class=item data-s=campana onclick="go('campana')"><span class=ic><svg viewBox="0 0 24 24"><path d="M4 4v16M4 5h13l-2 3 2 3H4" /></svg></span>Campaña</a>
  <div class=grp>Defensa</div>
  <a class=item data-s=vpn onclick="go('vpn')"><span class=ic><svg viewBox="0 0 24 24"><rect x=4 y=10 width=16 height=11 rx=2 /><path d="M8 10V7a4 4 0 0 1 8 0v3" /></svg></span>VPN / IPsec</a>
  <a class=item data-s=mitre onclick="go('mitre')"><span class=ic><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=9 /><circle cx=12 cy=12 r=4.6 /><path d="M12 3v3M12 18v3M3 12h3M18 12h3" /></svg></span>MITRE ATT&CK</a>
  <div class=grp>Sistema</div>
  <a class=item data-s=consola onclick="go('consola')"><span class=ic><svg viewBox="0 0 24 24"><rect x=3 y=4 width=18 height=16 rx=2.4 /><path d="M7 9l3 3-3 3M13 15h4" /></svg></span>Consola en vivo</a>
  <a class=item data-s=pipe onclick="go('pipe')"><span class=ic><svg viewBox="0 0 24 24"><circle cx=6 cy=6 r=2.4 /><circle cx=6 cy=18 r=2.4 /><circle cx=18 cy=12 r=2.4 /><path d="M6 8.4v7.2M8.2 7.2l7.6 3.6M8.2 16.8l7.6-3.6" /></svg></span>Cómo funciona</a>
  <a class=item data-s=historial onclick="go('historial')"><span class=ic><svg viewBox="0 0 24 24"><ellipse cx=12 cy=6 rx=8 ry=3 /><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6" /></svg></span>Historial</a>
  <a class=item data-s=config onclick="go('config')"><span class=ic><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=3 /><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2" /></svg></span>Configuración</a>
  <div class=foot>
    <a class=item href="/clasico"><span class=ic><svg viewBox="0 0 24 24"><path d="M4 5h16M4 12h16M4 19h10" /></svg></span>Dashboard clásico</a>
  </div>
</aside>
<main>
  <div class=top>
    <h1 id=secTitle>Resumen</h1><span class=crumb>· SOC Cyber4</span>
    <div class=search><svg width=15 height=15 viewBox="0 0 24 24" fill=none stroke="var(--mut)" stroke-width=2><circle cx=11 cy=11 r=7 /><path d="M21 21l-4-4" /></svg><input id=q placeholder="Buscar IP o técnica…" oninput="render()"></div>
    <div class=chipbar>
      <div class=chip><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=9 /><path d="M12 7v5l3 2" /></svg><b id=cClock>--:--:--</b></div>
      <div class=chip><svg viewBox="0 0 24 24"><path d="M13 2L4 14h7l-1 8 9-12h-7z" /></svg><b><span id=cEps>0</span>/s</b></div>
      <div class=chip>Nivel <b id=cLevel>—</b></div>
      <button id=modoBtn onclick="toggleModo()" title="Cambia entre datos simulados (DEMO) y datos reales de tus equipos (REAL)" style="border:0;border-radius:9px;padding:7px 14px;font-weight:800;font-size:12px;letter-spacing:.5px;cursor:pointer;background:#ffb34022;color:#ffb340">DEMO</button>
      <div class=live><span class=pulse></span>EN VIVO</div>
      <button class=tbtn id=sndBtn onclick="toggleSnd()" title="Sonido de alerta ante críticos"><svg viewBox="0 0 24 24"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" /><path d="M13.7 21a2 2 0 0 1-3.4 0" /></svg></button>
      <button class=tbtn onclick="location.href='/informe?print=1'" title="Exportar informe a PDF"><svg viewBox="0 0 24 24"><path d="M6 9V3h12v6M6 18H4v-6h16v6h-2M8 14h8v7H8z" /></svg></button>
      <button class=tbtn onclick="location.href='/descargar/informe'" title="Descargar informe (HTML)"><svg viewBox="0 0 24 24"><path d="M12 3v12M8 11l4 4 4-4M4 19h16" /></svg></button>
      <button class=tbtn id=simBtn onclick="simularAtaque()" title="Simular oleada de ataque (demo en vivo)"><svg viewBox="0 0 24 24"><path d="M13 2L4 14h7l-1 8 9-12h-7z" /></svg></button>
      <button class=tbtn id=presoBtn onclick="togglePreso()" title="Modo presentación (rota vistas solo)"><svg viewBox="0 0 24 24"><rect x=3 y=4 width=18 height=12 rx=1.5 /><path d="M8 20h8M12 16v4" /></svg></button>
      <button class=tbtn onclick="toggleFs()" title="Pantalla completa (war-room)"><svg viewBox="0 0 24 24"><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" /></svg></button>
      <button class=tbtn id=palBtn onclick="cyclePal()" title="Cambiar paleta"><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=9 /><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor" stroke=none /></svg></button>
      <button class=tbtn id=themeBtn onclick="toggleTheme()" title="Tema"><svg viewBox="0 0 24 24"><path d="M21 12.8A8 8 0 1 1 11.2 3a6.5 6.5 0 0 0 9.8 9.8z" /></svg></button>
    </div>
    <div class=scanbar></div>
  </div>
  <div id=modoBanner style="display:none;padding:8px 18px;font-size:12.5px;font-weight:600;text-align:center;border-bottom:1px solid var(--line)"></div>
  <div class=ticker><div class=in id=tickerIn></div></div>
  <div class=scroll>
    <section class="sec on" id=s_resumen>
      <div class=bento>
        <div class="card col3 kpi" style="--kc:var(--blue)"><div class=n id=kPet>0</div><div class=l>Peticiones</div><div class=foot><span class=delta id=dPet></span><svg class=spark id=spPet></svg></div></div>
        <div class="card col3 kpi" style="--kc:var(--amb)"><div class=n id=kAtk style=color:var(--amb)>0</div><div class=l>Eventos de ataque</div><div class=foot><span class=delta id=dAtk></span><svg class=spark id=spAtk></svg></div></div>
        <div class="card col3 kpi" style="--kc:var(--acc)"><div class=n id=kInc>0</div><div class=l>Incidentes</div><div class=foot><span class=delta id=dInc></span><svg class=spark id=spInc></svg></div></div>
        <div class="card col3 kpi" style="--kc:var(--red)"><div class=n id=kCrit style=color:var(--red)>0</div><div class=l>Críticos</div><div class=foot><span class=delta id=dCrit></span><span class=mono style=color:var(--mut);font-size:11px id=kTasa>0%</span></div></div>
        <div class="card col8"><h3>Flujo de eventos en vivo <span class=tag id=anomTag style="margin-left:8px;text-transform:none;letter-spacing:0" title="Media móvil exponencial (EWMA) + z-score sobre eventos de ataque">flujo normal</span></h3><div class="ch sm" id=cEpsChart></div></div>
        <div class="card col4"><h3>Salud del sistema</h3><div class="ch sm" id=cGauge></div></div>
        <div class="card col4"><h3>Tipos de ataque</h3><div class=ch id=cTipos></div></div>
        <div class="card col4"><h3>Orígenes por país</h3><div class=ch id=cPais></div></div>
        <div class="card col4"><h3>Servidores</h3><div id=srvBox style="display:flex;flex-direction:column;gap:9px"></div></div>
        <div class="card col12"><h3>Incidentes activos</h3><table class=tbl><thead><tr><th>Riesgo</th><th>Severidad</th><th>Origen</th><th>País</th><th>Técnica</th><th>Eventos</th><th>Confianza</th><th>Hora</th></tr></thead><tbody id=incTbody></tbody></table></div>
      </div>
    </section>
    <section class=sec id=s_mapa>
      <div class="card pad0"><div style="padding:15px 18px 4px"><h3 style=margin:0>Mapa mundial de amenazas · origen de los ataques → Lima</h3></div>
        <div class="ch big" id=cMapa></div><div class=mapradar><span></span></div>
        <div class=legend style="padding:0 18px 15px"><span><span class=dot style="background:var(--acc)"></span>Nuestra sede (Lima)</span><span><span class=dot style="background:#ff5d6e"></span>Crítica</span><span><span class=dot style="background:#ffb340"></span>Alta</span><span><span class=dot style="background:#5b9bff"></span>Media / Baja</span></div></div>
    </section>
    <section class=sec id=s_web>
      <div class=bento>
        <div class="card col12"><h3>Topología de ataque · tráfico en tiempo real <button onclick="replay()" style="float:right;background:var(--panel2);color:var(--acc);border:1px solid var(--line2);border-radius:8px;padding:5px 12px;font-size:12px;font-weight:600;cursor:pointer;text-transform:none;letter-spacing:0;display:inline-flex;align-items:center;gap:6px"><svg viewBox="0 0 24 24" width=13 height=13 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M3 12a9 9 0 1 0 3-6.7M3 4v4h4" /></svg>Replay del ataque</button></h3><div id=topo></div></div>
        <div class="card col12"><h3>Incidentes</h3><div id=incWeb style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px"></div></div>
        <div class="card col12"><h3>Activos monitoreados</h3><div id=actBox style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px"></div></div>
      </div>
    </section>
    <section class=sec id=s_triaje>
      <div class=bento>
        <div class="card col12 sitrep"><h3>Resumen de situación · generado por IA <span class=tag id=sitBadge style=margin-left:8px>analizando…</span></h3><div id=sitRep style="font-size:14.5px;line-height:1.7;color:var(--ink2)"></div></div>
        <div class="card col12"><h3>Investigación de IP · dossier de pivote</h3>
          <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:4px">
            <input id=invIp placeholder="Escribe o pega una IP (ej. 45.141.84.12)" onkeydown="if(event.key==='Enter')investigarIP()" style="flex:1;min-width:260px;background:var(--panel2);border:1px solid var(--line);border-radius:9px;padding:9px 12px;color:var(--ink);font-family:ui-monospace,monospace;font-size:13px">
            <button onclick="investigarIP()" style="background:var(--acc);color:#04121a;border:0;border-radius:9px;padding:9px 18px;font-weight:700;font-size:13px;cursor:pointer">Investigar</button></div>
          <div id=invOut style="margin-top:6px"><span style="color:var(--mut);font-size:13px">Introduce una IP para ver reputación, geolocalización, incidentes asociados, kill-chain y apariciones en el histórico.</span></div></div>
        <div class="card col12"><h3>Cola de triaje · incidentes priorizados por riesgo <span style="float:right;font-size:11px;color:var(--mut);text-transform:none;letter-spacing:0">Score = severidad · volumen · confianza IA · criticidad MITRE · reputación</span></h3><div id=triageList style="display:flex;flex-direction:column;gap:11px"></div></div>
        <div class="card col12"><h3>Correlación de casos · misma IP en varias fuentes o en el tiempo <span style="float:right;font-size:11px;color:var(--mut);text-transform:none;letter-spacing:0">cruza tráfico web + IPsec + historial</span></h3><div id=corrList style="display:flex;flex-direction:column;gap:10px"></div></div>
      </div>
    </section>
    <section class=sec id=s_campana>
      <div class=bento>
        <div class="card col3 kpi" style="--kc:var(--acc)"><div class=n id=kCob style=color:var(--acc)>0%</div><div class=l>Cobertura MITRE</div><div class=foot><span class=mono style=color:var(--mut);font-size:11px id=kCobD>0 técnicas</span></div></div>
        <div class="card col3 kpi" style="--kc:var(--grn)"><div class=n id=kMit style=color:var(--grn)>0%</div><div class=l>Tasa de mitigación</div><div class=foot><span class=mono style=color:var(--mut);font-size:11px id=kMitD>0 bloqueadas</span></div></div>
        <div class="card col3 kpi" style="--kc:var(--amb)"><div class=n id=kRie style=color:var(--amb)>0</div><div class=l>Riesgo medio</div><div class=foot><span class=mono style=color:var(--mut);font-size:11px>score promedio /100</span></div></div>
        <div class="card col3 kpi" style="--kc:var(--blue)"><div class=n id=kPais style=color:var(--blue)>0</div><div class=l>Países de origen</div><div class=foot><span class=mono style=color:var(--mut);font-size:11px id=kPaisD>—</span></div></div>
        <div class="card col12"><h3>Panorama de la campaña <span class=tag id=campBadge style=margin-left:8px>—</span><button onclick="informeCampana()" style="float:right;background:var(--panel2);color:var(--acc);border:1px solid var(--line2);border-radius:8px;padding:5px 12px;font-size:12px;font-weight:600;cursor:pointer;text-transform:none;letter-spacing:0;display:inline-flex;align-items:center;gap:6px"><svg viewBox="0 0 24 24" width=13 height=13 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M6 9V3h12v6M6 18H4v-6h16v6h-2M8 14h8v7H8z" /></svg>Informe de campaña (PDF)</button></h3><div id=campRep style="font-size:14px;line-height:1.7;color:var(--ink2)"></div></div>
        <div class="card col12"><h3>Tablero kill-chain · progreso de los atacantes por fase <span style="float:right;font-size:11px;color:var(--mut);text-transform:none;letter-spacing:0">cada IP avanza de izquierda a derecha</span></h3><div id=campBoard style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px"></div></div>
        <div class="card col4"><h3>Tiempos de respuesta (sesión)</h3>
          <div style="display:flex;flex-direction:column;gap:12px;margin-top:4px">
            <div><div style="font-size:30px;font-weight:800;color:var(--acc)" id=mttd>—</div><div style="color:var(--mut);font-size:12px">MTTD · detección media desde que aparece</div></div>
            <div><div style="font-size:30px;font-weight:800;color:var(--grn)" id=mttr>—</div><div style="color:var(--mut);font-size:12px">MTTR · tiempo medio hasta el bloqueo</div></div>
          </div></div>
        <div class="card col8"><h3>Línea de tiempo de la campaña</h3><div class="ch sm" id=campTime></div></div>
      </div>
    </section>
    <section class=sec id=s_vpn><iframe id=vpnFrame src="about:blank"></iframe></section>
    <section class=sec id=s_mitre><div class=card><h3>MITRE ATT&CK · técnicas observadas</h3><div class=mitreG id=mitreBox></div></div></section>
    <section class=sec id=s_consola><div class=card><h3>Consola en vivo · peticiones entrantes (tail -f)</h3><div class=console id=consoleBox></div></div></section>
    <section class=sec id=s_historial>
      <div class=card><h3>Historial de incidentes <span id=histDest class=tag style=margin-left:8px>—</span></h3>
        <div style="display:flex;gap:12px;align-items:center;margin-bottom:12px">
          <button onclick="histSave()" style="background:var(--acc);color:#04121a;border:0;border-radius:9px;padding:9px 16px;font-weight:700;font-size:13px;cursor:pointer;display:inline-flex;align-items:center;gap:7px"><svg viewBox="0 0 24 24" width=14 height=14 fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d="M5 3h11l3 3v15H5z" /><path d="M8 3v5h7M8 14h8v7H8z" /></svg>Guardar snapshot actual</button>
          <span id=histMsg style="color:var(--mut);font-size:12px"></span></div>
        <table class=tbl><thead><tr><th>Fecha</th><th>Origen</th><th>Severidad</th><th>Eventos</th><th>Técnica</th><th>Fuente</th></tr></thead><tbody id=histBody></tbody></table>
      </div>
      <div class=card><h3>Comparar dos análisis · antes vs después</h3>
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:12px">
          <select id=cmpA onchange="cmpRun()" style="background:var(--panel2);border:1px solid var(--line);border-radius:9px;color:var(--ink);padding:8px 11px;font-size:12.5px"></select>
          <span style="color:var(--mut)">vs</span>
          <select id=cmpB onchange="cmpRun()" style="background:var(--panel2);border:1px solid var(--line);border-radius:9px;color:var(--ink);padding:8px 11px;font-size:12.5px"></select>
        </div>
        <div id=cmpOut><span style="color:var(--mut);font-size:13px">Guarda al menos dos snapshots para comparar.</span></div>
      </div>
    </section>
    <section class=sec id=s_config>
      <div class=bento>
        <div class="card col6"><h3>Alertas por correo</h3>
          <div id=cfgAlert style="font-size:13px;color:var(--ink2);line-height:1.8"></div>
          <div style="margin-top:12px"><button onclick="testAlert()" style="background:var(--acc);color:#04121a;border:0;border-radius:9px;padding:9px 16px;font-weight:700;font-size:13px;cursor:pointer;display:inline-flex;align-items:center;gap:7px"><svg viewBox="0 0 24 24" width=14 height=14 fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0" /></svg>Enviar alerta de prueba</button> <span id=cfgAlertMsg style="color:var(--mut);font-size:12px;margin-left:8px"></span></div></div>
        <div class="card col6"><h3>Umbrales de detección</h3>
          <div id=cfgUmbrales></div>
          <div style="margin-top:10px"><button onclick="saveCfg()" style="background:var(--acc);color:#04121a;border:0;border-radius:9px;padding:9px 16px;font-weight:700;font-size:13px;cursor:pointer">Guardar cambios</button> <span id=cfgMsg style="color:var(--grn);font-size:12px;margin-left:8px"></span></div></div>
        <div class="card col12"><h3>Webhook de notificaciones (Slack / Discord / Telegram) <span class=tag id=whBadge style=margin-left:8px>—</span></h3>
          <p style="color:var(--mut);font-size:12.5px;margin:0 0 10px">Pega la URL del webhook entrante. Ante un incidente crítico, Cyber4 envía un aviso automático (POST JSON). La URL se guarda solo en memoria, no se sube al repositorio.</p>
          <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
            <input id=cfgWebhook placeholder="https://hooks.slack.com/services/..." style="flex:1;min-width:280px;background:var(--panel2);border:1px solid var(--line);border-radius:9px;padding:9px 12px;color:var(--ink);font-family:ui-monospace,monospace;font-size:12.5px">
            <button onclick="saveWebhook()" style="background:var(--acc);color:#04121a;border:0;border-radius:9px;padding:9px 16px;font-weight:700;font-size:13px;cursor:pointer">Guardar</button>
            <button onclick="testWebhook()" style="background:var(--panel2);color:var(--ink);border:1px solid var(--line2);border-radius:9px;padding:9px 16px;font-weight:600;font-size:13px;cursor:pointer">Probar</button>
            <span id=whMsg style="color:var(--mut);font-size:12px"></span></div></div>
        <div class="card col12"><h3>Inventario de activos <span class=tag style=margin-left:8px>enriquece los incidentes</span></h3>
          <p style="color:var(--mut);font-size:12.5px;margin:0 0 10px">Mapea cada equipo a su área, dueño y criticidad. Los incidentes mostrarán el activo afectado con su contexto. Edita el JSON y guarda.</p>
          <div id=invTabla style="display:flex;flex-direction:column;gap:6px;margin-bottom:10px"></div>
          <textarea id=invJson style="width:100%;min-height:150px;background:var(--panel2);border:1px solid var(--line);border-radius:9px;padding:10px;color:var(--ink);font-family:ui-monospace,monospace;font-size:12px"></textarea>
          <button onclick="saveInv()" style="margin-top:8px;background:var(--acc);color:#04121a;border:0;border-radius:9px;padding:9px 16px;font-weight:700;font-size:13px;cursor:pointer">Guardar inventario</button>
          <span id=invMsg style="margin-left:10px;color:var(--mut);font-size:12px"></span></div>
        <div class="card col12"><h3>Servidores monitoreados</h3><div id=cfgServers style="display:flex;gap:8px;flex-wrap:wrap"></div></div>
      </div>
    </section>
    <section class=sec id=s_pipe>
      <div class=card><h3>Cómo funciona Cyber4 · del log a la respuesta</h3>
        <div class=pipe>
          <div class=stage><div class=e><svg viewBox="0 0 24 24"><path d="M12 3v12M8 11l4 4 4-4M5 21h14" /></svg></div><h4>1 · Ingesta</h4><p>Lee los logs (web o IPsec) y ordena cada línea en campos.</p></div><div class=arrow><svg viewBox="0 0 24 24" width=20 height=20 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
          <div class=stage><div class=e><svg viewBox="0 0 24 24"><circle cx=11 cy=11 r=7 /><path d="M21 21l-4-4" /></svg></div><h4>2 · Detección</h4><p>Reglas OWASP + firmas marcan cada evento como normal o ataque.</p></div><div class=arrow><svg viewBox="0 0 24 24" width=20 height=20 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
          <div class=stage><div class=e><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=3 /><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2" /></svg></div><h4>3 · IA</h4><p>Isolation Forest confirma las IPs con comportamiento anómalo.</p></div><div class=arrow><svg viewBox="0 0 24 24" width=20 height=20 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
          <div class=stage><div class=e><svg viewBox="0 0 24 24"><rect x=3 y=3 width=7 height=7 rx=1.5 /><rect x=14 y=14 width=7 height=7 rx=1.5 /><path d="M10 6.5h6a2 2 0 0 1 2 2V14" /></svg></div><h4>4 · Correlación</h4><p>Agrupa por IP en incidentes con severidad y técnica MITRE.</p></div><div class=arrow><svg viewBox="0 0 24 24" width=20 height=20 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
          <div class=stage><div class=e><svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" /><path d="M9 12l2 2 4-4" /></svg></div><h4>5 · Respuesta</h4><p>Alerta, bloquea la IP y genera reglas de firewall.</p></div>
        </div></div>
    </section>
  </div>
</main>
<script>
let D=null,C={},mapReady=false,vpnLoaded=false,cur='resumen';
let prev={proc:0,atk:0,inc:0,crit:0},epsN=[],epsA=[],hist={pet:[],atk:[],inc:[]},lastKeys=new Set();
let ipFirst={},ipBlock={},corrTick=0;
const TITLES={resumen:'Resumen',mapa:'Mapa de amenazas',web:'Tráfico web',triaje:'Triaje IA',campana:'Campaña',vpn:'VPN / IPsec',pipe:'Cómo funciona',consola:'Consola en vivo',mitre:'MITRE ATT&CK',historial:'Historial',config:'Configuración'};
const SEV={'Crítica':'#ff5d6e','Alta':'#ffb340','Media':'#5b9bff','Baja':'#7c8798'};
const FLAG={'Rusia':'🇷🇺','Ucrania':'🇺🇦','Alemania':'🇩🇪','Países Bajos':'🇳🇱','India':'🇮🇳','Brasil':'🇧🇷','Rumanía':'🇷🇴','Vietnam':'🇻🇳','Estados Unidos':'🇺🇸','China':'🇨🇳','Reino Unido':'🇬🇧','Francia':'🇫🇷','Nigeria':'🇳🇬','Corea del Sur':'🇰🇷','Irán':'🇮🇷','Turquía':'🇹🇷','México':'🇲🇽','Indonesia':'🇮🇩','Canadá':'🇨🇦','Sudáfrica':'🇿🇦','Perú':'🇵🇪'};
const ce=id=>document.getElementById(id);
const esc=s=>(s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const CV=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim()||'#888';
const TT=()=>({backgroundColor:CV('--elev'),borderColor:CV('--line'),textStyle:{color:CV('--ink')}});

function go(s){cur=s;
  document.querySelectorAll('.item').forEach(i=>i.classList.toggle('on',i.dataset.s===s));
  document.querySelectorAll('.sec').forEach(x=>x.classList.remove('on'));
  ce('s_'+s).classList.add('on'); ce('secTitle').textContent=TITLES[s];
  if(s==='vpn'&&!vpnLoaded){ce('vpnFrame').src='/ipsec?embed=1&theme='+(document.documentElement.getAttribute('data-theme')||'dark');vpnLoaded=true;}
  if(s==='mapa')setTimeout(initMapa,30);
  if(s==='historial')histLoad();
  if(s==='config'){cfgLoad();invLoad();}
  render(); setTimeout(()=>Object.values(C).forEach(c=>{try{c.resize()}catch(e){}}),60);}
/* sonido de alerta */
let sndOn=false,ac=null;
function toggleSnd(){sndOn=!sndOn;const b=ce('sndBtn');if(b)b.classList.toggle('on',sndOn);
  if(sndOn){try{ac=ac||new (window.AudioContext||window.webkitAudioContext)();ac.resume();beep(880,.08);}catch(e){}}}
function beep(f,d){if(!ac||!sndOn)return;const o=ac.createOscillator(),g=ac.createGain();o.type='sine';o.frequency.value=f;o.connect(g);g.connect(ac.destination);g.gain.setValueAtTime(.0001,ac.currentTime);g.gain.exponentialRampToValueAtTime(.25,ac.currentTime+.01);g.gain.exponentialRampToValueAtTime(.0001,ac.currentTime+d);o.start();o.stop(ac.currentTime+d);}
function alarma(){beep(1040,.12);setTimeout(()=>beep(760,.16),140);}
/* configuración */
function cfgLoad(){fetch('/api/config').then(r=>r.json()).then(c=>{
  if(ce('whBadge')){ce('whBadge').textContent=c.webhook_ok?'configurado':'sin configurar';ce('whBadge').style.color=c.webhook_ok?'var(--grn)':'var(--mut)';}
  ce('cfgAlert').innerHTML=`Destino de alertas: <b class=mono>${esc(c.alert_to)}</b><br>Estado SMTP: ${c.smtp_ok?'<span style=color:var(--grn)>configurado ✓</span>':'<span style=color:var(--amb)>sin configurar · se registra en alertas.log</span>'}`;
  ce('cfgUmbrales').innerHTML=Object.entries(c.umbrales||{}).map(([k,v])=>`<label style="display:flex;justify-content:space-between;align-items:center;margin:9px 0;font-size:13px"><span style=color:var(--ink2)>${esc(k)}</span><input data-k="${k}" value="${v}" style="width:90px;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:6px 10px;color:var(--ink);font-family:ui-monospace,monospace"></label>`).join('');
  ce('cfgServers').innerHTML=(c.servidores||[]).map(s=>`<span class=tag style="font-size:13px;padding:5px 11px;display:inline-flex;align-items:center;gap:6px"><svg viewBox='0 0 24 24' width=13 height=13 fill=none stroke=currentColor stroke-width=1.8 stroke-linecap=round stroke-linejoin=round><rect x=3 y=4 width=18 height=6 rx=1.5 /><rect x=3 y=14 width=18 height=6 rx=1.5 /><path d='M7 7h.01M7 17h.01' /></svg>${esc(s)}</span>`).join('');});}
function saveCfg(){const u={};document.querySelectorAll('#cfgUmbrales input').forEach(i=>u[i.dataset.k]=i.value);
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({umbrales:u})}).then(r=>r.json()).then(()=>{ce('cfgMsg').textContent='Guardado ✓';setTimeout(()=>ce('cfgMsg').textContent='',2500);});}
function testAlert(){ce('cfgAlertMsg').textContent='Enviando…';fetch('/api/test-alerta').then(r=>r.json()).then(d=>{ce('cfgAlertMsg').textContent='Listo — revisa tu correo o alertas.log';}).catch(()=>ce('cfgAlertMsg').textContent='Error');}
/* replay del ataque */
function invLoad(){fetch('/api/inventario').then(r=>r.json()).then(d=>{const inv=d.inventario||{};
  if(ce('invJson'))ce('invJson').value=JSON.stringify(inv,null,2);
  const t=ce('invTabla');if(t)t.innerHTML=Object.entries(inv).map(([k,v])=>{const col=v.criticidad==='Crítica'?'#ff5d6e':v.criticidad==='Alta'?'#ffb340':'var(--mut)';
    return `<div style="display:flex;gap:10px;align-items:center;font-size:12.5px;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:6px 11px"><b class=mono style="min-width:90px">${esc(k)}</b><span style="color:var(--mut);min-width:90px">${esc(v.ip||'')}</span><span>${esc(v.tipo||'')}</span><span style="color:var(--mut)">· ${esc(v.area||'')} · ${esc(v.dueno||'')}</span><span class=pill style="background:${col}22;color:${col};margin-left:auto">${esc(v.criticidad||'')}</span></div>`;}).join('');});}
function saveInv(){let data;try{data=JSON.parse(ce('invJson').value);}catch(e){ce('invMsg').textContent='JSON inválido';return;}
  ce('invMsg').textContent='Guardando…';
  fetch('/api/inventario',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}).then(r=>r.json()).then(d=>{ce('invMsg').textContent=d.ok?'Guardado ✓':'No se pudo guardar';invLoad();}).catch(()=>ce('invMsg').textContent='Error');}
function saveWebhook(){const u=ce('cfgWebhook').value.trim();ce('whMsg').textContent='Guardando…';
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({webhook_url:u})}).then(r=>r.json()).then(d=>{ce('whMsg').textContent=d.webhook_ok?'Webhook activo ✓':'Webhook vacío';cfgLoad();}).catch(()=>ce('whMsg').textContent='Error');}
function testWebhook(){ce('whMsg').textContent='Enviando prueba…';fetch('/api/webhook/test').then(r=>r.json()).then(d=>{ce('whMsg').textContent=d.ok?('Enviado ✓'+(d.status?(' ('+d.status+')'):'')):('No se pudo enviar: '+(d.motivo||'error'));}).catch(()=>ce('whMsg').textContent='Error de red');}
function replay(){if(!D)return;ce('topo').dataset.sig='';topo(D.web);}
function histSave(){ce('histMsg').textContent='Guardando…';fetch('/api/guardar').then(r=>r.json()).then(d=>{ce('histMsg').textContent='Guardado en '+d.destino+' ('+d.guardados+' incidentes)';histLoad();}).catch(e=>ce('histMsg').textContent='Error: '+e);}
let histSnaps=[];
function histLoad(){fetch('/api/historial').then(r=>r.json()).then(d=>{ce('histDest').textContent='destino: '+d.destino;
  ce('histBody').innerHTML=(d.items||[]).map(x=>{const col=SEV[x.severidad]||'#888';return `<tr><td style=color:var(--mut)>${esc((x.ts||'').replace('T',' ').slice(0,19))}</td><td class=mono>${esc(x.ip)}</td><td><span class=pill style="background:${col}22;color:${col}">${esc(x.severidad)}</span></td><td class=mono>${esc(x.eventos)}</td><td>${esc(x.tipos||'')} <span class=tag>${esc(x.mitre)}</span></td><td>${esc(x.fuente)}</td></tr>`;}).join('')||'<tr><td colspan=6 style="color:var(--mut);padding:14px">Sin registros todavía. Pulsa "Guardar snapshot actual".</td></tr>';
  const byTs={};(d.items||[]).forEach(x=>{(byTs[x.ts]=byTs[x.ts]||[]).push(x);});
  histSnaps=Object.entries(byTs).sort((a,b)=>a[0]<b[0]?1:-1);
  const opts=histSnaps.map(([ts,rows],i)=>`<option value="${i}">${esc((ts||'').replace('T',' ').slice(0,19))} · ${rows.length} inc</option>`).join('');
  if(ce('cmpA')){ce('cmpA').innerHTML=opts;ce('cmpB').innerHTML=opts;if(histSnaps.length>1){ce('cmpA').value=1;ce('cmpB').value=0;}cmpRun();}
  }).catch(e=>{});}
function cmpRun(){if(!ce('cmpA'))return;if(histSnaps.length<2){ce('cmpOut').innerHTML='<span style="color:var(--mut);font-size:13px">Guarda al menos dos snapshots para comparar.</span>';return;}
  const A=histSnaps[+ce('cmpA').value],B=histSnaps[+ce('cmpB').value];if(!A||!B)return;
  const ra=A[1],rb=B[1],ipsA=new Set(ra.map(x=>x.ip)),ipsB=new Set(rb.map(x=>x.ip));
  const nuevas=[...ipsB].filter(ip=>!ipsA.has(ip)),resueltas=[...ipsA].filter(ip=>!ipsB.has(ip));
  const critA=ra.filter(x=>x.severidad==='Crítica').length,critB=rb.filter(x=>x.severidad==='Crítica').length;
  const kpi=(l,a,b)=>{const dd=b-a;return `<div class=srv style=text-align:center><div style="color:var(--mut);font-size:11px">${l}</div><div style="font-size:22px;font-weight:800;margin:3px 0">${a} → ${b}</div><div style="font-size:12px;color:${dd>0?'var(--red)':dd<0?'var(--grn)':'var(--mut)'}">${dd>0?'▲ +'+dd:dd<0?'▼ '+dd:'sin cambio'}</div></div>`;};
  ce('cmpOut').innerHTML=`<div style="display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:12px">${kpi('Incidentes',ra.length,rb.length)}${kpi('Críticos',critA,critB)}</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
     <div><div style="color:var(--red);font-size:11px;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px">Nuevas (${nuevas.length})</div>${nuevas.map(ip=>`<div class=mono style="font-size:12.5px;color:#ff93a0">+ ${esc(ip)}</div>`).join('')||'<span style=color:var(--mut)>—</span>'}</div>
     <div><div style="color:var(--grn);font-size:11px;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px">Resueltas (${resueltas.length})</div>${resueltas.map(ip=>`<div class=mono style="font-size:12.5px;color:#79b89f">− ${esc(ip)}</div>`).join('')||'<span style=color:var(--mut)>—</span>'}</div>
    </div>`;}

function animNum(el,to){const from=+(el.dataset.v||0);if(from===to){el.textContent=to;return;}
  el.dataset.v=to;const t0=performance.now();
  (function st(t){const k=Math.min(1,(t-t0)/600);el.textContent=Math.round(from+(to-from)*(1-Math.pow(1-k,3)));if(k<1)requestAnimationFrame(st);})(t0);}
function delta(el,now,was){const d=now-was;el.innerHTML=d===0?'<span style=color:var(--mut)>—</span>':(d>0?`<span style=color:var(--red)>▲ ${d}</span>`:`<span style=color:var(--grn)>▼ ${-d}</span>`);}
function spark(el,arr,color){if(!el)return;const w=88,h=26,n=arr.length;if(n<2){el.innerHTML='';return;}
  const mx=Math.max(...arr,1),p=arr.map((v,i)=>[i/(n-1)*w,h-2-(v/mx)*(h-4)]);
  const d=p.map((q,i)=>(i?'L':'M')+q[0].toFixed(1)+' '+q[1].toFixed(1)).join(' ');
  el.setAttribute('viewBox',`0 0 ${w} ${h}`);el.innerHTML=`<path d="${d} L${w} ${h} L0 ${h} Z" fill="${color}1f" /><path d="${d}" fill=none stroke="${color}" stroke-width=1.6 />`;}

async function tick(){try{const r=await fetch('/api/panel');D=await r.json();if(D.modo&&D.modo!==MODO){MODO=D.modo;pintarModo();}stream();render();}catch(e){}}
function stream(){const s=D.web.stats;const dP=Math.max(0,s.procesados-prev.proc),dA=Math.max(0,s.ataques-prev.atk);
  if(prev.proc){epsN.push(Math.max(0,dP-dA));epsA.push(dA);if(epsN.length>40){epsN.shift();epsA.shift();}}
  hist.pet.push(s.procesados);hist.atk.push(s.ataques);hist.inc.push(s.incidentes);['pet','atk','inc'].forEach(k=>{if(hist[k].length>24)hist[k].shift();});
  ce('cEps').textContent=Math.round(dP/1.5);}
function render(){if(!D)return;const w=D.web,s=w.stats;
  const lvl=s.criticos?['CRÍTICO','var(--red)']:s.incidentes?['ELEVADO','var(--amb)']:['NORMAL','var(--grn)'];
  ce('cLevel').textContent=lvl[0];ce('cLevel').style.color=lvl[1];ce('navWeb').textContent=s.incidentes;
  document.body.classList.toggle('alert',s.criticos>0);
  if(sndOn&&s.criticos>(prev.crit||0))alarma();
  {const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);ticker(w.incidentes,ipP);}
  if(cur==='resumen'){
    animNum(ce('kPet'),s.procesados);animNum(ce('kAtk'),s.ataques);animNum(ce('kInc'),s.incidentes);animNum(ce('kCrit'),s.criticos);
    delta(ce('dPet'),s.procesados,prev.proc||s.procesados);delta(ce('dAtk'),s.ataques,prev.atk||s.ataques);delta(ce('dInc'),s.incidentes,prev.inc||s.incidentes);delta(ce('dCrit'),s.criticos,prev.crit||s.criticos);
    ce('kTasa').textContent=(s.procesados?Math.round(100*s.ataques/s.procesados):0)+'% tasa';
    spark(ce('spPet'),hist.pet,CV('--blue'));spark(ce('spAtk'),hist.atk,CV('--amb'));spark(ce('spInc'),hist.inc,CV('--acc'));
    gauge('cGauge',s.health);epsChart();dona('cTipos',w.por_tipo);paisChart();srvBox(w.activos);incTable(w.incidentes);triaje(w.incidentes);}
  // tracking de tiempos (MTTD/MTTR de la sesión)
  {const nowT=Date.now();(w.incidentes||[]).forEach(i=>{if(!ipFirst[i.ip])ipFirst[i.ip]=nowT;});
   (w.bloqueadas||[]).forEach(ip=>{if(!ipBlock[ip])ipBlock[ip]=nowT;});}
  if(cur==='triaje'||cur==='campana')triaje(w.incidentes);
  if(cur==='mapa')updateMapa();
  if(cur==='web'){topo(w);incList(w.incidentes,'incWeb');actBox(w.activos);}
  if(cur==='consola')consola(w.feed);
  if(cur==='mitre')mitre(w.mitre);
  prev={proc:s.procesados,atk:s.ataques,inc:s.incidentes,crit:s.criticos};}
function mk(id){if(C[id])return C[id];const el=ce(id);if(!el)return null;C[id]=echarts.init(el);return C[id];}
function gauge(id,v){const c=mk(id);if(!c)return;c.setOption({series:[{type:'gauge',min:0,max:100,radius:'94%',center:['50%','60%'],
  progress:{show:true,width:9,roundCap:true,itemStyle:{color:v>=70?CV('--grn'):v>=40?CV('--amb'):CV('--red')}},
  axisLine:{roundCap:true,lineStyle:{width:9,color:[[1,CV('--line')]]}},axisTick:{show:false},splitLine:{show:false},axisLabel:{show:false},
  pointer:{width:3,length:'62%',itemStyle:{color:CV('--ink')}},anchor:{show:true,size:7,itemStyle:{color:CV('--ink')}},
  detail:{valueAnimation:true,fontSize:30,fontWeight:800,color:CV('--ink'),offsetCenter:[0,'26%'],formatter:'{value}'},
  title:{show:true,offsetCenter:[0,'58%'],color:CV('--mut'),fontSize:11,formatter:'Índice de salud'},data:[{value:v}]}]});}
/* Detección de anomalías: media móvil exponencial (EWMA) + z-score */
let anomCount=0;
function anomalias(arr,alpha=0.3,zmax=2.5){const out=[];let m=null,v=0;
  for(let k=0;k<arr.length;k++){const x=arr[k];
    if(m===null){m=x;v=1;continue;}
    const sd=Math.sqrt(v)||1,z=(x-m)/sd;
    if(z>=zmax&&x>m+1&&(k===arr.length-1||arr[k]>=arr[k-1]))out.push({idx:k,val:x,z:+z.toFixed(1)});
    const d=x-m;m=m+alpha*d;v=(1-alpha)*(v+alpha*d*d);}
  return out;}
function epsChart(){const c=mk('cEpsChart');if(!c)return;const x=epsN.map((_,i)=>i);
  const an=anomalias(epsA);anomCount=an.length;
  const mp=an.map(a=>({xAxis:a.idx,yAxis:(epsN[a.idx]||0)+a.val,value:'z'+a.z,
     itemStyle:{color:'#ff5d6e'},label:{color:'#fff',fontSize:9,position:'top'},symbol:'pin',symbolSize:28}));
  c.setOption({grid:{left:30,right:12,top:12,bottom:16},tooltip:Object.assign({trigger:'axis'},TT()),
   legend:{data:['Normal','Ataque'],right:0,top:0,textStyle:{color:CV('--mut'),fontSize:10},icon:'roundRect',itemWidth:9,itemHeight:9},
   xAxis:{type:'category',data:x,show:false,boundaryGap:false},yAxis:{type:'value',splitLine:{lineStyle:{color:CV('--line')}},axisLabel:{color:CV('--mut'),fontSize:9}},animationDuration:300,
   series:[{name:'Normal',type:'line',stack:'e',smooth:.4,symbol:'none',areaStyle:{color:'rgba(91,155,255,.16)'},lineStyle:{width:1.5,color:CV('--blue')},data:epsN},
    {name:'Ataque',type:'line',stack:'e',smooth:.4,symbol:'none',areaStyle:{color:'rgba(255,93,110,.26)'},lineStyle:{width:1.5,color:CV('--red')},data:epsA,
     markPoint:{data:mp,silent:true}}]});
  const tag=ce('anomTag');if(tag){tag.textContent=anomCount?anomCount+' anomalía'+(anomCount>1?'s':''):'flujo normal';tag.style.color=anomCount?'#ff5d6e':'var(--mut)';}}
function dona(id,obj){const c=mk(id);if(!c)return;const col={'Escaneo de rutas':'#5b9bff','Fuerza bruta':'#ffb340','Rutas sensibles':'#a78bfa','Explotación web':'#ff5d6e','Inyección de comandos':'#4fd9ff','SSRF':'#f0a6ff'};
  const data=Object.entries(obj).map(([k,v])=>({name:k,value:v,itemStyle:{color:col[k]||'#5b9bff'}}));
  c.setOption({tooltip:Object.assign({trigger:'item'},TT()),legend:{type:'scroll',bottom:0,textStyle:{color:CV('--mut'),fontSize:10}},
   series:[{type:'pie',radius:['48%','74%'],center:['50%','44%'],label:{show:false},itemStyle:{borderColor:CV('--panel'),borderWidth:3},data:data.length?data:[{name:'sin ataques',value:1,itemStyle:{color:CV('--line')}}]}]});}
function paisChart(){const c=mk('cPais');if(!c||!D.geo)return;const agg={};D.geo.forEach(g=>{agg[g.pais]=(agg[g.pais]||0)+(g.eventos||1);});
  const e=Object.entries(agg).sort((a,b)=>b[1]-a[1]).slice(0,7).reverse();
  c.setOption({grid:{left:104,right:18,top:8,bottom:8},tooltip:Object.assign({trigger:'axis',axisPointer:{type:'shadow'}},TT()),
   xAxis:{type:'value',splitLine:{lineStyle:{color:CV('--line')}},axisLabel:{color:CV('--mut'),fontSize:9}},
   yAxis:{type:'category',data:e.map(x=>(FLAG[x[0]]||'🏴')+' '+x[0]),axisLabel:{color:CV('--ink2'),fontSize:11},axisLine:{show:false},axisTick:{show:false}},
   series:[{type:'bar',data:e.map(x=>x[1]),barWidth:'56%',itemStyle:{color:CV('--acc'),borderRadius:[0,5,5,0]}}]});}
function srvBox(act){ce('srvBox').innerHTML=(act||[]).map(a=>{const col=a.estado==='Crítico'?'#ff5d6e':a.estado==='Atención'?'#ffb340':'#34d399';
  return `<div class=srv><div class=r><b style=font-size:13px>${esc(a.nombre)}</b><span class=pill style="background:${col}22;color:${col}">${a.estado}</span></div><div style="color:var(--mut);font-size:11px;margin:5px 0">${a.peticiones} pet · ${a.ataques} ataque · ${a.incidentes} inc</div><div class=mini><i style="width:${a.salud}%;background:${col}"></i></div></div>`;}).join('')||'<span style=color:var(--mut)>—</span>';}
function fq(){return (ce('q')&&ce('q').value||'').toLowerCase().trim();}
/* ===== Motor de puntuación de riesgo (algoritmo ponderado, 0-100) ===== */
const MITRE_W={T1190:12,T1133:11,T1210:11,T1059:10,T1499:9,T1110:8,T1046:6,T1595:5,T1071:7};
const MITRE_NOM={T1190:'Exploit de servicio público',T1110:'Fuerza bruta',T1046:'Escaneo de red',T1133:'Acceso remoto externo',T1499:'Denegación de servicio',T1059:'Ejecución de comandos'};
/* ===== Reputación de IP offline (threat-intel local, sin red) ===== */
const REPUT=[
  {re:/^185\.220\.(100|101|102)\./,etq:'Nodo de salida Tor',w:16},
  {re:/^(171\.25\.193|199\.87\.154|204\.13\.164|45\.154\.255)\./,etq:'Nodo de salida Tor',w:16},
  {re:/^45\.14[0-9]\./,etq:'Hosting abusivo (bulletproof)',w:14},
  {re:/^(194\.165\.16|193\.32\.162|45\.9\.148)\./,etq:'Hosting abusivo (bulletproof)',w:14},
  {re:/^91\.219\.23[0-9]\./,etq:'Rango asociado a botnet',w:13},
  {re:/^(185\.156\.7[0-3]|194\.26\.29)\./,etq:'C2 de malware conocido',w:15},
  {re:/^193\.142\.5[0-9]\./,etq:'Escáner masivo conocido',w:12},
  {re:/^(89\.248\.16[0-9]|71\.6\.1(3[2-9]|9[0-9])|198\.20\.6[4-9])\./,etq:'Escáner masivo (Shodan/Censys-like)',w:11},
  {re:/^103\.(7[0-9]|8[0-9])\./,etq:'IP reportada por abuso SSH/HTTP',w:10},
  {re:/^(43\.1(5[4-9]|6[0-9])|218\.92\.0)\./,etq:'Fuerza bruta SSH masiva',w:12},
  {re:/^(5|46|176|178)\.188\./,etq:'Proxy anónimo / VPN comercial',w:9},
  {re:/^(141\.98\.[0-9]|194\.147\.1[0-9])\./,etq:'Infraestructura de phishing',w:11},
  {re:/^(192\.168|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.)/,etq:'IP interna/privada (posible pivote)',w:4}
];
const PAIS_RISK={'Corea del Norte':7,'Rusia':5,'China':5,'Irán':5,'Bielorrusia':4,'Siria':4,'Rumanía':3,'Vietnam':3,'Nigeria':3,'Ucrania':3,'Pakistán':3,'Indonesia':2,'Brasil':2,'India':2,'Turquía':2,'Países Bajos':1};
function reputacion(ip,pais){let w=0;const listas=[];
  for(const r of REPUT){if(r.re.test(ip||'')){if(r.w>w)w=r.w;listas.push(r.etq);}}
  const pr=PAIS_RISK[pais]||0;if(pr)listas.push('Geolocalización de alto riesgo ('+pais+')');
  const score=Math.min(20,w+pr);
  const etq=score>=15?['Maliciosa','#ff5d6e']:score>=8?['Sospechosa','#ffb340']:score>0?['Dudosa','#5b9bff']:['Sin reportes','#7c8798'];
  return {score,etq,listas};}
const FMAX={Severidad:40,Volumen:20,'IA':18,MITRE:14,'Reincid.':10,'Reputación':20};
function riesgo(i,pais){
  const fsev={'Crítica':40,'Alta':28,'Media':15,'Baja':6}[i.sev]||10;
  const fvol=Math.min(20,Math.round(Math.log2((i.ev||1)+1)*4.2));        // volumen (escala log)
  const fia={'Alta':18,'Media':10,'Baja':4}[i.conf]||6;                   // confianza del modelo IA
  const tecs=(i.tecnicas&&i.tecnicas.length?i.tecnicas:[i.mitre]).filter(Boolean);
  const fmit=Math.min(14,Math.max(0,...tecs.map(t=>MITRE_W[t]||5)));       // criticidad MITRE
  const frec=Math.min(10,Math.max(0,(tecs.length-1)*5));                  // multi-técnica / reincidencia
  const rep=reputacion(i.ip,pais);                                        // threat-intel local
  const score=Math.max(1,Math.min(100,Math.round(fsev+fvol+fia+fmit+frec+rep.score)));
  const banda=score>=70?['CRÍTICO','#ff5d6e']:score>=45?['ALTO','#ffb340']:score>=25?['MEDIO','#5b9bff']:['BAJO','#7c8798'];
  return {score,banda,rep,f:{Severidad:fsev,Volumen:fvol,'IA':fia,MITRE:fmit,'Reincid.':frec,'Reputación':rep.score}};
}
function accion(i,r){
  if(r.score>=70)return'Bloquear la IP de inmediato y aislar el servidor afectado.';
  if((i.tipos||[]).some(t=>/fuerza|brute/i.test(t)))return'Forzar bloqueo tras N intentos y habilitar MFA en el acceso.';
  if((i.tipos||[]).some(t=>/escaneo|scan/i.test(t)))return'Limitar tasa (rate-limit) y ocultar banners del servicio.';
  if(r.score>=45)return'Bloquear la IP y revisar los logs del servidor objetivo.';
  return'Mantener en observación; añadir a lista de vigilancia.';
}
/* ===== Resumen de situación en lenguaje natural (NLG local) ===== */
function sitReport(inc,ipP){
  const n=inc.length;
  if(!n)return{txt:'<b style=color:var(--grn)>Sin incidentes activos.</b> El tráfico analizado es consistente con operación normal; ninguna IP supera el umbral de riesgo.',badge:['estable','var(--grn)']};
  const ranked=inc.map(i=>({i,r:riesgo(i,ipP[i.ip])})).sort((a,b)=>b.r.score-a.r.score);
  const crit=ranked.filter(x=>x.r.score>=70).length, alto=ranked.filter(x=>x.r.score>=45&&x.r.score<70).length;
  const cPais={},cTec={};inc.forEach(i=>{const p=ipP[i.ip]||'origen desconocido';cPais[p]=(cPais[p]||0)+1;(i.tipos||[]).forEach(t=>cTec[t]=(cTec[t]||0)+1);});
  const topPais=Object.entries(cPais).sort((a,b)=>b[1]-a[1])[0];
  const topTec=Object.entries(cTec).sort((a,b)=>b[1]-a[1])[0];
  const peor=ranked[0];
  const g=(FLAG[ipP[peor.i.ip]]||'');
  let txt=`Se detectaron <b style=color:var(--ink)>${n} incidentes activos</b>`;
  txt+=crit?`, de los cuales <b style=color:#ff5d6e>${crit} ${crit>1?'son de riesgo crítico':'es de riesgo crítico'}</b>`:'';
  txt+=alto?` y <b style=color:#ffb340>${alto} de riesgo alto</b>`:'';
  txt+='. ';
  if(topPais)txt+=`El mayor volumen de origen proviene de <b>${esc(topPais[0])}</b> (${topPais[1]} IP${topPais[1]>1?'s':''}). `;
  if(topTec)txt+=`La técnica predominante es <b>${esc(topTec[0])}</b>. `;
  txt+=`La amenaza prioritaria es ${g} <b class=mono style=color:${peor.r.banda[1]}>${esc(peor.i.ip)}</b> con score <b style=color:${peor.r.banda[1]}>${peor.r.score}/100</b> — ${esc(accion(peor.i,peor.r))}`;
  const badge=crit?['acción requerida','#ff5d6e']:alto?['elevado','#ffb340']:['monitoreo','#5b9bff'];
  return {txt,badge};
}
/* ===== Correlación multi-fuente: agrupa la misma IP por fuentes y tiempo ===== */
let corrHist=null;
function corrPinta(inc){const box=ce('corrList');if(!box)return;
  const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);const casos={};
  const add=(ip,fuente,tec,ev,pais)=>{const c=casos[ip]||(casos[ip]={ip,fuentes:new Set(),tecs:new Set(),apar:0,ev:0,pais:pais||''});
    c.fuentes.add(fuente);if(tec)String(tec).split(/[,\s]+/).forEach(t=>t&&c.tecs.add(t));c.apar++;c.ev+=(+ev||0);if(pais&&!c.pais)c.pais=pais;};
  (inc||[]).forEach(i=>add(i.ip,'web',(i.tecnicas||[i.mitre]).join(' '),i.ev,ipP[i.ip]));
  (corrHist||[]).forEach(h=>add(h.ip,h.fuente||'web',h.mitre,h.eventos,''));
  const arr=Object.values(casos).filter(c=>c.fuentes.size>1||c.apar>1||c.tecs.size>1).sort((a,b)=>(b.fuentes.size-a.fuentes.size)||(b.apar-a.apar));
  box.innerHTML=arr.length?arr.slice(0,10).map(c=>{
    const multi=c.fuentes.size>1,persist=c.apar>1;
    const col=multi?'#ff5d6e':persist?'#ffb340':'#5b9bff';
    const fb=[...c.fuentes].map(f=>`<span class=pill style="background:var(--panel);border:1px solid var(--line2);color:var(--ink2);font-size:10px">${esc(f)}</span>`).join(' ');
    const tb=[...c.tecs].slice(0,5).map(t=>`<span class=tag>${esc(t)}</span>`).join(' ');
    return `<div style="display:flex;align-items:center;gap:14px;background:var(--panel2);border:1px solid var(--line);border-left:3px solid ${col};border-radius:12px;padding:11px 15px">
      <div style="min-width:150px"><b class=mono style=color:var(--ink)>${FLAG[c.pais]||''} ${esc(c.ip)}</b><div style="font-size:11px;color:var(--mut);margin-top:2px">${esc(c.pais||'—')} · ${c.ev} eventos</div></div>
      <div style="flex:1;display:flex;flex-wrap:wrap;gap:6px;align-items:center">${fb} ${tb}</div>
      <div style="text-align:right;min-width:120px">${multi?`<span class=pill style="background:#ff5d6e22;color:#ff5d6e;font-size:10px">multi-fuente</span>`:''} ${persist?`<span class=pill style="background:#ffb34022;color:#ffb340;font-size:10px">reincidente ×${c.apar}</span>`:''}</div>
    </div>`;}).join(''):'<span style="color:var(--mut);font-size:13px">Sin correlaciones aún. Guarda snapshots o analiza IPsec para cruzar una misma IP entre fuentes y en el tiempo.</span>';}
function correlacion(inc){if(corrHist!==null)corrPinta(inc);
  if(corrHist===null||(corrTick++%8===0))
    fetch('/api/historial').then(r=>r.json()).then(d=>{corrHist=(d.items||[]);corrPinta(inc);}).catch(()=>{corrHist=corrHist||[];corrPinta(inc);});}
/* ===== Informe de campaña imprimible (PDF vía window.print) ===== */
function informeCampana(){if(!D)return;const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);
  const inc=D.web.incidentes||[];const s=D.web.stats||{};
  const ranked=inc.map(i=>({i,r:riesgo(i,ipP[i.ip])})).sort((a,b)=>b.r.score-a.r.score);
  const rep=sitReport(inc,ipP);
  const mi=D.web.mitre||[],obs=mi.filter(m=>m.observado).length,cob=mi.length?Math.round(obs/mi.length*100):0;
  const bloq=(D.web.bloqueadas||[]).length;
  const filas=ranked.map(({i,r})=>`<tr><td style="font-weight:700;color:${r.banda[1]}">${r.score}</td><td>${r.banda[0]}</td><td>${esc(i.ip)}</td><td>${esc(ipP[i.ip]||'—')}</td><td>${esc(i.sev)}</td><td>${esc((i.tipos||[]).join(', '))}</td><td>${esc(i.mitre)}</td><td>${i.ev}</td><td>${esc(reputacion(i.ip,ipP[i.ip]).etq[0])}</td></tr>`).join('');
  const fases=KC_PHASES.map(p=>{const c=inc.filter(i=>killchain(i).some(s=>s.p.id===p.id)).length;return `<span style="display:inline-block;border:1px solid #ccc;border-radius:6px;padding:4px 10px;margin:3px">${esc(p.nom)}: <b>${c}</b></span>`;}).join('');
  const now=new Date().toLocaleString('es-PE');
  const html=`<!doctype html><html><head><meta charset=utf-8><title>Informe de campaña · Cyber4 SOC</title>
   <style>body{font-family:Segoe UI,Arial,sans-serif;color:#1a2233;margin:38px;font-size:13px}h1{font-size:22px;margin:0 0 2px}h2{font-size:15px;border-bottom:2px solid #4fd9ff;padding-bottom:4px;margin-top:24px}
   .sub{color:#667;margin-bottom:16px}.kpis{display:flex;gap:10px;margin:14px 0}.k{flex:1;border:1px solid #dde;border-radius:10px;padding:12px;text-align:center}.k b{font-size:26px;display:block;color:#0a7}
   table{width:100%;border-collapse:collapse;margin-top:8px}th,td{border:1px solid #dde;padding:6px 8px;text-align:left;font-size:12px}th{background:#f2f6fa}
   .box{background:#f7fafd;border:1px solid #e2e8f0;border-left:4px solid #4fd9ff;border-radius:8px;padding:12px 14px;line-height:1.6}@media print{body{margin:14mm}}</style></head>
   <body><h1>Informe de campaña — Cyber4 SOC</h1><div class=sub>Generado ${now} · plataforma 100% local</div>
   <div class=kpis><div class=k><b>${inc.length}</b>Incidentes</div><div class=k><b>${s.criticos||0}</b>Críticos</div><div class=k><b>${cob}%</b>Cobertura MITRE</div><div class=k><b>${bloq}</b>IPs bloqueadas</div></div>
   <h2>Resumen de situación</h2><div class=box>${rep.txt.replace(/<[^>]+>/g,m=>/<\/?b|<\/?span|mono/.test(m)?m:'')}</div>
   <h2>Progreso por fase (kill-chain)</h2><div>${fases}</div>
   <h2>Incidentes priorizados por riesgo</h2><table><tr><th>Score</th><th>Banda</th><th>IP</th><th>País</th><th>Sev</th><th>Tipos</th><th>MITRE</th><th>Ev</th><th>Reputación</th></tr>${filas||'<tr><td colspan=9>Sin incidentes</td></tr>'}</table>
   <p style="margin-top:22px;color:#889;font-size:11px">Cyber4 — detección OWASP + IA · correlación · MITRE ATT&CK · reputación local. Documento para fines académicos/operativos.</p>
   </body></html>`;
  // iframe oculto en vez de window.open (bloqueado en la app de escritorio)
  let f=document.getElementById('c4pdf');if(f)f.remove();
  f=document.createElement('iframe');f.id='c4pdf';f.style.cssText='position:fixed;right:0;bottom:0;width:0;height:0;border:0';
  document.body.appendChild(f);
  const doc=f.contentWindow.document;doc.open();doc.write(html);doc.close();
  setTimeout(()=>{try{f.contentWindow.focus();f.contentWindow.print();}catch(e){}},450);}
/* ===== Panorama de campaña + tablero kill-chain global ===== */
function campana(inc){const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);
  // KPIs SOC
  const mi=D.web.mitre||[];const obs=mi.filter(m=>m.observado).length;
  const cob=mi.length?Math.round(obs/mi.length*100):0;
  const bloq=(D.web.bloqueadas||[]).length,ni=(inc||[]).length;
  const mit=ni?Math.round(bloq/ni*100):0;
  const rie=ni?Math.round((inc.reduce((a,i)=>a+riesgo(i,ipP[i.ip]).score,0))/ni):0;
  const pset=new Set((inc||[]).map(i=>ipP[i.ip]||'—'));
  if(ce('kCob')){ce('kCob').textContent=cob+'%';ce('kCobD').textContent=obs+'/'+mi.length+' técnicas';}
  if(ce('kMit')){ce('kMit').textContent=mit+'%';ce('kMitD').textContent=bloq+' de '+ni+' bloqueadas';}
  if(ce('kRie'))ce('kRie').textContent=rie;
  if(ce('kPais')){ce('kPais').textContent=pset.size;ce('kPaisD').textContent=[...pset].slice(0,3).join(', ')||'—';}
  const board=ce('campBoard');
  const cols={recon:[],acceso:[],ejec:[],impacto:[]};
  let maxFase=-1;const paises=new Set();
  (inc||[]).forEach(i=>{paises.add(ipP[i.ip]||'—');const ch=killchain(i);
    ch.forEach(s=>{cols[s.p.id].push({ip:i.ip,pais:ipP[i.ip],mitre:i.mitre,sev:i.sev});
      const fi=KC_PHASES.findIndex(p=>p.id===s.p.id);if(fi>maxFase)maxFase=fi;});});
  if(board)board.innerHTML=KC_PHASES.map(p=>{const items=cols[p.id];
    return `<div style="background:var(--panel2);border:1px solid var(--line);border-top:3px solid ${p.col};border-radius:12px;padding:12px;min-height:120px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:9px"><b style="color:${p.col};font-size:12.5px">${esc(p.nom)}</b><span class=pill style="background:${p.col}22;color:${p.col}">${items.length}</span></div>
      ${items.length?items.map(it=>`<div style="background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:6px 9px;margin-bottom:6px"><b class=mono style="font-size:12px;color:var(--ink)">${FLAG[it.pais]||''} ${esc(it.ip)}</b><div style="font-size:10.5px;color:var(--mut)">${esc(it.mitre)} · ${esc(it.sev)}</div></div>`).join(''):'<div style="color:var(--mut);font-size:11.5px;padding:6px 0">sin actividad</div>'}
    </div>`;}).join('');
  const rep=ce('campRep');if(rep){const n=(inc||[]).length;
    if(!n){rep.innerHTML='<b style=color:var(--grn)>Sin campaña activa.</b> No hay atacantes en progreso.';if(ce('campBadge')){ce('campBadge').textContent='inactiva';ce('campBadge').style.color='var(--grn)';}}
    else{const faseN=maxFase>=0?KC_PHASES[maxFase].nom:'—',faseC=maxFase>=0?KC_PHASES[maxFase].col:'var(--mut)';
      rep.innerHTML=`La campaña involucra <b style=color:var(--ink)>${n} IP${n>1?'s':''} atacantes</b> desde <b>${paises.size} país${paises.size>1?'es':''}</b> (${[...paises].map(esc).join(', ')}). `+
        `El avance más profundo alcanzado es <b style=color:${faseC}>${esc(faseN)}</b>. `+
        `${cols.ejec.length||cols.impacto.length?'<b style=color:#ff5d6e>Hay atacantes ejecutando o impactando — contención prioritaria.</b>':'Los atacantes aún no logran ejecución; reforzar el perímetro frena la campaña.'}`;
      if(ce('campBadge')){const b=cols.impacto.length?['impacto activo','#ff5d6e']:cols.ejec.length?['ejecución en curso','#a78bfa']:['contenida en perímetro','#ffb340'];ce('campBadge').textContent=b[0];ce('campBadge').style.color=b[1];}}}
  // MTTD / MTTR (sesión)
  const now=Date.now();const detLat=[];Object.keys(ipFirst).forEach(ip=>{if(((inc||[]).some(i=>i.ip===ip)))detLat.push((now-ipFirst[ip])/1000);});
  const resp=[];Object.keys(ipBlock).forEach(ip=>{if(ipFirst[ip])resp.push((ipBlock[ip]-ipFirst[ip])/1000);});
  const fmt=x=>x<60?Math.round(x)+'s':Math.floor(x/60)+'m '+Math.round(x%60)+'s';
  if(ce('mttd')){const mn=detLat.length?Math.min(...detLat):null;ce('mttd').textContent=mn===null?'—':mn<2?'inmediata':'<'+fmt(mn);}
  if(ce('mttr'))ce('mttr').textContent=resp.length?fmt(resp.reduce((a,b)=>a+b,0)/resp.length):'—';
  // línea de tiempo (buckets de la sesión)
  const c=mk('campTime');if(c){const xs=hist.atk.map((_,k)=>k);
    c.setOption({grid:{left:30,right:12,top:14,bottom:18},tooltip:Object.assign({trigger:'axis'},TT()),
      legend:{data:['Ataques','Incidentes'],right:0,top:0,textStyle:{color:CV('--mut'),fontSize:10},icon:'roundRect',itemWidth:9,itemHeight:9},
      xAxis:{type:'category',data:xs,show:false,boundaryGap:false},yAxis:{type:'value',splitLine:{lineStyle:{color:CV('--line')}},axisLabel:{color:CV('--mut'),fontSize:9}},
      series:[{name:'Ataques',type:'line',smooth:.4,symbol:'none',areaStyle:{color:'rgba(255,93,110,.18)'},lineStyle:{width:1.6,color:CV('--red')},data:hist.atk},
       {name:'Incidentes',type:'line',smooth:.4,symbol:'none',lineStyle:{width:1.6,color:CV('--acc')},data:hist.inc}]});}
}
/* ===== Investigación de IP: dossier de pivote ===== */
function investigarIP(ip){ip=(ip&&typeof ip==='string'?ip:(ce('invIp')&&ce('invIp').value||'')).trim();
  const out=ce('invOut');if(!out)return;
  if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)){out.innerHTML='<span style="color:var(--amb);font-size:13px">Introduce una IP válida (ej. 45.141.84.12).</span>';return;}
  if(ce('invIp'))ce('invIp').value=ip;
  const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);const pais=ipP[ip]||'';
  const geo=(D.geo||[]).find(g=>g.ip===ip);
  const incs=(D.web.incidentes||[]).filter(i=>i.ip===ip);
  const rep=reputacion(ip,pais);
  const hist=(corrHist||[]).filter(h=>h.ip===ip);
  const bl=(D.web.bloqueadas||[]).includes(ip);
  const r=incs.length?riesgo(incs[0],pais):null;
  let h=`<div style="display:flex;gap:14px;flex-wrap:wrap;align-items:center;margin-bottom:12px">
    <div style="font-size:20px;font-weight:800" class=mono>${FLAG[pais]||''} ${esc(ip)}</div>
    ${r?`<span class=pill style="background:${r.banda[1]}22;color:${r.banda[1]}">riesgo ${r.score}/100 · ${r.banda[0]}</span>`:''}
    <span class=pill style="background:${rep.etq[1]}22;color:${rep.etq[1]}">reputación: ${rep.etq[0]}</span>
    ${bl?'<span class=pill style="background:#2ddf9b22;color:#2ddf9b">bloqueada</span>':''}</div>`;
  h+='<div style="display:grid;grid-template-columns:repeat(2,1fr);gap:12px">';
  h+=`<div style="background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:12px"><b style="font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.5px">Geolocalización</b><div style="margin-top:6px;font-size:13px">País: <b>${esc(pais||'desconocido')}</b>${geo?`<br>Coord: <span class=mono>${(+geo.lat).toFixed(2)}, ${(+geo.lon).toFixed(2)}</span><br>Eventos geo: ${geo.eventos||'—'}`:''}</div></div>`;
  h+=`<div style="background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:12px"><b style="font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.5px">Threat-intel</b><div style="margin-top:6px;font-size:13px">Nivel: <b style="color:${rep.etq[1]}">${rep.etq[0]}</b>${rep.listas.length?'<ul style="margin:6px 0 0 16px;padding:0">'+rep.listas.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>':'<br><span style=color:var(--mut)>sin reportes en las listas locales</span>'}</div></div>`;
  h+='</div>';
  if(incs.length){const i=incs[0];h+=`<div style="margin-top:12px;background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:12px">
    <b style="font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.5px">Incidente activo</b>
    <div style="margin-top:6px;font-size:13px">${esc(i.sev)} · ${i.ev} eventos · ${esc((i.tipos||[]).join(', '))} · MITRE ${esc(i.mitre)} · servidor ${esc(i.servidor||'—')}</div>
    ${kcHTML(i).replace('<h4>','<h4 style="margin-top:12px">')}
    <div style="margin-top:10px"><button onclick="openInc(${D.web.incidentes.indexOf(i)})" style="background:var(--acc);color:#04121a;border:0;border-radius:8px;padding:7px 14px;font-weight:700;font-size:12.5px;cursor:pointer">Abrir caso completo</button>
    <button onclick="blockInc('${ip}')" style="background:var(--red);color:#fff;border:0;border-radius:8px;padding:7px 14px;font-weight:700;font-size:12.5px;cursor:pointer;margin-left:8px">Bloquear IP</button></div></div>`;}
  else h+='<div style="margin-top:12px;color:var(--mut);font-size:13px">No hay incidente activo para esta IP en este momento.</div>';
  h+=`<div style="margin-top:12px;font-size:12.5px;color:var(--ink2)"><b>Apariciones en el histórico:</b> ${hist.length} ${hist.length?'· fuentes: '+[...new Set(hist.map(x=>x.fuente||'web'))].map(esc).join(', '):''}</div>`;
  out.innerHTML=h;}
function triaje(inc){const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);correlacion(inc);campana(inc);
  const rep=sitReport(inc||[],ipP);
  if(ce('sitRep'))ce('sitRep').innerHTML=rep.txt;
  if(ce('sitBadge')){ce('sitBadge').textContent=rep.badge[0];ce('sitBadge').style.color=rep.badge[1];ce('sitBadge').style.borderColor=rep.badge[1]+'66';}
  if(ce('navTri'))ce('navTri').textContent=(inc||[]).length;
  const ranked=(inc||[]).map(i=>({i,r:riesgo(i,ipP[i.ip])})).sort((a,b)=>b.r.score-a.r.score);
  const box=ce('triageList');if(!box)return;
  box.innerHTML=ranked.map(({i,r})=>{const p=ipP[i.ip]||'—',idx=D.web.incidentes.indexOf(i);
    const bars=Object.entries(r.f).map(([k,v])=>`<div style="text-align:center"><div style="height:34px;width:20px;background:var(--panel2);border-radius:4px;position:relative;overflow:hidden;margin:0 auto"><i style="position:absolute;bottom:0;left:0;right:0;height:${Math.round(v/(FMAX[k]||14)*100)}%;background:${r.banda[1]}"></i></div><div style="font-size:9px;color:var(--mut);margin-top:3px">${k}</div></div>`).join('');
    return `<div onclick=openInc(${idx}) style="cursor:pointer;display:flex;align-items:center;gap:16px;background:var(--panel2);border:1px solid var(--line);border-left:3px solid ${r.banda[1]};border-radius:12px;padding:13px 16px">
      <div style="text-align:center;min-width:64px"><div style="font-size:30px;font-weight:800;color:${r.banda[1]};line-height:1">${r.score}</div><div style="font-size:9.5px;color:var(--mut)">/ 100</div><span class=pill style="background:${r.banda[1]}22;color:${r.banda[1]};font-size:9.5px;margin-top:3px;display:inline-block">${r.banda[0]}</span></div>
      <div style="flex:1;min-width:0">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap"><b class=mono style=color:var(--ink)>${FLAG[p]||''} ${esc(i.ip)}</b><span class=tag>${esc(i.mitre)}</span><span class=pill style="background:${r.rep.etq[1]}1f;color:${r.rep.etq[1]};font-size:10px" title="${esc(r.rep.listas.join(' · ')||'sin reportes')}">rep: ${esc(r.rep.etq[0])}</span><span style="color:var(--mut);font-size:12px">${esc((i.tipos||[]).join(', '))} · ${i.ev} eventos · ${esc(p)}</span></div>
        <div style="margin-top:6px;font-size:12.5px;color:var(--ink2)"><b style=color:${r.banda[1]}>Acción recomendada:</b> ${esc(accion(i,r))}</div>
      </div>
      <div style="display:flex;gap:7px;align-items:flex-end">${bars}</div>
    </div>`;}).join('')||'<span style=color:var(--mut)>Sin incidentes en cola.</span>';}
function incTable(inc){const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);const f=fq();
  let rows=(inc||[]).filter(i=>!f||i.ip.includes(f)||(i.mitre||'').toLowerCase().includes(f)||(ipP[i.ip]||'').toLowerCase().includes(f));
  rows=rows.map(i=>({i,r:riesgo(i,ipP[i.ip])})).sort((a,b)=>b.r.score-a.r.score);
  ce('incTbody').innerHTML=rows.slice(0,12).map(({i,r})=>{const col=SEV[i.sev]||'#888',p=ipP[i.ip]||'—';
   return `<tr onclick=openInc(${D.web.incidentes.indexOf(i)}) style=cursor:pointer><td><span style="display:inline-flex;align-items:center;gap:7px"><b style="color:${r.banda[1]};font-size:15px;font-variant-numeric:tabular-nums">${r.score}</b><div class=mini style=width:46px><i style="width:${r.score}%;background:${r.banda[1]}"></i></div></span></td><td><span class=pill style="background:${col}22;color:${col}">${esc(i.sev)}</span></td><td class=mono style=color:var(--ink)>${esc(i.ip)}</td><td>${FLAG[p]?`<span class=flag>${FLAG[p]}</span>`:''}${esc(p)}</td><td>${esc((i.tipos||[]).join(', '))} <span class=tag>${esc(i.mitre)}</span></td><td class=mono>${i.ev}</td><td><div style=display:flex;align-items:center;gap:7px><div class=mini style=width:54px><i style="width:${i.conf==='Alta'?90:i.conf==='Media'?55:25}%;background:${col}"></i></div><span style=color:var(--mut);font-size:11px>${esc(i.conf)}</span></div></td><td style=color:var(--mut)>${esc(i.ini)}</td></tr>`;}).join('')||'<tr><td colspan=8 style=color:var(--mut);padding:14px>Sin coincidencias</td></tr>';}
function incList(inc,box){const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);
  ce(box).innerHTML=(inc||[]).map(i=>{const col=SEV[i.sev]||'#888',p=ipP[i.ip]||'';
  return `<div class=srv onclick=openInc(${D.web.incidentes.indexOf(i)}) style="margin-bottom:8px;border-left:3px solid ${col};cursor:pointer"><div class=r><b class=mono>${FLAG[p]||''} ${esc(i.ip)}</b><span class=pill style="background:${col}22;color:${col}">${esc(i.sev)}</span></div><div style="color:var(--mut);font-size:11px;margin-top:4px">${i.ev} ev · ${esc((i.tipos||[]).join(', '))} · ${esc(i.mitre)}</div></div>`;}).join('')||'<span style=color:var(--mut)>Sin incidentes</span>';}
function actBox(act){ce('actBox').innerHTML=(act||[]).map(a=>{const col=a.estado==='Crítico'?'#ff5d6e':a.estado==='Atención'?'#ffb340':'#34d399';
  return `<div class=srv><div class=r><b>${esc(a.nombre)}</b><span class=pill style="background:${col}22;color:${col}">${a.estado}</span></div><div style="font-size:26px;font-weight:800;margin-top:5px">${a.salud}<span style=font-size:12px;color:var(--mut)> / 100</span></div><div style="color:var(--mut);font-size:11px">${a.peticiones} pet · ${a.ataques} ataque · ${a.criticos} críticos</div></div>`;}).join('');}
function consola(feed){const b=ce('consoleBox');if(!b)return;const keys=new Set();
  b.innerHTML=(feed||[]).map(f=>{const k=f.hora+f.ip+f.ruta;keys.add(k);const nw=!lastKeys.has(k);
   return `<div class="cl ${f.cat==='ataque'?'atk':'ok'} ${nw?'in':''}"><span class=t>${esc(f.hora)}</span> <span class=ip>${esc(f.ip)}</span> ${esc(f.metodo)} ${esc(f.ruta)} <span class=b>${f.codigo}</span></div>`;}).join('')+'<div class=cl style=margin-top:6px><span class=t>cyber4@soc</span>:~$ <span class=cur2>▍</span></div>';lastKeys=keys;}
function mitre(mx){ce('mitreBox').innerHTML=(mx||[]).map(m=>`<div class="mcell ${m.observado?'on':''}"><div class=tac>${esc(m.tactica)}</div><div class=tec>${esc(m.tecnica)}</div><div>${esc(m.nombre)}</div><div class=d>${esc(m.desc)}</div><div style=margin-top:8px><span class=pill style="background:${m.observado?'rgba(255,93,110,.15)':'rgba(124,135,152,.12)'};color:${m.observado?'#ff5d6e':'#7c8798'}">${m.observado?'● Detectada':'○ Sin señales'}</span></div></div>`).join('<div class=kcarrow><svg viewBox=\'0 0 24 24\' width=16 height=16 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d=\'M5 12h12M13 6l6 6-6 6\' /></svg></div>');}
function topo(w){
  const act=w.activos&&w.activos.length?w.activos:[{nombre:'web-01',estado:'OK'},{nombre:'web-02',estado:'OK'},{nombre:'api-01',estado:'OK'},{nombre:'tienda-01',estado:'OK'}];
  const bloq=w.bloqueadas||[],atks=(w.incidentes||[]).slice(0,4);
  const sig=JSON.stringify([act.map(a=>a.nombre+a.estado),atks.map(i=>i.ip+i.sev),bloq]);
  if(ce('topo').dataset.sig===sig)return; ce('topo').dataset.sig=sig;
  const col=e=>e==='Crítico'?'#ff5d6e':e==='Atención'?'#ffab38':'#34d399';
  const IC={globe:'<circle cx=12 cy=12 r=9 /><path d="M3 12h18" /><path d="M12 3c2.6 2.4 4 5.6 4 9s-1.4 6.6-4 9c-2.6-2.4-4-5.6-4-9s1.4-6.6 4-9z" />',
    shield:'<path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z" /><path d="M9 12l2 2 4-4" />',
    server:'<rect x=3 y=4 width=18 height=7 rx=2 /><rect x=3 y=13 width=18 height=7 rx=2 /><path d="M6.5 7.5h0M6.5 16.5h0" stroke-width=2.4 />'};
  const icon=(n,cx,cy,sc,c)=>`<g transform="translate(${(cx-12*sc).toFixed(1)} ${(cy-12*sc).toFixed(1)}) scale(${sc})" stroke="${c}" stroke-width=1.7 fill=none stroke-linecap=round stroke-linejoin=round>${IC[n]}</g>`;
  const Y=172;
  const pk=(id,c,n,dur)=>{let o='';for(let k=0;k<n;k++)o+=`<circle r=4.5 fill="${c}" filter=url(#glow)><animateMotion dur=${dur}s begin=${(k*dur/n).toFixed(2)}s repeatCount=indefinite><mpath xlink:href=#${id} href=#${id} /></animateMotion></circle>`;return o;};
  const pkStop=(id,c,n,dur)=>{let o='';for(let k=0;k<n;k++)o+=`<circle r=4 fill="${c}" filter=url(#glow)><animateMotion dur=${dur}s begin=${(k*dur/n).toFixed(2)}s repeatCount=indefinite keyPoints="0;0.78" keyTimes="0;1" calcMode=linear><mpath xlink:href=#${id} href=#${id} /></animateMotion></circle>`;return o;};
  const sy=i=>92+i*94;let paths='',nodes='',pkts='';
  act.slice(0,4).forEach((a,i)=>{const c=col(a.estado),y=sy(i),id='ps'+i,atkd=a.estado!=='OK';
    paths+=`<path id=${id} d="M612 ${Y} C694 ${Y} 712 ${y} 790 ${y}" stroke="${c}" stroke-width=1.4 fill=none opacity=.32 />`;
    nodes+=`<g filter=url(#soft)><rect x=790 y=${y-26} width=190 height=52 rx=14 fill=var(--panel2) stroke="${c}" stroke-width=1.8 /></g>
      <circle cx=812 cy=${y} r=4.5 fill="${c}" />${atkd?`<circle cx=812 cy=${y} r=7 fill=none stroke="${c}" stroke-width=1.5><animate attributeName=r values="7;15" dur=1.6s repeatCount=indefinite /><animate attributeName=opacity values=".7;0" dur=1.6s repeatCount=indefinite /></circle>`:''}
      ${icon('server',834,y,0.85,c)}<text x=856 y=${y+6} fill=var(--ink) font-size=14.5 font-weight=600>${esc(a.nombre)}</text>`;
    pkts+=pk(id,c,3,2.4);});
  atks.forEach((it,k)=>{const c=SEV[it.sev]||'#ff5d6e',x=150+k*150,y=476,bl=bloq.includes(it.ip),id='pa'+k;
    paths+=`<path id=${id} d="M${x} ${y-16} Q ${x} 330 340 202" stroke="${bl?'#55627a':c}" stroke-width=1.3 fill=none opacity=.32 stroke-dasharray="5 6" />`;
    nodes+=`<g class=atkn style="animation-delay:${(k*0.45).toFixed(2)}s"><polygon points="${x},${y-16} ${x+13},${y+9} ${x-13},${y+9}" fill="${c}22" stroke="${c}" stroke-width=1.7 /><text x=${x} y=${y+7} font-size=14 font-weight=700 text-anchor=middle fill="${c}">!</text><text x=${x} y=${y+28} fill="${c}" font-size=12.5 text-anchor=middle>${esc(it.ip)}</text>${bl?`<g transform="translate(${x-6} ${y-32})"><rect x=0 y=5 width=12 height=8 rx=1.6 fill=none stroke=#55627a stroke-width=1.4 /><path d="M3 5V3.5a3 3 0 0 1 6 0V5" fill=none stroke=#55627a stroke-width=1.4 /></g>`:''}</g>`;
    pkts+= bl? pkStop(id,c,2,1.8) : pk(id,c,3,1.8);});
  const defs=`<defs><filter id=glow x=-60% y=-60% width=220% height=220%><feGaussianBlur stdDeviation=2.6 result=b /><feMerge><feMergeNode in=b /><feMergeNode in=SourceGraphic /></feMerge></filter><filter id=soft x=-40% y=-40% width=180% height=180%><feDropShadow dx=0 dy=3 stdDeviation=6 flood-color=#000 flood-opacity=.5 /></filter><linearGradient id=fwg x1=0 y1=0 x2=1 y2=1><stop offset=0 stop-color=#12324a /><stop offset=1 stop-color=#0c1623 /></linearGradient></defs>`;
  ce('topo').innerHTML=`<svg viewBox="0 0 1000 520" style=width:100%;height:auto>${defs}
   <path id=pin d="M138 ${Y} H300" stroke=var(--line2) stroke-width=1.8 fill=none opacity=.55 /><path id=pfw d="M380 ${Y} H560" stroke=var(--line2) stroke-width=1.8 fill=none opacity=.55 />
   ${paths}
   <circle cx=102 cy=${Y} r=23 fill=var(--panel2) stroke=var(--line2) stroke-width=1.4 />${icon('globe',102,Y,1.35,'#5b9bff')}<text x=102 y=${Y+44} fill=var(--mut) font-size=13 text-anchor=middle>Internet</text>
   <g filter=url(#soft)><rect x=302 y=${Y-33} width=78 height=66 rx=15 fill=url(#fwg) stroke=var(--acc) stroke-width=2.2 /></g>${icon('shield',341,Y,1.55,'#4fd9ff')}<text x=341 y=${Y+54} fill=var(--mut) font-size=13 text-anchor=middle>Firewall</text>
   <circle cx=600 cy=${Y} r=9 fill=var(--acc) filter=url(#glow) /><text x=600 y=${Y-20} fill=var(--mut) font-size=12 text-anchor=middle>switch</text>
   ${nodes}${pk('pin','#5b9bff',4,1.7)}${pk('pfw',CV('--acc'),4,1.7)}${pkts}
  </svg>
  <div class=legend style="font-size:13px;gap:20px;margin-top:4px"><span><span class=dot style=background:#5b9bff></span>Tráfico entrante</span><span><span class=dot style=background:#34d399></span>Servidor sano</span><span><span class=dot style=background:#ff5d6e></span>Bajo ataque</span><span><svg viewBox='0 0 24 24' width=12 height=12 style=vertical-align:-1px fill=none stroke=#55627a stroke-width=2><rect x=5 y=11 width=14 height=9 rx=2 /><path d='M8 11V7a4 4 0 0 1 8 0v4' /></svg> IP bloqueada</span></div>`;}
function initMapa(){if(mapReady){updateMapa();return;}fetch('/world.json').then(r=>r.json()).then(wj=>{echarts.registerMap('world',wj);C.cMapa=echarts.init(ce('cMapa'));
   C.cMapa.setOption({backgroundColor:'transparent',geo:{map:'world',roam:true,zoom:1.2,center:[-30,20],silent:true,itemStyle:{areaColor:CV('--panel2'),borderColor:CV('--line2'),borderWidth:.6},emphasis:{disabled:true}},
    series:[{name:'arc',type:'lines',coordinateSystem:'geo',zlevel:2,effect:{show:true,period:5,trailLength:.6,symbol:'circle',symbolSize:3.4,color:CV('--ink')},lineStyle:{width:1,opacity:.5,curveness:.3},blendMode:'lighter',data:[]},
     {name:'arc2',type:'lines',coordinateSystem:'geo',zlevel:2,effect:{show:true,period:5,delay:2500,trailLength:.6,symbol:'circle',symbolSize:2.6,color:CV('--acc')},lineStyle:{width:0,opacity:0,curveness:.3},data:[]},
     {name:'atk',type:'effectScatter',coordinateSystem:'geo',zlevel:3,rippleEffect:{brushType:'stroke',scale:3.2},symbolSize:8,data:[]},
     {name:'sede',type:'effectScatter',coordinateSystem:'geo',zlevel:4,rippleEffect:{scale:5},symbolSize:13,itemStyle:{color:CV('--acc')},label:{show:true,formatter:'Lima',position:'right',color:CV('--acc'),fontSize:11},data:[]}]});mapReady=true;updateMapa();});}
function updateMapa(){if(!mapReady||!D||!C.cMapa)return;const sede=D.sede,geo=D.geo||[];
  const arcs=geo.map(g=>({coords:[[g.lon,g.lat],[sede.lon,sede.lat]],lineStyle:{color:SEV[g.sev]||'#5b9bff'}}));
  C.cMapa.setOption({series:[{name:'arc',data:arcs},{name:'arc2',data:arcs},
   {name:'atk',data:geo.map(g=>({name:(FLAG[g.pais]||'')+' '+g.pais+' · '+g.ip,value:[g.lon,g.lat,g.eventos],itemStyle:{color:SEV[g.sev]||'#5b9bff'}}))},
   {name:'sede',data:[{name:sede.nombre,value:[sede.lon,sede.lat]}]}]});}
function applyTheme(t){const light=t==='light';document.documentElement.setAttribute('data-theme',light?'light':'dark');
  const b=ce('themeBtn');if(b)b.innerHTML=light?`<svg viewBox=\'0 0 24 24\' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><circle cx=12 cy=12 r=4.2 /><path d=\'M12 2v2M12 20v2M4 12H2M22 12h-2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19\' /></svg>`:`<svg viewBox=\'0 0 24 24\' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d=\'M21 12.8A8 8 0 1 1 11.2 3a6.5 6.5 0 0 0 9.8 9.8z\' /></svg>`;try{localStorage.setItem('c4theme',light?'light':'dark')}catch(e){}
  Object.values(C).forEach(c=>{try{c.dispose()}catch(e){}});C={};mapReady=false;render();if(cur==='mapa')setTimeout(initMapa,20);
  if(vpnLoaded)ce('vpnFrame').src='/ipsec?embed=1&theme='+(light?'light':'dark');}
function toggleTheme(){applyTheme(document.documentElement.getAttribute('data-theme')==='light'?'dark':'light');}
let MODO='demo';
function pintarModo(){const b=ce('modoBtn'),ban=ce('modoBanner'),real=MODO==='real';
  if(b){b.textContent=real?'REAL':'DEMO';b.style.background=real?'#2ddf9b22':'#ffb34022';b.style.color=real?'#2ddf9b':'#ffb340';}
  if(ban){ban.style.display='block';
    if(real){ban.style.background='#0e2a20';ban.style.color='#8ff0c4';ban.innerHTML='● <b>MODO REAL</b> — solo datos de tus equipos (syslog/SSH). Nada simulado. Si no llegan logs, los contadores están en cero. Conecta tus equipos en <b>VPN / IPsec → Syslog</b>.';}
    else{ban.style.background='#2a2410';ban.style.color='#ffd79a';ban.innerHTML='● <b>MODO DEMO</b> — datos simulados para presentación. Cambia a <b>REAL</b> (arriba) para ver solo tus equipos.';}}
  const sb=ce('simBtn');if(sb)sb.style.display='';}
function toggleModo(){const nuevo=MODO==='demo'?'real':'demo';
  if(nuevo==='real'&&!confirm('Cambiar a MODO REAL: se apaga el tráfico simulado y el panel mostrará SOLO datos reales de tus equipos (vía syslog/SSH). ¿Continuar?'))return;
  fetch('/api/modo',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({modo:nuevo})}).then(r=>r.json()).then(d=>{MODO=d.modo;pintarModo();prev={proc:0,atk:0,inc:0,crit:0};epsN=[];epsA=[];hist={pet:[],atk:[],inc:[]};tick();});}
function toggleFs(){try{if(document.fullscreenElement){document.exitFullscreen();}else{document.documentElement.requestFullscreen();}}catch(e){}}
function simularAtaque(){const b=ce('simBtn');if(b){b.classList.add('on');setTimeout(()=>b.classList.remove('on'),900);}
  /* LLENA TODO: lanza los ataques en el motor principal + la campaña IPsec y pasa a modo DEMO */
  fetch('/api/demo_total',{method:'POST'}).then(r=>r.json()).then(d=>{
    MODO='demo';pintarModo();if(sndOn)alarma();
    prev={proc:0,atk:0,inc:0,crit:0};setTimeout(tick,250);setTimeout(tick,1200);
  }).catch(()=>{});}
function mitreMap(){const m={};(D.web.mitre||[]).forEach(x=>m[x.tecnica]=[x.nombre,x.desc]);return m;}
/* ===== Kill-chain: reconstruye la secuencia del ataque sobre fases MITRE ===== */
const KC_PHASES=[
  {id:'recon',nom:'Reconocimiento',re:/escaneo|scan|rutas|sensibl|T1046|T1595|T1083/i,col:'#5b9bff'},
  {id:'acceso',nom:'Acceso inicial',re:/fuerza|brute|explot|peer|T1110|T1190|T1133/i,col:'#ffb340'},
  {id:'ejec',nom:'Ejecución',re:/inyec|comando|rce|ssrf|malform|T1059|T1210/i,col:'#a78bfa'},
  {id:'impacto',nom:'Impacto',re:/dos|denegaci|flood|exfil|T1499/i,col:'#ff5d6e'}
];
function faseDe(txt){for(const p of KC_PHASES){if(p.re.test(txt||''))return p;}return null;}
function killchain(i){
  const evs=(i.evidencia||[]).map(e=>({t:e.fecha||e.tiempo||'',txt:((e.categoria||'')+' '+(e.metodo||'')+' '+(e.ruta||e.mensaje||'')).trim()}));
  const tipos=((i.tipos||[]).join(' ')+' '+(i.tecnicas||[]).join(' ')+' '+(i.mitre||''));
  const buckets={};KC_PHASES.forEach(p=>buckets[p.id]=[]);
  evs.forEach(e=>{const p=faseDe(e.txt)||faseDe(tipos);if(p)buckets[p.id].push(e);});
  return KC_PHASES.filter(p=>buckets[p.id].length||p.re.test(tipos)).map(p=>({p,evs:buckets[p.id].slice(0,3)}));
}
function kcHTML(i){const ch=killchain(i);if(!ch.length)return'';
  const steps=ch.map((s,k)=>`<div style="display:flex;gap:12px">
     <div style="display:flex;flex-direction:column;align-items:center">
       <span style="width:14px;height:14px;border-radius:50%;background:${s.p.col};box-shadow:0 0 0 4px ${s.p.col}22;flex:none"></span>
       ${k<ch.length-1?`<span style="width:2px;flex:1;background:var(--line2);margin:3px 0"></span>`:''}</div>
     <div style="padding-bottom:${k<ch.length-1?'14px':'0'}"><b style="color:${s.p.col};font-size:13px">${k+1} · ${s.p.nom}</b>
       ${s.evs.map(e=>`<div style="color:var(--mut);font-size:11.5px;margin-top:2px"><span class=mono>${esc(e.t)}</span> ${esc(e.txt.slice(0,70))}</div>`).join('')||'<div style=color:var(--mut);font-size:11.5px;margin-top:2px>técnica detectada en este incidente</div>'}</div>
   </div>`).join('');
  return `<h4>Cadena del ataque (kill-chain)</h4><div style="padding:4px 2px">${steps}</div>`;}
function exportarCaso(idx){const i=D.web.incidentes[idx];if(!i)return;const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);
  const r=riesgo(i,ipP[i.ip]);
  const caso={generado:new Date().toISOString(),herramienta:'Cyber4 SOC',ip:i.ip,pais:ipP[i.ip]||null,severidad:i.sev,
    riesgo:{score:r.score,banda:r.banda[0],factores:r.f},reputacion:{nivel:r.rep.etq[0],listas:r.rep.listas},
    tecnicas:i.tecnicas||[i.mitre],tipos:i.tipos||[],eventos:i.ev,confianza:i.conf,servidor:i.servidor||null,
    killchain:killchain(i).map(s=>s.p.nom),recomendaciones:i.recs||(i.rec?[i.rec]:[]),evidencia:i.evidencia||[]};
  const blob=new Blob([JSON.stringify(caso,null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='caso_'+i.ip.replace(/\./g,'-')+'.json';a.click();}
function openInc(idx){const i=D.web.incidentes[idx];if(!i)return;const col=SEV[i.sev]||'#888',mm=mitreMap();
  const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);const R=riesgo(i,ipP[i.ip]);
  const tec=(i.tecnicas||[]).map(c=>`<div class=mitrebox><b>${esc(c)}</b> — ${esc((mm[c]||['',''])[0])}<br><span style=color:var(--mut)>${esc((mm[c]||['',''])[1])}</span></div>`).join('');
  const recs=(i.recs||(i.rec?[i.rec]:[])).map(r=>`<li>${esc(r)}</li>`).join('');
  const ev=(i.evidencia||[]).slice(0,12).map(e=>`<tr><td style=color:var(--mut)>${esc(e.fecha||e.tiempo||'')}</td><td class=mono>${esc(e.metodo||'')}</td><td class=mono style=color:var(--ink)>${esc(e.ruta||e.mensaje||'')}</td><td class=mono>${esc(e.codigo||'')}</td></tr>`).join('');
  const bl=(D.web.bloqueadas||[]).includes(i.ip),p=ipP[i.ip]||'';
  ce('mcard').innerHTML=`<span class=x onclick="closeMod()"><svg viewBox='0 0 24 24' width=18 height=18 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round><path d='M6 6l12 12M18 6L6 18' /></svg></span>
    <h2>${FLAG[p]||'<svg viewBox=\'0 0 24 24\' width=17 height=17 style=vertical-align:-2px fill=none stroke=currentColor stroke-width=1.8 stroke-linecap=round stroke-linejoin=round><circle cx=12 cy=12 r=9 /><path d=\'M3 12h18M12 3c2.6 2.4 4 5.6 4 9s-1.4 6.6-4 9c-2.6-2.4-4-5.6-4-9s1.4-6.6 4-9z\' /></svg>'} <span class=mono>${esc(i.ip)}</span> <span class=pill style="background:${col}22;color:${col};margin-left:6px">${esc(i.sev)}</span></h2>
    <div style=color:var(--mut);font-size:12.5px>${i.ev} eventos · ${esc((i.tipos||[]).join(', '))} · confianza ${esc(i.conf)} · servidor ${esc(i.servidor||'—')} · ${esc(p||'')}</div>
    <div style="display:flex;gap:14px;align-items:center;margin:14px 0 4px;flex-wrap:wrap">
      <div style="display:flex;align-items:center;gap:10px;background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:8px 14px"><div style="font-size:26px;font-weight:800;color:${R.banda[1]};line-height:1">${R.score}</div><div><div style="font-size:9.5px;color:var(--mut)">RIESGO / 100</div><span class=pill style="background:${R.banda[1]}22;color:${R.banda[1]};font-size:10px">${R.banda[0]}</span></div></div>
      <div style="font-size:12.5px"><div style="color:var(--mut);font-size:9.5px;text-transform:uppercase;letter-spacing:.5px">Reputación (threat-intel local)</div><b style="color:${R.rep.etq[1]}">${R.rep.etq[0]}</b>${R.rep.listas.length?' · <span style=color:var(--mut)>'+R.rep.listas.map(esc).join(' · ')+'</span>':''}</div>
      ${i.activo?`<div style="font-size:12.5px"><div style="color:var(--mut);font-size:9.5px;text-transform:uppercase;letter-spacing:.5px">Activo afectado</div><b style="color:var(--ink)">${esc(i.activo.nombre)}</b> · ${esc(i.activo.tipo||'')} · área ${esc(i.activo.area||'—')} · <span style="color:${i.activo.criticidad==='Crítica'?'#ff5d6e':i.activo.criticidad==='Alta'?'#ffb340':'var(--mut)'}">criticidad ${esc(i.activo.criticidad||'—')}</span> · dueño ${esc(i.activo.dueno||'—')}</div>`:''}
    </div>
    <div class=actbtns><button class="ab block ${bl?'done':''}" onclick="blockInc('${i.ip}')">${bl?'IP bloqueada':'Bloquear esta IP'}</button><button class="ab rules" onclick="location.href='/descargar/reglas?ip=${encodeURIComponent(i.ip)}'">Reglas de bloqueo</button><button class="ab rules" onclick="exportarCaso(${idx})">Exportar caso (JSON)</button></div>
    ${kcHTML(i)}
    <h4>Técnicas MITRE ATT&CK</h4>${tec||'<span style=color:var(--mut)>—</span>'}
    <h4>Recomendaciones de mitigación</h4><ul style=margin:2px 0 6px 18px;font-size:13px>${recs||'<li>Revisar la actividad de la IP.</li>'}</ul>
    <h4>Evidencia (peticiones que dispararon la alerta)</h4><table class=tbl><thead><tr><th>Fecha</th><th>Método</th><th>Ruta</th><th>Cód</th></tr></thead><tbody>${ev}</tbody></table>`;
  ce('modal').classList.add('on');}
function closeMod(){ce('modal').classList.remove('on');}
function blockInc(ip){fetch('/api/bloquear?ip='+encodeURIComponent(ip)).then(()=>{closeMod();tick();});}
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeMod();});
let presento=false,presoT=null,presoI=0;const PRESO=['mapa','web','consola','resumen','mitre'];
function presoStep(){if(!presento)return;go(PRESO[presoI%PRESO.length]);presoI++;presoT=setTimeout(presoStep,8000);}
function togglePreso(){presento=!presento;const b=ce('presoBtn');if(b)b.classList.toggle('on',presento);
  if(presento){b.innerHTML=`<svg viewBox=\'0 0 24 24\' fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x=6 y=5 width=4 height=14 rx=1 /><rect x=14 y=5 width=4 height=14 rx=1 /></svg>`;presoI=0;presoStep();}else{b.innerHTML=`<svg viewBox=\'0 0 24 24\' fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x=3 y=4 width=18 height=12 rx=1.5 /><path d=\'M8 20h8M12 16v4\' /></svg>`;clearTimeout(presoT);}}
(function(){let t='dark';try{t=localStorage.getItem('c4theme')||'dark'}catch(e){}document.documentElement.setAttribute('data-theme',t);const b=ce('themeBtn');if(b)b.innerHTML=t==='light'?`<svg viewBox=\'0 0 24 24\' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><circle cx=12 cy=12 r=4.2 /><path d=\'M12 2v2M12 20v2M4 12H2M22 12h-2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19\' /></svg>`:`<svg viewBox=\'0 0 24 24\' fill=none stroke=currentColor stroke-width=1.9 stroke-linecap=round stroke-linejoin=round><path d=\'M21 12.8A8 8 0 1 1 11.2 3a6.5 6.5 0 0 0 9.8 9.8z\' /></svg>`;})();
/* ticker de amenazas */
function ticker(inc,ipP){const el=ce('tickerIn');if(!el)return;
  const items=(inc||[]).slice(0,14).map(i=>`<span class="ev ${i.sev==='Crítica'?'c':''}">${FLAG[ipP[i.ip]]||'🌐'} <b>${esc(i.ip)}</b> · ${esc((i.tipos||[])[0]||'evento')} · ${esc(i.mitre)} · ${esc(ipP[i.ip]||'—')}</span>`);
  const html=items.length?items.join('<span style=color:var(--mut);opacity:.5> ◦ </span>'):'<span style=color:var(--mut)>sistema estable · sin incidentes</span>';
  if(el.dataset.h!==html){el.dataset.h=html;el.innerHTML=html+'<span style=padding:0 15px;color:var(--mut)>◦</span>'+html;}}
/* paleta en vivo */
const PAL=[['#4fd9ff','#22d3ee'],['#2be88b','#15c680'],['#ff5cf0','#e24ed0'],['#ffb340','#f59e0b'],['#a78bfa','#8b5cf6'],['#ff5d6e','#e23b50']];
let palI=0;
function applyPal(){const[a,b]=PAL[palI];const r=document.documentElement.style;
  r.setProperty('--acc',a);r.setProperty('--acc2',b);r.setProperty('--accSoft',a+'22');r.setProperty('--grid',a+'0a');
  Object.values(C).forEach(c=>{try{c.dispose()}catch(e){}});C={};mapReady=false;render();if(cur==='mapa')setTimeout(initMapa,20);}
function cyclePal(){palI=(palI+1)%PAL.length;try{localStorage.setItem('c4pal',palI)}catch(e){}applyPal();}
(function(){try{palI=+(localStorage.getItem('c4pal')||0)||0}catch(e){}if(palI)applyPal();})();
/* secuencia de arranque */
(function(){const el=ce('bootln'),box=ce('boot');if(!el||!box)return;
  const L=['cyber4@soc:~$ init --engines','[ OK ] motor_web .......... online','[ OK ] motor_ipsec ........ online','[ OK ] ia (isolation-forest) loaded','[ OK ] mitre att&ck ....... 5 tácticas','[ OK ] geoip .............. 20 regiones','[ OK ] world map .......... loaded','cyber4@soc:~$ launch --dashboard'];
  let i=0,txt='';(function ln(){if(i<L.length){txt+=L[i]+'\n';el.textContent=txt;i++;setTimeout(ln,190);}
   else{el.innerHTML=esc(txt)+'<span class=cur>█</span>';setTimeout(()=>{box.style.opacity=0;setTimeout(()=>box.remove(),500);},480);}})();})();
setInterval(()=>{ce('cClock').textContent=new Date().toLocaleTimeString('es-PE',{hour12:false});},1000);
window.addEventListener('resize',()=>Object.values(C).forEach(c=>{try{c.resize()}catch(e){}}));
const stl=document.createElement('style');stl.textContent='.flow{animation:dash 1s linear infinite}@keyframes dash{to{stroke-dashoffset:-22}}';document.head.appendChild(stl);
fetch('/api/modo').then(r=>r.json()).then(d=>{MODO=d.modo;pintarModo();}).catch(()=>pintarModo());
tick();setInterval(tick,1500);
</script>
</body></html>"""


_LANDING = r"""<!doctype html><html lang=es><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Cyber4 · Plataforma SOC con IA</title>
<style>
:root{--bg:#070a10;--panel:#0d1119;--line:#1a2130;--ink:#eef4fb;--mut:#8a97ab;
--acc:#4fd9ff;--acc2:#22d3ee;--red:#ff5d6e;--amb:#ffb340;--grn:#34d399;--blue:#5b9bff;--vio:#a78bfa}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter','Segoe UI',system-ui,Arial;background:var(--bg);color:var(--ink);
-webkit-font-smoothing:antialiased;overflow-x:hidden}
a{text-decoration:none;color:inherit}
.bgfx{position:fixed;inset:0;z-index:0;pointer-events:none;
background:radial-gradient(900px 480px at 80% -6%,rgba(79,217,255,.10),transparent),radial-gradient(700px 400px at 5% 20%,rgba(167,139,250,.06),transparent)}
.bgfx::before{content:"";position:absolute;inset:0;background-image:linear-gradient(rgba(79,217,255,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(79,217,255,.04) 1px,transparent 1px);background-size:44px 44px;mask-image:linear-gradient(180deg,#000,transparent 70%)}
.wrap{max-width:1180px;margin:0 auto;padding:0 28px;position:relative;z-index:1}
/* nav */
nav{display:flex;align-items:center;gap:26px;padding:20px 0}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:19px;letter-spacing:.3px}
.brand svg{width:30px;height:30px;color:var(--acc)}
nav .lk{color:var(--mut);font-size:14px;font-weight:500}nav .lk:hover{color:var(--ink)}
nav .sp{margin-left:auto}
.btn{display:inline-flex;align-items:center;gap:8px;background:var(--acc);color:#04121a;border:0;border-radius:999px;
padding:11px 22px;font-size:14px;font-weight:700;cursor:pointer;transition:.15s;box-shadow:0 8px 30px -10px rgba(79,217,255,.6)}
.btn:hover{transform:translateY(-1px);box-shadow:0 12px 36px -10px rgba(79,217,255,.8)}
.btn.ghost{background:transparent;color:var(--ink);border:1px solid var(--line);box-shadow:none}
.btn.ghost:hover{border-color:var(--acc);color:var(--acc)}
/* hero */
.hero{display:grid;grid-template-columns:1.05fr 1fr;gap:40px;align-items:center;padding:52px 0 40px}
@media(max-width:920px){.hero{grid-template-columns:1fr;gap:28px}}
.tagpill{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line);border-radius:999px;padding:6px 14px;font-size:12.5px;color:var(--acc);margin-bottom:22px;background:rgba(79,217,255,.06)}
.dotp{width:7px;height:7px;border-radius:50%;background:var(--grn);box-shadow:0 0 10px var(--grn)}
h1{font-size:54px;line-height:1.02;letter-spacing:-1.5px;font-weight:800;margin-bottom:18px}
@media(max-width:920px){h1{font-size:40px}}
h1 .g{background:linear-gradient(120deg,#4fd9ff,#22d3ee 60%,#a78bfa);-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{font-size:18px;color:var(--mut);line-height:1.55;max-width:540px;margin-bottom:26px}
.checks{display:flex;flex-wrap:wrap;gap:14px 26px;margin-bottom:30px}
.chk{display:flex;align-items:center;gap:9px;font-size:14.5px;color:var(--ink)}
.chk svg{width:19px;height:19px;color:var(--acc);flex-shrink:0}
.cta{display:flex;gap:14px;flex-wrap:wrap}
.note{margin-top:16px;color:var(--mut);font-size:13px}
/* mock */
.mock{position:relative}
.win{background:var(--panel);border:1px solid var(--line);border-radius:16px;overflow:hidden;box-shadow:0 40px 90px -40px rgba(0,0,0,.8)}
.winbar{display:flex;align-items:center;gap:7px;padding:11px 14px;border-bottom:1px solid var(--line);background:#0b0f17}
.winbar i{width:11px;height:11px;border-radius:50%}.winbar .u{margin-left:12px;color:var(--mut);font-size:12px;font-family:ui-monospace,monospace}
.winbar .on{margin-left:auto;color:var(--grn);font-size:11px;font-weight:700;display:flex;gap:6px;align-items:center}
.mbody{padding:16px;display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.mk{background:#0b0f18;border:1px solid var(--line);border-radius:11px;padding:11px}
.mk .n{font-size:22px;font-weight:800}.mk .l{font-size:9.5px;color:var(--mut);text-transform:uppercase;letter-spacing:.4px}
.mmap{grid-column:span 4;height:200px;border:1px solid var(--line);border-radius:11px;background:#0a0e16;position:relative;overflow:hidden}
.mmap text{font-size:10px;fill:var(--mut)}
.float{position:absolute;right:-16px;top:40px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:10px 14px;font-size:12px;box-shadow:0 20px 50px -20px rgba(0,0,0,.7);animation:fl 4s ease-in-out infinite}
@keyframes fl{0%,100%{transform:translateY(0)}50%{transform:translateY(-8px)}}
/* trust */
.trust{display:flex;align-items:center;gap:28px;flex-wrap:wrap;color:var(--mut);font-size:13px;padding:14px 0 36px;border-bottom:1px solid var(--line)}
.trust b{color:var(--ink)}
/* features */
.sec{padding:64px 0}
.eyebrow{color:var(--acc);font-size:13px;font-weight:700;letter-spacing:1px;text-transform:uppercase}
h2{font-size:34px;font-weight:800;letter-spacing:-.6px;margin:10px 0 10px}
.lead{color:var(--mut);font-size:16px;max-width:620px;margin-bottom:34px}
.fg{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
@media(max-width:820px){.fg{grid-template-columns:1fr}}
.fc{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;transition:.16s}
.fc:hover{border-color:rgba(79,217,255,.4);transform:translateY(-3px)}
.fc .ic{width:42px;height:42px;border-radius:11px;display:grid;place-items:center;background:rgba(79,217,255,.1);color:var(--acc);margin-bottom:14px}
.fc .ic svg{width:22px;height:22px;stroke:currentColor;fill:none;stroke-width:1.7}
.fc h3{font-size:16.5px;margin-bottom:7px}.fc p{color:var(--mut);font-size:13.5px;line-height:1.5}
/* pipeline */
.pipe{display:flex;gap:0;flex-wrap:wrap;margin-top:10px}
.st{flex:1;min-width:150px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;text-align:center}
.st b{display:block;color:var(--acc);font-size:13px;margin-bottom:6px}.st p{color:var(--mut);font-size:12.5px}
.ar{align-self:center;color:var(--acc);padding:0 8px;font-size:20px;animation:ar 1.6s infinite}@keyframes ar{0%,100%{opacity:.3}50%{opacity:1}}
/* cta band */
.band{margin:40px 0 70px;background:linear-gradient(120deg,rgba(79,217,255,.1),rgba(167,139,250,.08));border:1px solid var(--line);border-radius:22px;padding:46px;text-align:center}
.band h2{margin-bottom:10px}.band p{color:var(--mut);margin-bottom:24px}
footer{border-top:1px solid var(--line);padding:26px 0;color:var(--mut);font-size:13px;display:flex;gap:16px;flex-wrap:wrap;align-items:center}
footer .sp{margin-left:auto}
.mascot{position:absolute;top:-62px;right:22px;width:112px;text-align:center;z-index:3;animation:fl 5s ease-in-out infinite}
.mascot svg{width:92px;height:92px;filter:drop-shadow(0 0 10px rgba(79,217,255,.45))}
.bubble{display:inline-block;background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:5px 12px;font-size:11.5px;color:var(--acc);margin-bottom:6px;white-space:nowrap;font-family:ui-monospace,monospace}
@media(max-width:920px){.mascot{display:none}}
</style></head><body>
<div class=bgfx></div>
<div class=wrap>
  <nav>
    <div class=brand><svg viewBox="0 0 40 40" fill=none><path d="M20 3l14.7 8.5v17L20 37 5.3 28.5v-17L20 3z" stroke=currentColor stroke-width=2.2 stroke-linejoin=round /><circle cx=20 cy=20 r=3.4 fill=currentColor /></svg>Cyber4</div>
    <a class=lk href="#features">Plataforma</a><a class=lk href="#como">Cómo funciona</a><a class=lk href="#modulos">Módulos</a>
    <a class=lk href="https://github.com/noonaameed-ship-it/cyber4" target=_blank>GitHub</a>
    <span class=sp></span>
    <a class="btn ghost" href="/app">Entrar</a>
    <a class=btn href="/app">Abrir plataforma →</a>
  </nav>

  <section class=hero>
    <div>
      <div class=tagpill><span class=dotp></span>SOC en tiempo real · 100% local</div>
      <h1>Detecta, mitiga y <span class=g>monitorea amenazas</span> en vivo.</h1>
      <p class=sub>Plataforma tipo SOC con IA: analiza logs de servidores web e IPsec, detecta ataques con OWASP + Machine Learning, los mapea a MITRE ATT&CK y te deja responder al instante.</p>
      <div class=checks>
        <div class=chk><svg viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><path d="M20 6L9 17l-5-5" /></svg>Detección OWASP + IA</div>
        <div class=chk><svg viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><path d="M20 6L9 17l-5-5" /></svg>Mapa mundial de ataques</div>
        <div class=chk><svg viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><path d="M20 6L9 17l-5-5" /></svg>Mitigación + alertas</div>
        <div class=chk><svg viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2><path d="M20 6L9 17l-5-5" /></svg>Análisis IPsec (Mikrotik)</div>
      </div>
      <div class=cta>
        <a class=btn href="/app">Abrir la plataforma →</a>
        <a class="btn ghost" href="#como" style="display:inline-flex;align-items:center;gap:7px"><svg viewBox="0 0 24 24" width=15 height=15 fill=currentColor><path d="M8 5v14l11-7z" /></svg>Ver cómo funciona</a>
      </div>
      <p class=note>Corre en tu laptop, sin enviar datos a la nube. Open source en GitHub.</p>
    </div>
    <div class=mock>
      <div class=mascot>
        <div class=bubble>SOC activo ◉</div>
        <svg viewBox="0 0 120 120" fill=none>
          <line x1=60 y1=14 x2=60 y2=30 stroke=#4fd9ff stroke-width=3 stroke-linecap=round />
          <circle cx=60 cy=10 r=5 fill=#4fd9ff />
          <rect x=28 y=30 width=64 height=56 rx=16 fill=#0e1119 stroke=#4fd9ff stroke-width=3 />
          <rect x=19 y=46 width=8 height=22 rx=4 fill=#0e1119 stroke=#4fd9ff stroke-width=2.5 />
          <rect x=93 y=46 width=8 height=22 rx=4 fill=#0e1119 stroke=#4fd9ff stroke-width=2.5 />
          <circle cx=47 cy=54 r=7 fill=#4fd9ff /><circle cx=73 cy=54 r=7 fill=#4fd9ff />
          <circle cx=47 cy=54 r=2.5 fill=#0a0d13 /><circle cx=73 cy=54 r=2.5 fill=#0a0d13 />
          <path d="M48 70 q12 8 24 0" stroke=#4fd9ff stroke-width=3 stroke-linecap=round fill=none />
          <rect x=44 y=86 width=32 height=10 rx=4 fill=#0e1119 stroke=#4fd9ff stroke-width=2.5 />
        </svg>
      </div>
      <div class=win>
        <div class=winbar><i style=background:#ff5f57></i><i style=background:#febc2e></i><i style=background:#28c840></i><span class=u>cyber4 · soc</span><span class=on><span class=dotp></span>EN VIVO</span></div>
        <div class=mbody>
          <div class=mk><div class=n style=color:#4fd9ff>438</div><div class=l>Peticiones</div></div>
          <div class=mk><div class=n style=color:#ffb340>106</div><div class=l>Ataques</div></div>
          <div class=mk><div class=n>6</div><div class=l>Incidentes</div></div>
          <div class=mk><div class=n style=color:#ff5d6e>2</div><div class=l>Críticos</div></div>
          <div class=mmap>
            <svg viewBox="0 0 520 200" style=width:100%;height:100%>
              <defs><radialGradient id=lg cx=.5 cy=.5 r=.5><stop offset=0 stop-color=#4fd9ff stop-opacity=.5 /><stop offset=1 stop-color=#4fd9ff stop-opacity=0 /></radialGradient></defs>
              <ellipse cx=150 cy=130 rx=60 ry=60 fill=url(#lg) />
              <path d="M150 130 C250 40 330 40 430 70" stroke=#ff5d6e stroke-width=1.4 fill=none opacity=.8 />
              <path d="M150 130 C240 60 320 70 400 110" stroke=#ffb340 stroke-width=1.4 fill=none opacity=.8 />
              <path d="M150 130 C230 90 300 120 380 150" stroke=#5b9bff stroke-width=1.4 fill=none opacity=.8 />
              <circle cx=150 cy=130 r=5 fill=#4fd9ff /><text x=160 y=133>Lima</text>
              <circle cx=430 cy=70 r=4 fill=#ff5d6e /><circle cx=400 cy=110 r=4 fill=#ffb340 /><circle cx=380 cy=150 r=4 fill=#5b9bff />
              <text x=20 y=24>MAPA MUNDIAL DE AMENAZAS</text>
            </svg>
          </div>
        </div>
      </div>
      <div class=float style="display:inline-flex;align-items:center;gap:7px"><svg viewBox="0 0 24 24" width=15 height=15 fill=none stroke=#ff5d6e stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z" /><path d="M12 8v4M12 15.5h.01" /></svg><b style=color:#ff5d6e>Crítico</b> · 45.141.84.12 · T1190</div>
    </div>
  </section>

  <div class=trust>Construido sobre estándares reales: <b>OWASP Top 10</b> · <b>MITRE ATT&CK</b> · <b>Apache ECharts</b> · <b>Multivendor (syslog/API)</b> · <b>Mikrotik / FortiGate</b></div>

  <section class=sec id=features>
    <div class=eyebrow>La plataforma</div>
    <h2>Todo lo que un SOC necesita, en una sola app</h2>
    <p class=lead>Del log crudo a la respuesta: detección explicable, inteligencia artificial de apoyo y acciones de mitigación — con un panel que se entiende de un vistazo.</p>
    <div class=fg>
      <div class=fc><div class=ic><svg viewBox="0 0 24 24"><circle cx=11 cy=11 r=7 /><path d="M21 21l-4-4" /></svg></div><h3>Detección OWASP</h3><p>Reglas de firma para SQLi, XSS, escaneo, rutas sensibles, RCE y SSRF, con la evidencia de cada alerta.</p></div>
      <div class=fc><div class=ic><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=3 /><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2" /></svg></div><h3>IA de anomalías</h3><p>z-score robusto (mediana/MAD) marca IPs con comportamiento anómalo y confirma lo detectado por reglas — sin dependencias pesadas.</p></div>
      <div class=fc><div class=ic><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=9 /><path d="M3 12h18" /><path d="M12 3c2.6 2.4 4 5.6 4 9s-1.4 6.6-4 9" /></svg></div><h3>Mapa mundial</h3><p>Geolocaliza el origen de cada ataque y lo dibuja viajando hacia tus servidores, en vivo.</p></div>
      <div class=fc><div class=ic><svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z" /><path d="M9 12l2 2 4-4" /></svg></div><h3>Mitigación</h3><p>Bloquea la IP con un clic y genera reglas listas para iptables, Nginx y fail2ban.</p></div>
      <div class=fc><div class=ic><svg viewBox="0 0 24 24"><path d="M4 4h16v12H5.2L4 17.5z" /></svg></div><h3>Alertas por correo</h3><p>Aviso automático por SMTP ante incidentes críticos, con deduplicación.</p></div>
      <div class=fc><div class=ic><svg viewBox="0 0 24 24"><rect x=4 y=10 width=16 height=11 rx=2 /><path d="M8 10V7a4 4 0 0 1 8 0v3" /></svg></div><h3>VPN / IPsec</h3><p>Se conecta por SSH a tu Mikrotik y detecta intrusiones sobre el túnel (fuerza bruta, escaneo, peers no autorizados).</p></div>
    </div>
  </section>

  <section class=sec>
    <div class=eyebrow>Vista previa</div>
    <h2>El centro de operaciones, en vivo</h2>
    <p class=lead>Mapa mundial de amenazas, incidentes priorizados, consola en tiempo real y análisis IPsec — todo en una sola pantalla, con datos en movimiento.</p>
    <div class=win style="margin-top:6px">
      <div class=winbar><i style=background:#ff5f57></i><i style=background:#febc2e></i><i style=background:#28c840></i><span class=u>cyber4 · /app</span><span class=on><span class=dotp></span>EN VIVO</span></div>
      <img src="/media/preview.png" alt="Panel Cyber4 en vivo" style="width:100%;display:block" onerror="this.style.display='none'" />
    </div>
    <div class=win style="margin-top:16px">
      <div class=winbar><i style=background:#ff5f57></i><i style=background:#febc2e></i><i style=background:#28c840></i><span class=u>cyber4 · mapa de amenazas</span><span class=on><span class=dotp></span>EN VIVO</span></div>
      <img src="/media/map.png" alt="Mapa mundial de amenazas" style="width:100%;display:block" onerror="this.style.display='none'" />
    </div>
  </section>

  <section class=sec id=como>
    <div class=eyebrow>Cómo funciona</div>
    <h2>Del log a la respuesta, en 5 pasos</h2>
    <div class=pipe>
      <div class=st><b>1 · Ingesta</b><p>Lee y normaliza los logs.</p></div><div class=ar><svg viewBox="0 0 24 24" width=18 height=18 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
      <div class=st><b>2 · Detección</b><p>Reglas OWASP + firmas.</p></div><div class=ar><svg viewBox="0 0 24 24" width=18 height=18 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
      <div class=st><b>3 · IA</b><p>Confirma anomalías.</p></div><div class=ar><svg viewBox="0 0 24 24" width=18 height=18 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
      <div class=st><b>4 · Correlación</b><p>Agrupa en incidentes MITRE.</p></div><div class=ar><svg viewBox="0 0 24 24" width=18 height=18 fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M5 12h12M13 6l6 6-6 6" /></svg></div>
      <div class=st><b>5 · Respuesta</b><p>Alerta, bloquea, reporta.</p></div>
    </div>
  </section>

  <section class=band id=modulos>
    <div class=eyebrow>Empieza ahora</div>
    <h2>Abre el centro de operaciones</h2>
    <p>Monitoreo en vivo, mapa de amenazas, análisis IPsec y más — corriendo en tu equipo.</p>
    <a class=btn href="/app">Abrir la plataforma →</a>
  </section>

  <footer>
    <div class=brand style=font-size:16px><svg viewBox="0 0 40 40" fill=none><path d="M20 3l14.7 8.5v17L20 37 5.3 28.5v-17L20 3z" stroke=currentColor stroke-width=2.2 stroke-linejoin=round /><circle cx=20 cy=20 r=3.4 fill=currentColor /></svg>Cyber4</div>
    <span>· SOC con IA · 100% local</span>
    <span class=sp></span>
    <a class=lk href="https://github.com/noonaameed-ship-it/cyber4" target=_blank>GitHub</a>
    <span>© 2026 · MIT</span>
  </footer>
</div>
</body></html>"""
