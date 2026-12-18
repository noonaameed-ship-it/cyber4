# -*- coding: utf-8 -*-
"""
Cyber4 · generador del dashboard premium (HTML + Apache ECharts)
================================================================
Corre el motor de análisis y genera 'cyber4_dashboard.html', un panel SOC
interactivo que se abre en el navegador (sin servidor). Datos reales.
Uso:  python3 generar_dashboard.py
"""
import json
import motor, ia, metricas

NOMBRE = {"escaneo_rutas": "Escaneo de rutas", "fuerza_bruta": "Fuerza bruta HTTP",
          "rutas_sensibles": "Rutas sensibles", "explotacion_web": "Explotación web",
          "inyeccion_comandos": "Inyección de comandos", "ssrf": "SSRF"}


def recolectar(ruta="datos/access_demo.log"):
    """Analiza un archivo y devuelve los datos empaquetados para el dashboard."""
    df, stats, inc = motor.analizar(ruta)
    m = metricas.evaluar(ruta)
    return empaquetar(df, inc, stats["procesados"], m)



MESES = ['ene','feb','mar','abr','may','jun','jul','ago','sep','oct','nov','dic']
def fmt_rango(df):
    f = df["fecha"].dropna() if "fecha" in df else []
    if len(f) == 0:
        return "—"
    a, b = f.min(), f.max()
    if a.date() == b.date():
        return f"{a.day} {MESES[a.month-1]} {a.year}"
    return f"{a.day} {MESES[a.month-1]} – {b.day} {MESES[b.month-1]} {b.year}"

def empaquetar(df, inc, procesados=None, m=None):
    """Arma el diccionario de datos del dashboard a partir de un df ya analizado.
    Reutilizado por el monitoreo en vivo (sin archivo ni métricas etiquetadas)."""
    import pandas as pd
    _COLS_BASE = ["fecha", "ip", "metodo", "ruta", "codigo", "ua", "servidor", "categoria"]
    if df is None or len(df) == 0:
        df = pd.DataFrame(columns=_COLS_BASE)
    for _c in _COLS_BASE:
        if _c not in df.columns:
            df[_c] = [] if len(df) == 0 else None
    _, anomalas = ia.detectar_anomalias(df)
    if procesados is None:
        procesados = len(df)
    vacio = len(df) == 0
    atk = df[df.categoria != "normal"] if not vacio else df
    if not vacio and "fecha" in atk.columns and len(atk):
        serie = atk.set_index("fecha").resample("1D").size()
        timeline = [[d.strftime("%d %b"), int(v)] for d, v in serie.items() if v > 0]
    else:
        timeline = []
    incidentes = []
    for i in inc:
        incidentes.append({
            "ip": i["ip"], "sev": i["severidad"], "ev": i["eventos"], "rutas": i["rutas_unicas"],
            "tipos": [NOMBRE.get(t, t) for t in i["tipos"]], "mitre": i["mitre"],
            "conf": i["confianza"], "ini": i["inicio"].strftime("%d %b %H:%M") if i["inicio"] else "",
            "rec": i["recomendacion"],
            "recs": motor.recomendaciones_detalladas(i["tipos"]),
            "tecnicas": sorted({motor.MITRE.get(t, ("—",))[0] for t in i["tipos"]}),
            "servidor": i.get("servidor", "servidor-web"),
            "servidores": i.get("servidores", ["servidor-web"]),
            "evidencia": [{"fecha": str(e["fecha"])[5:16], "metodo": e["metodo"],
                           "ruta": e["ruta"][:60], "codigo": e["codigo"]} for e in i["evidencia"][:8]],
        })
    # activos: métricas por servidor monitoreado
    activos = []
    if "servidor" in df:
        inc_por_srv = {}
        for i in inc:
            for srv in i.get("servidores", ["servidor-web"]):
                inc_por_srv.setdefault(srv, []).append(i)
        for srv, g in df.groupby("servidor"):
            at = int((g.categoria != "normal").sum())
            lista = inc_por_srv.get(srv, [])
            crit = sum(1 for x in lista if x["severidad"] == "Crítica")
            salud = max(10, 100 - crit * 18 - min(30, at // 8))
            activos.append({"nombre": srv, "peticiones": int(len(g)), "ataques": at,
                            "incidentes": len(lista), "criticos": crit, "salud": salud,
                            "estado": "Crítico" if crit else ("Atención" if lista else "OK")})
        activos.sort(key=lambda a: (-a["criticos"], -a["ataques"]))
    criticos = sum(1 for i in inc if i["severidad"] == "Crítica")
    health = max(10, 100 - criticos * 18 - min(30, len(atk) // 8))
    # feed de eventos recientes (para el monitoreo en vivo)
    feed = []
    for _, r in df.tail(25).iloc[::-1].iterrows():
        feed.append({"hora": str(r["fecha"])[11:19] if r["fecha"] is not None else "",
                     "ip": r["ip"], "metodo": r["metodo"], "ruta": r["ruta"][:52],
                     "codigo": int(r["codigo"]),
                     "cat": "normal" if r["categoria"] == "normal" else "ataque"})
    # matriz MITRE ATT&CK (táctica -> técnica, observada o no)
    cats_presentes = set(atk.categoria)
    MX = [
        ("Reconocimiento", "T1595", "Escaneo activo", ["escaneo_rutas"]),
        ("Acceso inicial", "T1190", "Explotar app pública / SSRF", ["explotacion_web", "ssrf"]),
        ("Acceso a credenciales", "T1110", "Fuerza bruta", ["fuerza_bruta"]),
        ("Descubrimiento", "T1083", "Archivos y directorios", ["rutas_sensibles"]),
        ("Ejecución", "T1059", "Inyección comandos / XSS", ["inyeccion_comandos", "explotacion_web"]),
    ]
    mitre = [{"tactica": t, "tecnica": tec, "nombre": n,
              "observado": any(c in cats_presentes for c in cs),
              "desc": motor.MITRE_DESC.get(tec, ("", ""))[1]} for t, tec, n, cs in MX]
    met = ({"precision": m["precision"], "recall": m["recall"], "fp": m["falsos_positivos"],
            "fn": m["falsos_negativos"], "tiempo": m["tiempo_seg"]} if m else
           {"precision": "—", "recall": "—", "fp": "—", "fn": "—", "tiempo": "—"})
    return {
        "stats": {"procesados": procesados, "ataques": len(atk),
                  "incidentes": len(inc), "criticos": criticos,
                  "ips": int(atk.ip.nunique()), "health": health},
        "metricas": met,
        "incidentes": incidentes,
        "por_tipo": {NOMBRE.get(k, k): int(v) for k, v in atk.categoria.value_counts().items()},
        "timeline": timeline, "anomalas": anomalas,
        "feed": feed, "mitre": mitre, "rango": fmt_rango(df), "activos": activos,
        "alert_to": __import__("alertas")._cfg("CYBER4_ALERT_TO","ALERT_TO"), "smtp_ok": __import__("alertas")._configurado(),
        "bloqueadas": __import__("mitigacion").BLOQUEADAS and sorted(__import__("mitigacion").BLOQUEADAS) or [],
    }


def generar(ruta="datos/access_demo.log", salida="cyber4_dashboard.html"):
    data = recolectar(ruta)
    html = PLANTILLA.replace("/*DATA*/", json.dumps(data, ensure_ascii=False).replace("</","<\\/")).replace("<!--UPLOAD-->", "").replace("/*LIVE*/", "false")
    open(salida, "w").write(html)
    print(f"Dashboard generado: {salida}  (ábrelo en el navegador)")


PLANTILLA = r"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber4 · SOC Dashboard</title>
<script src="echarts.min.js"></script>
<style>
:root{--bg:#07131a;--bg2:#0a1b24;--panel:#0e2630;--panel2:#123241;--ink:#eaf6fb;--mut:#7fa0ad;
--teal:#2fd4c4;--teal2:#1aa89a;--red:#ff5d6c;--amb:#ffb02e;--blue:#4da3ff;--line:#143642;--grn:#35d08a}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter',system-ui,'Segoe UI',sans-serif;background:
radial-gradient(1200px 600px at 70% -10%,rgba(47,212,196,.10),transparent),
linear-gradient(160deg,#061119 0%,#08161e 100%);color:var(--ink);min-height:100vh;display:flex}
.rail{width:64px;background:var(--bg2);border-right:1px solid var(--line);display:flex;
flex-direction:column;align-items:center;padding:18px 0;gap:6px;position:sticky;top:0;height:100vh}
.logo{width:40px;height:40px;margin-bottom:18px;filter:drop-shadow(0 2px 8px rgba(47,212,196,.4))}
.ico{width:42px;height:42px;border-radius:12px;display:grid;place-items:center;color:var(--mut);
font-size:18px;cursor:pointer;transition:.15s;position:relative}
.ico:hover{background:var(--panel);color:var(--ink);transform:translateY(-1px)}
.ico.on{background:linear-gradient(135deg,rgba(47,212,196,.25),rgba(47,212,196,.06));color:var(--teal);
border:1px solid rgba(47,212,196,.35)}
.ico .tip{position:absolute;left:52px;background:var(--panel2);color:var(--ink);padding:4px 10px;
border-radius:7px;font-size:12px;white-space:nowrap;opacity:0;pointer-events:none;transition:.15s;z-index:9}
.ico:hover .tip{opacity:1}
.main{flex:1;padding:22px 26px;max-width:1520px}
.topbar{display:flex;align-items:center;gap:12px;margin-bottom:20px;flex-wrap:wrap}
.filter{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:9px 14px;
font-size:12.5px;color:var(--mut);display:flex;align-items:center;gap:8px;cursor:pointer;transition:.15s}
.filter:hover{border-color:var(--teal)}.filter b{color:var(--ink);font-weight:600}
.search{margin-left:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:9px 14px;color:var(--ink);font-size:12.5px;min-width:220px;outline:none}
.search:focus{border-color:var(--teal)}
.ava{width:36px;height:36px;border-radius:50%;background:linear-gradient(135deg,var(--teal),var(--blue))}
h1{font-size:25px;font-weight:800;margin-bottom:3px}
.sub{color:var(--mut);font-size:13px;margin-bottom:20px}
.view{display:none;animation:fade .3s}.view.on{display:block}
@keyframes fade{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.grid{display:grid;grid-template-columns:300px 1fr 330px;gap:16px;margin-bottom:16px}
@media(max-width:1200px){.grid{grid-template-columns:1fr}}
.card{background:linear-gradient(180deg,var(--panel) 0%,var(--bg2) 100%);border:1px solid var(--line);
border-radius:16px;padding:18px}
.card h3{font-size:13px;font-weight:600;color:var(--ink);margin-bottom:4px}
.card .cap{font-size:11.5px;color:var(--mut);margin-bottom:10px}
.stat{display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);font-size:13px}
.stat:last-child{border:none}.stat .k{color:var(--mut);display:flex;gap:8px;align-items:center}.stat .v{font-weight:700}
.pill{padding:3px 10px;border-radius:14px;font-size:11px;font-weight:700}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:16px}
.kpi{background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line);
border-radius:16px;padding:18px;position:relative;overflow:hidden;transition:.2s}
.kpi:hover{transform:translateY(-3px);border-color:rgba(47,212,196,.4)}
.kpi .n{font-size:34px;font-weight:800}.kpi .l{color:var(--mut);font-size:12.5px;margin-top:6px}
.kpi .dot{position:absolute;top:16px;right:16px;width:9px;height:9px;border-radius:50%}
.tl{max-height:300px;overflow:auto}
.tlrow{display:flex;gap:10px;padding:10px 0;border-bottom:1px solid var(--line);align-items:flex-start;cursor:pointer;transition:.12s}
.tlrow:hover{background:rgba(47,212,196,.05);border-radius:8px}
.tlrow:last-child{border:none}
.tldot{width:10px;height:10px;border-radius:50%;margin-top:4px;flex:none}
.tlrow .ip{font-size:13px;font-weight:700}.tlrow .m{font-size:11.5px;color:var(--mut)}
.tag{background:var(--panel2);color:#9fe8e0;padding:2px 8px;border-radius:10px;font-size:10.5px;margin-right:4px}
.inc{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--teal);border-radius:12px;
padding:14px 18px;margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;cursor:pointer;transition:.15s}
.inc:hover{transform:translateX(3px);border-color:rgba(47,212,196,.3)}
.inc .ip{font-size:16px;font-weight:700}.inc .meta{color:var(--mut);font-size:12.5px;margin-top:3px}
.chips{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
.chip{background:var(--panel);border:1px solid var(--line);color:var(--mut);padding:7px 14px;border-radius:20px;
font-size:12.5px;cursor:pointer;transition:.15s}
.chip:hover{color:var(--ink);border-color:var(--teal)}
.chip.on{background:var(--teal);color:#06222a;border-color:var(--teal);font-weight:700}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut)}code{color:var(--teal)}
.btn{background:var(--teal);color:#06222a;border:none;padding:11px 20px;border-radius:10px;font-weight:700;cursor:pointer;font-size:13.5px}
.btn:hover{background:var(--teal2)}
.modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.65);z-index:50;place-items:center}
.modal.on{display:grid}
.mbox{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:24px;max-width:660px;width:92%;max-height:82vh;overflow:auto}
.x{float:right;cursor:pointer;color:var(--mut);font-size:22px}
.sel{background:var(--panel);border:1px solid var(--line);color:var(--ink);border-radius:10px;padding:9px 14px;font-size:13px;outline:none}
.note{background:rgba(255,176,46,.08);border:1px solid rgba(255,176,46,.25);color:var(--amb);
border-radius:10px;padding:10px 14px;font-size:12px;margin:10px 0}
.rec{background:#0a1b24;border:1px solid var(--line);border-radius:10px;padding:12px;font-size:13px}

.liveind{display:flex;align-items:center;gap:7px;background:rgba(255,93,108,.12);border:1px solid rgba(255,93,108,.35);
color:var(--red);padding:7px 13px;border-radius:20px;font-size:12px;font-weight:700}
.ld{width:9px;height:9px;border-radius:50%;background:var(--red);animation:pulse 1.3s infinite}
@keyframes pulse{0%,100%{opacity:1;box-shadow:0 0 0 0 rgba(255,93,108,.5)}50%{opacity:.5;box-shadow:0 0 0 6px rgba(255,93,108,0)}}
.feed{max-height:320px;overflow:auto;font-family:'SF Mono',Menlo,monospace}
.frow{display:flex;gap:10px;padding:6px 8px;border-bottom:1px solid var(--line);font-size:11.5px;align-items:center}
.frow:first-child{animation:flash .8s}
@keyframes flash{from{background:rgba(47,212,196,.18)}to{background:transparent}}
.frow .h{color:var(--mut);width:62px;flex:none}.frow .mi{color:var(--blue);width:44px;flex:none}
.frow .rt{flex:1;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.frow .cc{width:38px;flex:none;text-align:right}
.frow.atk{background:rgba(255,93,108,.06)}.frow.atk .rt{color:#ffb3bb}
.mitre{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
.mcell{background:var(--bg2);border:1px solid var(--line);border-radius:12px;padding:12px;text-align:center}
.mcell .tt{font-size:10.5px;color:var(--mut);margin-bottom:6px;min-height:26px}
.mcell .tc{font-size:15px;font-weight:800}.mcell .nn{font-size:10px;color:var(--mut);margin-top:4px}
.mcell.obs{border-color:rgba(255,93,108,.45);background:rgba(255,93,108,.08)}
.mcell.obs .tc{color:var(--red)}.mcell .tc{color:#2c4452}
.toasts{position:fixed;top:18px;right:18px;z-index:99;display:flex;flex-direction:column;gap:10px}
.toast{background:var(--panel);border:1px solid var(--red);border-left:4px solid var(--red);border-radius:12px;
padding:14px 18px;min-width:280px;box-shadow:0 10px 30px rgba(0,0,0,.4);animation:slidein .3s}
@keyframes slidein{from{transform:translateX(120%)}to{transform:none}}
.toast .tt{font-weight:700;color:var(--red);font-size:13px}.toast .td{color:var(--mut);font-size:12px;margin-top:3px}

.seg{display:flex;background:var(--bg2);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.segbtn{padding:8px 14px;font-size:12.5px;color:var(--mut);cursor:pointer;display:flex;align-items:center;gap:6px;text-decoration:none;border:none;background:none;transition:.15s}
.segbtn:hover{color:var(--ink)}
.segbtn.on{background:linear-gradient(135deg,rgba(47,212,196,.22),rgba(47,212,196,.06));color:var(--teal);font-weight:700}
.pausebtn{background:var(--panel);border:1px solid var(--line);color:var(--mut);padding:7px 13px;
border-radius:20px;font-size:12px;cursor:pointer;display:none;align-items:center;gap:6px}
.pausebtn:hover{color:var(--ink);border-color:var(--teal)}

.hint{display:inline-flex;align-items:center;gap:5px;color:var(--mut);font-size:12px;cursor:help;position:relative}
.hint .tipbox{position:absolute;bottom:135%;left:0;background:var(--panel2);border:1px solid var(--line);
border-radius:9px;padding:9px 13px;font-size:11.5px;color:var(--ink);width:280px;opacity:0;visibility:hidden;
transition:.15s;box-shadow:0 10px 28px rgba(0,0,0,.45);z-index:30;line-height:1.5}
.hint:hover .tipbox{opacity:1;visibility:visible}
.infoico{width:16px;height:16px;border-radius:50%;border:1px solid var(--mut);display:inline-grid;place-items:center;font-size:10px;font-style:italic;font-weight:700}

.sech{font-size:12px;font-weight:700;color:var(--teal);text-transform:uppercase;letter-spacing:.5px;margin:14px 0 6px}
.celltip{position:absolute;bottom:108%;left:50%;transform:translateX(-50%);background:#0a1620;border:1px solid var(--line);
border-radius:9px;padding:9px 12px;font-size:11px;color:var(--ink);width:210px;opacity:0;visibility:hidden;
transition:.15s;box-shadow:0 10px 28px rgba(0,0,0,.5);z-index:40;line-height:1.5;text-align:left;font-weight:400;text-transform:none}
.mcell:hover .celltip{opacity:1;visibility:visible}

.segsel{background:var(--panel);border:1px solid var(--line);color:var(--ink);border-radius:10px;
padding:8px 12px;font-size:12.5px;cursor:pointer;outline:none}
.segsel:hover{border-color:var(--teal)}

.topleg{display:flex;flex-wrap:wrap;gap:12px;font-size:11px;color:var(--mut);margin:2px 0 8px}
.topleg b{color:var(--ink)}.topleg .lr b,.topleg .lr{color:#ff8f9a}.topleg .lb{color:#8aa0ac}

.actgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px}
.actcard{background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line);border-radius:16px;padding:18px;transition:.2s}
.actcard:hover{transform:translateY(-3px);border-color:rgba(47,212,196,.4)}
.acth{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.actname{font-size:15px;font-weight:700}
.actsalud{font-size:30px;font-weight:800;margin-bottom:12px}.actsalud span{font-size:12px;color:var(--mut);font-weight:400}
.actrow{display:flex;justify-content:space-between;font-size:12.5px;padding:5px 0;border-bottom:1px solid var(--line);color:var(--mut)}
.actrow:last-child{border:none}.actrow b{color:var(--ink)}
</style></head><body>
<div class="rail">
 <div class="logo"><svg width="42" height="42" viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="c4g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2fd4c4"/><stop offset="1" stop-color="#5b8cff"/></linearGradient><filter id="c4s" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="1" stdDeviation="1.5" flood-color="#2fd4c4" flood-opacity="0.5"/></filter></defs><path d="M24 2 L42 12 V34 L24 44 L6 34 V12 Z" fill="url(#c4g)" filter="url(#c4s)"/><path d="M24 2 L42 12 V34 L24 44 L6 34 V12 Z" fill="none" stroke="#ffffff" stroke-opacity="0.3" stroke-width="1"/><path d="M11 24 H18 L21 15 L26 33 L29 24 H37" fill="none" stroke="#06222a" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
 <div class="ico on" data-go="dashboard">▦<span class="tip">Dashboard</span></div>
 <div class="ico" data-go="activos">🖧<span class="tip">Activos / Servidores</span></div>
 <div class="ico" data-go="incidentes">◈<span class="tip">Incidentes</span></div>
 <div class="ico" data-go="evidencias">🔍<span class="tip">Evidencias</span></div>
 <div class="ico" data-go="mitre">⊞<span class="tip">MITRE ATT&CK</span></div>
 <div class="ico" data-go="informe">▤<span class="tip">Informe</span></div>
 <div class="ico" data-go="historial">◷<span class="tip">Historial</span></div>
</div>
<div class="main">
 <div class="topbar">
  <div class="filter">Equipo: <b>SOC Cyber4</b> ▾</div>
  <div class="filter">Fuente: <b>Servidor web</b> ▾</div>
  <div class="filter">Rango: <b id="rangoval">—</b> ▾</div>
  <div class="filter">Amenaza: <b>MITRE ATT&CK</b> ▾</div>
  <input class="search" id="search" placeholder="🔎 Buscar IP o técnica…">
  <!--UPLOAD-->
  <div id="liveind" class="liveind" style="display:none"><span class="ld"></span>EN VIVO</div>
  <button id="pausebtn" class="pausebtn" onclick="togglePausa()">⏸ Pausar</button>
  <div class="ava"></div>
 </div>
 <h1 id="vtitle">Gestión de Incidentes</h1>
 <div class="sub" id="vsub">Monitorea, investiga y prioriza incidentes de seguridad web · 100% local</div>

 <!-- VISTA DASHBOARD -->
 <section class="view on" id="v-dashboard">
  <div class="grid">
   <div class="card"><h3>Índice de salud</h3><div class="cap">Estado general del sistema</div>
    <div id="gauge" style="height:180px"></div>
    <div class="stat"><span class="k">🟢 Peticiones</span><span class="v" id="s1"></span></div>
    <div class="stat"><span class="k">🔴 Tráfico de ataque</span><span class="v" id="s2"></span></div>
    <div class="stat"><span class="k">⚠️ Incidentes</span><span class="v" id="s3"></span></div>
    <div class="stat"><span class="k">🔺 Críticos</span><span class="v" id="s4"></span></div>
    <div class="stat"><span class="k">Estado</span><span class="pill" style="background:rgba(53,208,138,.15);color:var(--grn)">● Operativo</span></div>
   </div>
   <div class="card"><h3>Topología de ataque</h3><div class="cap">Varios servidores monitoreados: el tráfico entra por el firewall y cada ataque va dirigido a un servidor</div>
    <div class="topleg"><span>🌐 <b>Internet</b> origen</span><span>🛡️ <b>Firewall</b> filtra/bloquea</span><span>🖥️ <b>Servidores</b> lo que protegemos (rojo = bajo ataque)</span><span class="lr">▬ ataque activo</span><span class="lb">🔒 bloqueada (cortada en el firewall)</span></div>
    <div id="topo" style="height:340px"></div></div>
   <div class="card"><h3>Incidentes recientes</h3><div class="cap">Clic para ver evidencia</div>
    <div class="tl" id="tl"></div></div>
  </div>
  <div class="kpis">
   <div class="kpi"><div class="dot" style="background:var(--blue)"></div><div class="n" id="k1" style="color:var(--blue)"></div><div class="l">Peticiones analizadas</div></div>
   <div class="kpi"><div class="dot" style="background:var(--red)"></div><div class="n" id="k2" style="color:var(--red)"></div><div class="l">Eventos de ataque</div></div>
   <div class="kpi"><div class="dot" style="background:var(--amb)"></div><div class="n" id="k3" style="color:var(--amb)"></div><div class="l">IPs sospechosas</div></div>
   <div class="kpi"><div class="dot" style="background:var(--grn)"></div><div class="n" id="k4" style="color:var(--grn)"></div><div class="l">Tasa de ataque</div></div>
  </div>
  <div class="grid" style="grid-template-columns:1fr 1fr">
   <div class="card"><h3>Tipos de ataque</h3><div class="cap">Clasificados por reglas OWASP</div><div id="pie" style="height:260px"></div></div>
   <div class="card"><h3>Actividad temporal</h3><div class="cap">Eventos de ataque por día</div><div id="line" style="height:260px"></div></div>
  </div>
  <div class="card" style="margin-top:16px"><h3 id="feedh">Feed de eventos</h3><div class="cap">Peticiones entrantes · ataques en rojo</div>
   <div class="feed" id="feed"></div></div>
 </section>

 <!-- VISTA MITRE -->
 <section class="view" id="v-mitre">
  <div class="card"><h3>Cobertura MITRE ATT&CK</h3><div class="cap">Técnicas observadas en el tráfico analizado (en rojo = detectadas)</div>
   <div class="mitre" id="mitregrid" style="margin-top:14px"></div></div>
 </section>

 <!-- VISTA ACTIVOS -->
 <section class="view" id="v-activos">
  <div class="cap" style="margin-bottom:12px">Servidores monitoreados por la plataforma. Cada tarjeta muestra su estado, tráfico e incidentes.</div>
  <div class="actgrid" id="actgrid"></div>
 </section>

 <!-- VISTA INCIDENTES -->
 <section class="view" id="v-incidentes">
  <div class="chips" id="chips"></div>
  <div id="inclist"></div>
 </section>

 <!-- VISTA EVIDENCIAS -->
 <section class="view" id="v-evidencias">
  <div style="margin-bottom:14px">Incidente: <select class="sel" id="evsel" onchange="pintarEvidencia()"></select></div>
  <div class="kpis" id="evkpis" style="grid-template-columns:repeat(4,1fr)"></div>
  <div class="rec" id="evrec"></div>
  <span class="hint" style="margin:10px 0;display:inline-flex"><span class="infoico">i</span> Nota de análisis<span class="tipbox">Esto es un indicio para que un analista lo revise: no confirma que haya habido compromiso ni atribuye la IP a un atacante real.</span></span>
  <div class="card"><h3>Peticiones que activaron la alerta</h3><div id="evtable"></div></div>
 </section>

 <!-- VISTA INFORME -->
 <section class="view" id="v-informe">
  <h3 style="margin-bottom:12px">Métricas de evaluación (contra datos etiquetados)</h3>
  <div class="kpis" id="metkpis" style="grid-template-columns:repeat(5,1fr)"></div>
  <div class="card"><h3>Exportar informe</h3><div class="cap">Descarga un informe técnico en HTML con los incidentes.</div>
   <button class="btn" onclick="exportar()">📄 Descargar informe</button></div>
  <div class="card" style="margin-top:16px"><h3>📧 Alertas por correo</h3>
   <div class="cap">Ante un incidente crítico se envía un correo automáticamente. Configúralo en <b>config.py</b>.</div>
   <div id="alertacfg" style="font-size:13px;color:var(--mut);margin:6px 0 12px">Comprobando configuración…</div>
   <button class="btn" onclick="probarAlerta()">✉️ Enviar alerta de prueba</button>
   <span id="alertares" style="margin-left:12px;font-size:13px"></span></div>
 </section>

 <!-- VISTA HISTORIAL -->
 <section class="view" id="v-historial">
  <div style="margin-bottom:12px"><button class="btn" onclick="guardarHist()">💾 Guardar análisis actual</button></div>
  <div class="card"><h3>Historial de análisis</h3><div class="cap">Se guarda en tu navegador (localStorage).</div>
   <div id="histtable"></div></div>
 </section>
</div>

<div class="toasts" id="toasts"></div>
<div class="modal" id="modal" onclick="if(event.target.id=='modal')cerrar()">
 <div class="mbox"><span class="x" onclick="cerrar()">✕</span><div id="mcontent"></div></div>
</div>

<script>
let D = /*DATA*/;
const C={teal:'#2fd4c4',red:'#ff5d6c',amb:'#ffb02e',blue:'#4da3ff',grn:'#35d08a',mut:'#7fa0ad',line:'#143642',ink:'#eaf6fb'};
const sevColor={'Crítica':C.red,'Alta':C.amb,'Media':C.blue,'Baja':C.mut};
const LIVE = /*LIVE*/;
const charts={};
function esc(x){return String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
let filtroSev=null, busqueda='';

// ---------- NAVEGACIÓN ----------
const titulos={dashboard:['Gestión de Incidentes','Monitorea, investiga y prioriza incidentes de seguridad web · 100% local'],
 activos:['Activos / Servidores','Estado de cada servidor monitoreado por la plataforma'],
 incidentes:['Centro de Incidentes','Todos los incidentes detectados, con filtro por severidad y búsqueda'],
 evidencias:['Análisis de Evidencias','Peticiones que activaron cada alerta y recomendación de respuesta'],
 mitre:['Matriz MITRE ATT&CK','Técnicas de ataque observadas en el tráfico'],
 informe:['Informe Técnico','Métricas de evaluación y exportación del informe'],
 historial:['Historial','Análisis guardados en este navegador']};
function ir(v){
 document.querySelectorAll('.ico').forEach(i=>i.classList.toggle('on',i.dataset.go===v));
 document.querySelectorAll('.view').forEach(s=>s.classList.toggle('on',s.id==='v-'+v));
 vtitle.textContent=titulos[v][0]; vsub.textContent=titulos[v][1];
 if(v==='dashboard') setTimeout(()=>Object.values(charts).forEach(c=>c&&c.resize()),60);
 if(v==='activos') pintarActivos();
 if(v==='incidentes') pintarIncidentes();
 if(v==='evidencias'){llenarEvsel();pintarEvidencia();}
 if(v==='mitre') pintarMitre();
 if(v==='informe'){pintarMetricas();cargarCfgAlerta();}
 if(v==='historial') pintarHist();
}
document.querySelectorAll('.ico[data-go]').forEach(i=>i.onclick=()=>ir(i.dataset.go));

// ---------- DASHBOARD ----------
document.getElementById('rangoval').textContent=D.rango;
s1.textContent=D.stats.procesados.toLocaleString();s2.textContent=D.stats.ataques;
s3.textContent=D.stats.incidentes;s4.textContent=D.stats.criticos;
k1.textContent=D.stats.procesados.toLocaleString();k2.textContent=D.stats.ataques;
k3.textContent=D.stats.ips;k4.textContent=((D.stats.ataques/Math.max(1,D.stats.procesados))*100).toFixed(1)+'%';

charts.gauge=echarts.init(gauge);
charts.gauge.setOption({series:[{type:'gauge',radius:'100%',startAngle:210,endAngle:-30,min:0,max:100,
 progress:{show:true,width:14,itemStyle:{color:D.stats.health>60?C.grn:D.stats.health>35?C.amb:C.red}},
 axisLine:{lineStyle:{width:14,color:[[1,'#13323d']]}},axisTick:{show:false},splitLine:{show:false},
 axisLabel:{show:false},pointer:{show:false},anchor:{show:false},
 detail:{valueAnimation:true,fontSize:38,fontWeight:800,color:C.ink,offsetCenter:[0,'5%']},
 title:{offsetCenter:[0,'32%'],color:C.mut,fontSize:12},
 data:[{value:D.stats.health,name:D.stats.health>60?'Saludable':D.stats.health>35?'En riesgo':'Crítico'}]}]});

// --- íconos de red (SVG) ---
function ic(svg){return 'image://data:image/svg+xml;utf8,'+encodeURIComponent(svg);}
const S=(c,p,extra='')=>`<svg xmlns="http://www.w3.org/2000/svg" width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="${c}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${p}${extra}</svg>`;
const ICON={
 internet: ic(S('#9fb2bf','<path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/>')),
 firewall: ic(S('#2fd4c4','<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>','<path d="M9 12l2 2 4-4"/>')),
 server:   ic(S('#4da3ff','<rect x="2" y="3" width="20" height="8" rx="1.5"/><rect x="2" y="13" width="20" height="8" rx="1.5"/><circle cx="6" cy="7" r="0.6"/><circle cx="6" cy="17" r="0.6"/>')),
};
function attackerIcon(col){return ic(S(col,'<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>'));}

const FW=[4.6,5], NET=[1.8,8];
const SRVCOL={"Crítico":"#ff5d6c","Atención":"#ffb02e","OK":"#4da3ff"};
function rol(nombre,rol,col){return {show:true,position:'bottom',distance:6,
  formatter:'{t|'+nombre+'}\n{s|'+rol+'}',
  rich:{t:{color:col,fontSize:12,fontWeight:700,lineHeight:15},s:{color:'#7fa0ad',fontSize:9,lineHeight:12}}};}
function srvIcon(col){return ic(S(col,'<rect x="2" y="3" width="20" height="8" rx="1.5"/><rect x="2" y="13" width="20" height="8" rx="1.5"/><circle cx="6" cy="7" r="0.6"/><circle cx="6" cy="17" r="0.6"/>'));}
function blockedIcon(){return ic(S('#6b7a85','<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>'));}
function renderTopo(){
 const bloq=(D.bloqueadas||[]);
 const atk=D.incidentes.filter(i=>!bloq.includes(i.ip)).slice(0,6);
 const activos=(D.activos&&D.activos.length?D.activos:[{nombre:'servidor-web',estado:'OK'}]).slice(0,4);
 const nodeData=[
  {value:NET,name:'Internet',symbol:ICON.internet,symbolSize:[38,38],label:rol('Internet','origen','#9fb2bf')},
  {value:FW,name:'Firewall',symbol:ICON.firewall,symbolSize:[46,46],label:rol('Firewall','filtra y bloquea','#2fd4c4')},
 ];
 // servidores (lo que protegemos), en columna a la derecha
 const srvPos={};
 const ys=activos.length===1?[5]:activos.map((_,i)=>7.0-i*(5.0/(activos.length-1)));
 activos.forEach((a,i)=>{const pos=[8.7,ys[i]];srvPos[a.nombre]=pos;const col=SRVCOL[a.estado]||'#4da3ff';
  nodeData.push({value:pos,name:a.nombre,activo:a,symbol:srvIcon(col),symbolSize:[40,40],
   label:{show:true,position:'right',distance:8,color:col,fontSize:11,fontWeight:700,
    formatter:a.nombre+(a.estado!=='OK'?'  ●':'')}});});
 // líneas firewall -> cada servidor (color según estado, flujo si está atacado)
 const srvLines=activos.map(a=>{const col=SRVCOL[a.estado]||'#2fd4c4';const bajo=a.estado!=='OK';
  return {coords:[FW,srvPos[a.nombre]],lineStyle:{color:bajo?col:'#2a5560',width:bajo?2.2:1.8,opacity:bajo?.7:.4,curveness:0.05},
   _flow:bajo,_col:col};});
 const attackLines=[], blockedLines=[];
 const N=Math.max(1,atk.length-1||1);
 atk.forEach((it,i)=>{
  const col=sevColor[it.sev];
  const x=atk.length===1?2.0:0.8+i*(5.6/N), pos=[x,1.4];
  nodeData.push({value:pos,name:it.ip,sev:it.sev,srv:it.servidor,symbol:attackerIcon(col),symbolSize:[28,28],
    label:{show:true,position:'bottom',color:'#9fb2bf',fontSize:10,formatter:it.ip}});
  attackLines.push({coords:[pos,FW],lineStyle:{color:col,width:it.sev==='Crítica'?2.5:1.8}});
 });
 bloq.slice(0,4).forEach((ip,i)=>{
  const pos=[1.8+i*1.3, 3.0];
  const stop=[pos[0]+(FW[0]-pos[0])*0.55, pos[1]+(FW[1]-pos[1])*0.55];
  nodeData.push({value:pos,name:ip,bloqueada:true,symbol:blockedIcon(),symbolSize:[26,26],
    label:{show:true,position:'bottom',color:'#6b7a85',fontSize:9.5,formatter:'🔒 '+ip}});
  blockedLines.push({coords:[pos,stop]});
 });
 charts.topo.setOption({
  grid:{left:8,right:8,top:8,bottom:8},
  xAxis:{type:'value',min:0,max:10.5,show:false},
  yAxis:{type:'value',min:0,max:10,show:false},
  tooltip:{formatter:p=>{if(!p.data||!p.data.name)return'';
    if(p.data.bloqueada)return'🔒 '+p.data.name+' · bloqueada por el firewall';
    if(p.data.activo){const a=p.data.activo;return a.nombre+' · '+a.estado+'<br>'+a.peticiones+' peticiones · '+a.ataques+' ataques';}
    if(p.data.srv)return p.data.name+' · '+p.data.sev+'<br>ataca a: '+p.data.srv;
    return p.data.name;}},
  series:[
   {type:'lines',coordinateSystem:'cartesian2d',silent:true,data:[{coords:[NET,FW]}],
    lineStyle:{color:'#2fd4c4',width:2.5,opacity:.5,curveness:0},
    effect:{show:true,period:4,trailLength:0.3,symbol:'circle',symbolSize:4,color:'#2fd4c4'}},
   {type:'lines',coordinateSystem:'cartesian2d',silent:true,data:srvLines,
    lineStyle:{opacity:.6,curveness:0.05},
    effect:{show:true,period:3,trailLength:0.3,symbol:'circle',symbolSize:3,color:'#9fd0ff'}},
   {type:'lines',coordinateSystem:'cartesian2d',data:attackLines,
    lineStyle:{width:2,opacity:.3,curveness:0.25},
    effect:{show:true,period:2.2,trailLength:0.55,symbol:'arrow',symbolSize:9}},
   {type:'lines',coordinateSystem:'cartesian2d',data:blockedLines,silent:true,
    lineStyle:{color:'#6b7a85',width:1.6,opacity:.5,type:'dashed',curveness:0.2}},
   {type:'scatter',coordinateSystem:'cartesian2d',data:nodeData,z:5,emphasis:{scale:1.15}},
  ]
 }, {replaceMerge:['series']});
}
charts.topo=echarts.init(topo);
renderTopo();
charts.topo.on('click',p=>{if(p.data&&p.data.name){const it=D.incidentes.find(i=>i.ip===p.data.name);if(it)abrirIncidente(it);}});

charts.pie=echarts.init(pie);
charts.pie.setOption({tooltip:{trigger:'item'},legend:{bottom:0,textStyle:{color:C.mut},itemWidth:10},
 series:[{type:'pie',radius:['45%','68%'],center:['50%','44%'],label:{color:C.ink,fontSize:11},
 data:Object.entries(D.por_tipo).map(([n,v],i)=>({name:n,value:v,itemStyle:{color:[C.red,C.amb,C.blue,'#b388ff',C.grn][i%5]}}))}]});

charts.line=echarts.init(line);
charts.line.setOption({grid:{left:40,right:16,top:20,bottom:30},tooltip:{trigger:'axis'},
 xAxis:{type:'category',data:D.timeline.map(t=>t[0]),axisLine:{lineStyle:{color:C.line}},axisLabel:{color:C.mut}},
 yAxis:{type:'value',splitLine:{lineStyle:{color:C.line}},axisLabel:{color:C.mut}},
 series:[{type:'line',smooth:true,data:D.timeline.map(t=>t[1]),lineStyle:{color:C.teal,width:3},
 symbol:'circle',symbolSize:7,itemStyle:{color:C.teal},areaStyle:{color:'rgba(47,212,196,.15)'}}]});

function renderTL(){tl.innerHTML=D.incidentes.map((it,idx)=>`
 <div class="tlrow" data-idx="${idx}">
  <div class="tldot" style="background:${sevColor[it.sev]}"></div>
  <div style="flex:1"><div class="ip">${esc(it.ip)}</div>
  <div class="m">${esc(it.ini)} · ${it.ev} eventos · ${esc(it.mitre)}</div>
  <div style="margin-top:5px">${it.tipos.map(t=>`<span class="tag">${esc(t)}</span>`).join('')}</div></div>
  <div class="pill" style="background:${sevColor[it.sev]}22;color:${sevColor[it.sev]};border:1px solid ${sevColor[it.sev]}55">${it.sev}</div>
 </div>`).join('');
 tl.querySelectorAll('.tlrow').forEach(r=>r.onclick=()=>abrirIncidente(D.incidentes[+r.dataset.idx]));}
renderTL();

// ---------- INCIDENTES (filtro + búsqueda) ----------
const SEVS=['Crítica','Alta','Media','Baja'];
chips.innerHTML=`<div class="chip on" data-s="">Todas</div>`+SEVS.map(s=>`<div class="chip" data-s="${s}">${s}</div>`).join('');
chips.querySelectorAll('.chip').forEach(c=>c.onclick=()=>{chips.querySelectorAll('.chip').forEach(x=>x.classList.remove('on'));c.classList.add('on');filtroSev=c.dataset.s||null;pintarIncidentes();});
function pintarIncidentes(){
 let list=D.incidentes.map((it,idx)=>({it,idx})).filter(({it})=>(!filtroSev||it.sev===filtroSev)&&
   (!busqueda||(it.ip+' '+it.mitre+' '+it.tipos.join(' ')).toLowerCase().includes(busqueda)));
 inclist.innerHTML=list.length?list.map(({it,idx})=>`
  <div class="inc" style="border-left-color:${sevColor[it.sev]}" data-idx="${idx}">
   <div><div class="ip">🌐 ${esc(it.ip)} ${it.tipos.map(t=>`<span class="tag">${esc(t)}</span>`).join('')}</div>
   <div class="meta">${it.ev} eventos · ${it.rutas} rutas únicas · MITRE ${esc(it.mitre)} · confianza ${it.conf}</div></div>
   <div class="pill" style="background:${sevColor[it.sev]}22;color:${sevColor[it.sev]};border:1px solid ${sevColor[it.sev]}">${it.sev}</div>
  </div>`).join(''):'<div style="color:var(--mut);padding:20px">Sin resultados.</div>';
 inclist.querySelectorAll('.inc').forEach(r=>r.onclick=()=>abrirIncidente(D.incidentes[+r.dataset.idx]));
}
search.addEventListener('input',e=>{busqueda=e.target.value.toLowerCase();
 if(document.getElementById('v-activos').classList.contains('on'))pintarActivos();
 if(document.getElementById('v-incidentes').classList.contains('on'))pintarIncidentes();
 if(document.getElementById('v-evidencias').classList.contains('on')){llenarEvsel();pintarEvidencia();}
 if(document.getElementById('v-informe').classList.contains('on'))pintarMetricas();
 else ir('incidentes');});

// ---------- ACTIVOS ----------
const SCOL={'Crítico':C.red,'Atención':C.amb,'OK':C.grn};
function pintarActivos(){
 const el=document.getElementById('actgrid');const A=D.activos||[];
 if(!A.length){el.innerHTML='<div style="color:var(--mut);padding:16px">Sin datos de servidores.</div>';return;}
 el.innerHTML=A.map(a=>{const col=SCOL[a.estado]||C.blue;const tasa=((a.ataques/Math.max(1,a.peticiones))*100).toFixed(1);
  return `<div class="actcard" style="border-top:3px solid ${col}">
   <div class="acth"><span class="actname">🖥️ ${esc(a.nombre)}</span>
    <span class="pill" style="background:${col}22;color:${col};border:1px solid ${col}">${a.estado}</span></div>
   <div class="actsalud" style="color:${col}">${a.salud}<span>/100 salud</span></div>
   <div class="actrow"><span>Peticiones</span><b>${a.peticiones.toLocaleString()}</b></div>
   <div class="actrow"><span>Eventos de ataque</span><b style="color:${C.red}">${a.ataques}</b></div>
   <div class="actrow"><span>Incidentes</span><b>${a.incidentes}</b></div>
   <div class="actrow"><span>Críticos</span><b style="color:${C.red}">${a.criticos}</b></div>
   <div class="actrow"><span>Tasa de ataque</span><b>${tasa}%</b></div>
  </div>`;}).join('');
}

// ---------- EVIDENCIAS ----------
function llenarEvsel(){
 const prev=evsel.value!==''?D.incidentes[+evsel.value]&&D.incidentes[+evsel.value].ip:null;
 evsel.innerHTML=D.incidentes.map((it,i)=>`<option value="${i}">${esc(it.ip)} — ${it.sev}</option>`).join('');
 if(prev){const ni=D.incidentes.findIndex(i=>i.ip===prev);if(ni>=0)evsel.value=ni;}
}
llenarEvsel();
function kpiCard(n,l,col){return `<div class="kpi"><div class="n" style="color:${col}">${n}</div><div class="l">${l}</div></div>`;}
function pintarEvidencia(){
 if(!evsel.options.length)llenarEvsel();
 const it=D.incidentes[+evsel.value||0];if(!it){evtable.innerHTML='<div style="color:var(--mut);padding:16px">Sin incidentes aún.</div>';evkpis.innerHTML='';evrec.innerHTML='';return;}
 evkpis.innerHTML=kpiCard(it.sev,'Severidad',sevColor[it.sev])+kpiCard(it.ev,'Eventos',C.blue)+
   kpiCard(it.conf,'Confianza',C.amb)+kpiCard(it.mitre,'MITRE',C.teal);
 evrec.innerHTML=`<b style="color:${C.teal}">Recomendación:</b> ${esc(it.rec)}`;
 evtable.innerHTML=`<table><tr><th>Fecha</th><th>Método</th><th>Ruta</th><th>Código</th></tr>`+
   it.evidencia.map(e=>`<tr><td>${esc(e.fecha)}</td><td>${esc(e.metodo)}</td><td style="color:var(--mut)">${esc(e.ruta)}</td><td>${e.codigo}</td></tr>`).join('')+`</table>`;
}

// ---------- INFORME ----------
function pintarMetricas(){const m=D.metricas,S=D.stats;
 const h=document.querySelector('#v-informe h3');
 if(typeof m.recall==='number'){
   if(h)h.textContent='Métricas de evaluación (contra datos etiquetados)';
   metkpis.innerHTML=kpiCard(m.precision,'Precisión',C.grn)+kpiCard(m.recall,'Recall',C.grn)+
     kpiCard(m.fp,'Falsos positivos',C.amb)+kpiCard(m.fn,'Falsos negativos',C.amb)+kpiCard(m.tiempo+'s','Tiempo',C.blue);
 } else {
   if(h)h.textContent='Resumen operativo (monitoreo en vivo)';
   const tasa=((S.ataques/Math.max(1,S.procesados))*100).toFixed(1)+'%';
   metkpis.innerHTML=kpiCard(S.procesados.toLocaleString(),'Peticiones',C.blue)+kpiCard(S.ataques,'Eventos de ataque',C.red)+
     kpiCard(S.incidentes,'Incidentes',C.amb)+kpiCard(S.ips,'IPs sospechosas',C.amb)+kpiCard(tasa,'Tasa de ataque',C.grn);
 }
}
function probarAlerta(){
 document.getElementById('alertares').textContent='Enviando…';
 fetch('/api/test-alerta').then(r=>r.json()).then(d=>{
  document.getElementById('alertares').innerHTML='Resultado: <b style="color:'+(d.estado&&d.estado.includes('enviada')?'var(--grn)':'var(--amb)')+'">'+d.estado+'</b>';
 }).catch(()=>{document.getElementById('alertares').textContent='Solo disponible con el servidor (python3 servidor.py).';});
}
function cargarCfgAlerta(){
 const el=document.getElementById('alertacfg');if(!el)return;
 el.innerHTML='Destino: <b style="color:var(--ink)">'+(D.alert_to||'(configurar)')+'</b> · '+(D.smtp_ok?'<span style="color:var(--grn)">● SMTP configurado</span>':'<span style="color:var(--amb)">● sin SMTP (se registra en alertas.log)</span>');
}
function exportar(){
 if(SERVED){window.location='/descargar/informe';return;}
 let filas=D.incidentes.map(i=>`<tr><td style="color:${sevColor[i.sev]}"><b>${i.sev}</b></td><td>${i.ip}</td><td>${i.ev}</td><td>${i.tipos.join(', ')}</td><td>${i.mitre}</td></tr>`).join('');
 let h=`<!doctype html><meta charset=utf-8><title>Informe Cyber4</title><body style="font-family:system-ui;max-width:860px;margin:30px auto;padding:0 20px"><h1 style="color:#9E1B32">Informe Cyber4</h1><table border=1 cellpadding=8 style="border-collapse:collapse;width:100%"><tr style="background:#9E1B32;color:#fff"><th>Severidad</th><th>IP</th><th>Eventos</th><th>Tipos</th><th>MITRE</th></tr>${filas}</table></body>`;
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([h],{type:'text/html'}));a.download='informe_cyber4.html';a.click();
}

// ---------- HISTORIAL (localStorage) ----------
function guardarHist(){
 let h=JSON.parse(localStorage.getItem('cyber4_hist')||'[]');
 h.unshift({fecha:new Date().toLocaleString(),incidentes:D.stats.incidentes,criticos:D.stats.criticos,ataques:D.stats.ataques});
 localStorage.setItem('cyber4_hist',JSON.stringify(h.slice(0,50)));pintarHist();
}
function pintarHist(){
 let h=[];try{h=JSON.parse(localStorage.getItem('cyber4_hist')||'[]');}catch(e){}
 histtable.innerHTML=h.length?`<table><tr><th>Fecha</th><th>Incidentes</th><th>Críticos</th><th>Ataques</th></tr>`+
   h.map(r=>`<tr><td>${r.fecha}</td><td>${r.incidentes}</td><td>${r.criticos}</td><td>${r.ataques}</td></tr>`).join('')+`</table>`
   :'<div style="color:var(--mut);padding:16px">Sin registros aún. Usa "Guardar análisis actual".</div>';
}

// ---------- FEED + MITRE + LIVE ----------
function renderFeed(feed){
 if(!feed)return;
 feed.textContent;
}
function pintarFeed(){
 const el=document.getElementById('feed');
 el.innerHTML=D.feed.map(e=>`<div class="frow ${e.cat==='ataque'?'atk':''}">
  <span class="h">${esc(e.hora)}</span><span class="mi">${esc(e.metodo)}</span>
  <span class="rt">${esc(e.ruta)}</span>
  <span class="cc" style="color:${e.codigo>=400?'#ff8f9a':'#35d08a'}">${e.codigo}</span></div>`).join('');
}
const SERVED = (location.protocol==='http:'||location.protocol==='https:');
function descMitre(tec){const m=D.mitre.find(x=>x.tecnica===tec);return m?m.desc:'';}
function pintarMitre(){
 const el=document.getElementById('mitregrid');
 el.innerHTML=D.mitre.map(m=>`<div class="mcell ${m.observado?'obs':''}" style="position:relative">
  <div class="tt">${esc(m.tactica)}</div><div class="tc">${esc(m.tecnica)}</div>
  <div class="nn">${esc(m.nombre)}</div>
  <div style="margin-top:8px;font-size:11px;font-weight:700;color:${m.observado?'var(--red)':'var(--mut)'}">${m.observado?'● Detectada':'○ Sin señales'}</div>
  <div class="celltip">${esc(m.desc)}</div></div>`).join('');
}
pintarFeed();pintarMitre();

let prevCrit=D.stats.criticos, prevIncIps=new Set(D.incidentes.map(i=>i.ip));
function toast(t,d){
 const el=document.createElement('div');el.className='toast';
 el.innerHTML=`<div class="tt">🚨 ${t}</div><div class="td">${d}</div>`;
 document.getElementById('toasts').appendChild(el);
 setTimeout(()=>el.remove(),6000);
}
function actualizarVivo(nd){
 D=nd;
 // KPIs
 document.getElementById('rangoval').textContent=D.rango;
s1.textContent=D.stats.procesados.toLocaleString();s2.textContent=D.stats.ataques;
 s3.textContent=D.stats.incidentes;s4.textContent=D.stats.criticos;
 k1.textContent=D.stats.procesados.toLocaleString();k2.textContent=D.stats.ataques;k3.textContent=D.stats.ips;
 k4.textContent=((D.stats.ataques/Math.max(1,D.stats.procesados))*100).toFixed(1)+'%';
 document.getElementById('rangoval').textContent=D.rango;
 // gauge
 charts.gauge&&charts.gauge.setOption({series:[{data:[{value:D.stats.health,name:D.stats.health>60?'Saludable':D.stats.health>35?'En riesgo':'Crítico'}],
   progress:{itemStyle:{color:D.stats.health>60?C.grn:D.stats.health>35?C.amb:C.red}}}]});
 // pie + line
 charts.pie&&charts.pie.setOption({series:[{data:Object.entries(D.por_tipo).map(([n,v],i)=>({name:n,value:v,itemStyle:{color:[C.red,C.amb,C.blue,'#b388ff',C.grn][i%5]}}))}]});
 // feed, incidentes, mitre, topología
 pintarFeed();renderTL();pintarMitre();renderTopo();
 if(document.getElementById('v-activos').classList.contains('on'))pintarActivos();
 if(document.getElementById('v-incidentes').classList.contains('on'))pintarIncidentes();
 if(document.getElementById('v-evidencias').classList.contains('on')){llenarEvsel();pintarEvidencia();}
 if(document.getElementById('v-informe').classList.contains('on'))pintarMetricas();
 // alertas: nuevos incidentes críticos
 D.incidentes.forEach(i=>{if(i.sev==='Crítica'&&!prevIncIps.has(i.ip)){toast('🚨 Incidente crítico · alerta enviada',i.ip+' — '+i.tipos.join(', ')+' ('+i.mitre+'). Revisa tu correo.');}});
 prevIncIps=new Set(D.incidentes.map(i=>i.ip));
}
let pausado=false;
function togglePausa(){pausado=!pausado;const b=document.getElementById('pausebtn');b.textContent=pausado?'▶ Reanudar':'⏸ Pausar';document.getElementById('liveind').style.opacity=pausado?'.4':'1';}
if(LIVE){
 document.getElementById('liveind').style.display='flex';
 document.getElementById('pausebtn').style.display='flex';
 document.getElementById('feedh').textContent='Feed de eventos en vivo';
 setInterval(()=>{if(pausado)return;fetch('/api/live').then(r=>r.json()).then(actualizarVivo).catch(()=>{});},2000);
}

// ---------- MODAL ----------
function abrirIncidente(it){
 const bloqueada=(D.bloqueadas||[]).includes(it.ip);
 const tecs=(it.tecnicas||it.mitre.split(', '));
 const mitreHtml=tecs.map(t=>`<div style="margin:6px 0"><b style="color:${C.teal}">${esc(t)}</b> — <span style="color:${C.mut}">${esc(descMitre(t))}</span></div>`).join('');
 const recsHtml=(it.recs||[it.rec]).map(r=>`<li style="margin:5px 0">${esc(r)}</li>`).join('');
 mcontent.innerHTML=`<h3 style="color:${sevColor[it.sev]};font-size:18px">${esc(it.ip)} — ${it.sev} ${bloqueada?'<span class="pill" style="background:#13351f;color:'+C.grn+';border:1px solid #1d4d2e;margin-left:8px">● BLOQUEADA</span>':''}</h3>
  <div style="color:${C.mut};font-size:12.5px;margin:6px 0 12px">${it.ev} eventos · ${it.rutas} rutas únicas · confianza ${it.conf} · <b style="color:${C.blue}">🎯 servidor: ${esc((it.servidores||[it.servidor||'—']).join(', '))}</b></div>

  <div class="sech">🎯 Técnicas MITRE ATT&CK</div>
  <div class="rec">${mitreHtml||'—'}</div>

  <div class="sech">🛠️ Recomendaciones de mitigación</div>
  <ul style="margin:0 0 4px 18px;font-size:13px;color:#cdd9e2">${recsHtml}</ul>

  <div class="sech">⚡ Mitigar desde la plataforma</div>
  <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
   ${SERVED?`<button class="btn" style="${bloqueada?'opacity:.5;pointer-events:none':''}" onclick="bloquearIP('${esc(it.ip)}')">🛡️ ${bloqueada?'IP bloqueada':'Bloquear esta IP'}</button>
   <a class="btn" style="background:var(--panel2);color:var(--teal);text-decoration:none" href="/descargar/reglas?ip=${encodeURIComponent(it.ip)}">📄 Descargar reglas de bloqueo</a>`
   :`<span style="color:${C.mut};font-size:12.5px">El bloqueo en vivo funciona al correr la plataforma con <b>python3 servidor.py</b>.</span>`}
  </div>
  <span class="hint" style="margin:8px 0;display:inline-flex"><span class="infoico">i</span> Nota de análisis<span class="tipbox">Indicio para revisión: no confirma compromiso ni atribuye la IP a un atacante real. El bloqueo detiene el tráfico de esa IP en la plataforma y genera las reglas para tu firewall real.</span></span>

  <div class="sech">🔎 Evidencia (peticiones que activaron la alerta)</div>
  <table><tr><th>Fecha</th><th>Método</th><th>Ruta</th><th>Cód</th></tr>
  ${it.evidencia.map(e=>`<tr><td>${esc(e.fecha)}</td><td>${esc(e.metodo)}</td><td style="color:${C.mut}">${esc(e.ruta)}</td><td>${e.codigo}</td></tr>`).join('')}</table>`;
 modal.classList.add('on');
}
function bloquearIP(ip){
 fetch('/api/bloquear?ip='+encodeURIComponent(ip)).then(r=>r.json()).then(d=>{
  if(!D.bloqueadas)D.bloqueadas=[];if(!D.bloqueadas.includes(ip))D.bloqueadas.push(ip);
  renderTopo();  // refleja el bloqueo en la topología al instante
  if(document.getElementById('v-incidentes').classList.contains('on'))pintarIncidentes();
  toast('🔒 IP bloqueada','El firewall detiene el tráfico de '+ip+'; ya no llega al servidor. Reglas listas para descargar.');
  cerrar();
 }).catch(()=>{});
}
function cerrar(){modal.classList.remove('on');}
window.addEventListener('resize',()=>Object.values(charts).forEach(c=>c&&c.resize()));
</script></body></html>"""

if __name__ == "__main__":
    generar()
