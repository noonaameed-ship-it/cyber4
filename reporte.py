# -*- coding: utf-8 -*-
"""
Cyber4 · informe profesional (HTML)
===================================
Genera un informe técnico completo: resumen ejecutivo y estado, incidentes
priorizados, explicación de cada técnica MITRE ATT&CK detectada, recomendaciones
de mitigación por incidente y las reglas de bloqueo listas para el firewall.
Uso:  python3 reporte.py  [archivo.log]
"""
import sys
from datetime import datetime
import motor, metricas, mitigacion

SEV = {"Crítica": "#ff5d6c", "Alta": "#ffb02e", "Media": "#4da3ff", "Baja": "#8c9bb8"}


def generar(ruta_log="datos/access_demo.log", salida="informe_cyber4.html", df=None, inc=None):
    if df is None:
        df, _stats, inc = motor.analizar(ruta_log)
    elif inc is None:
        inc = motor.correlacionar(df)
    r = {"total": len(df), "ataques": int((df.categoria != "normal").sum()),
         "incidentes": len(inc),
         "criticos": sum(1 for i in inc if i["severidad"] == "Crítica")}
    m = None
    try:
        if ruta_log and "access_demo" in str(ruta_log):
            m = metricas.evaluar(ruta_log)
    except Exception:
        m = None

    estado = ("CRÍTICO" if r["criticos"] else "ATENCIÓN" if r["incidentes"] else "NORMAL")
    estado_col = ("#ff5d6c" if r["criticos"] else "#ffb02e" if r["incidentes"] else "#35d08a")
    ips = [i["ip"] for i in inc]

    # técnicas MITRE presentes
    tecs = []
    for i in inc:
        for t in i["tipos"]:
            code = motor.MITRE.get(t, ("—",))[0]
            if code not in [x[0] for x in tecs] and code in motor.MITRE_DESC:
                tecs.append((code, motor.MITRE_DESC[code][0], motor.MITRE_DESC[code][1]))

    filas_inc = ""
    for i in inc:
        c = SEV[i["severidad"]]
        recs = "".join(f"<li>{x}</li>" for x in motor.recomendaciones_detalladas(i["tipos"]))
        filas_inc += f"""
        <div class="inc" style="border-left:5px solid {c}">
          <div class="inchead"><b style="color:{c};font-size:16px">{i['ip']}</b>
            <span class="pill" style="background:{c}22;color:{c};border:1px solid {c}">{i['severidad']}</span></div>
          <div class="meta">{i['eventos']} eventos · {i['rutas_unicas']} rutas únicas ·
            {', '.join(i['tipos'])} · MITRE {i['mitre']} · confianza {i['confianza']}</div>
          <div class="rlabel">Recomendaciones de mitigación:</div>
          <ul>{recs}</ul>
        </div>"""

    filas_mitre = "".join(
        f"<tr><td><b>{code}</b></td><td>{nombre}</td><td>{desc}</td></tr>" for code, nombre, desc in tecs)

    met_html = ""
    if m and isinstance(m.get("recall"), (int, float)):
        met_html = f"""<div class="met">
          <span><b>{m['precision']}</b> Precisión</span><span><b>{m['recall']}</b> Recall</span>
          <span><b>{m['falsos_positivos']}</b> Falsos positivos</span><span><b>{m['tiempo_seg']}s</b> Tiempo</span></div>
          <p class="nota">Métricas sobre dataset etiquetado (demostración controlada; se recalculan al ejecutar).</p>"""

    reglas = mitigacion.texto_reglas(ips) if ips else "# Sin IPs que bloquear."

    html = f"""<!doctype html><html lang=es><head><meta charset=utf-8>
<title>Informe Cyber4</title><style>
body{{font-family:system-ui,Arial;max-width:920px;margin:28px auto;color:#1c2630;padding:0 22px;line-height:1.5}}
h1{{color:#0e2630;margin-bottom:2px}}h2{{color:#9E1B32;border-bottom:2px solid #eee;padding-bottom:6px;margin-top:30px;font-size:19px}}
.sub{{color:#777;font-size:13px}}
.estado{{display:inline-block;padding:6px 16px;border-radius:20px;font-weight:800;color:#fff;background:{estado_col};font-size:14px}}
.k{{display:inline-block;background:#f3f4f6;border-radius:10px;padding:12px 18px;margin:6px 10px 6px 0;text-align:center}}
.k b{{font-size:24px;display:block;color:#0e2630}}.k span{{font-size:12px;color:#666}}
table{{width:100%;border-collapse:collapse;font-size:13.5px;margin:10px 0}}
th,td{{text-align:left;padding:9px 11px;border-bottom:1px solid #eee;vertical-align:top}}
th{{background:#0e2630;color:#fff}}
.inc{{background:#fafbfc;border:1px solid #eee;border-radius:10px;padding:14px 18px;margin:12px 0}}
.inchead{{display:flex;justify-content:space-between;align-items:center}}
.pill{{padding:3px 11px;border-radius:14px;font-size:12px;font-weight:700}}
.meta{{color:#666;font-size:12.5px;margin:6px 0}}
.rlabel{{font-weight:700;color:#9E1B32;font-size:13px;margin-top:8px}}
ul{{margin:6px 0 2px 20px}}li{{margin:4px 0}}
.met span{{display:inline-block;background:#eef7f1;border-radius:10px;padding:10px 16px;margin:5px 8px 5px 0}}
.met b{{color:#2e8b57;font-size:18px}}
pre{{background:#0e2630;color:#cfe;padding:16px;border-radius:10px;overflow:auto;font-size:12px}}
.nota{{color:#888;font-size:12px}}
.acc{{background:#fff8e6;border:1px solid #ffe2a8;border-radius:10px;padding:12px 16px;margin:10px 0;font-size:13px}}
</style></head><body>

<h1>Informe de Seguridad — Cyber4</h1>
<p class="sub">Análisis de logs de servidor web con IA · Generado: {datetime.now():%d/%m/%Y %H:%M} · Fuente: {ruta_log}</p>

<h2>1. Resumen ejecutivo</h2>
<p>Estado general: <span class="estado">{estado}</span></p>
<div class="k"><b>{r['total']}</b><span>Peticiones analizadas</span></div>
<div class="k"><b>{r['ataques']}</b><span>Eventos de ataque</span></div>
<div class="k"><b>{r['incidentes']}</b><span>Incidentes</span></div>
<div class="k"><b>{r['criticos']}</b><span>Críticos</span></div>
<div class="acc"><b>¿Qué hacer?</b> {"Hay incidentes CRÍTICOS: bloquear de inmediato las IPs listadas (ver sección 4), aplicar las recomendaciones y revisar si hubo acceso o fuga de datos." if r['criticos'] else ("Se detectaron incidentes: revisar las IPs, aplicar las recomendaciones y monitorear." if r['incidentes'] else "No se detectaron incidentes relevantes. Mantener el monitoreo.")}</div>

<h2>2. Incidentes detectados</h2>
{filas_inc or "<p>Sin incidentes.</p>"}

<h2>3. Técnicas MITRE ATT&CK detectadas</h2>
<table><tr><th>Técnica</th><th>Nombre</th><th>Qué hace</th></tr>{filas_mitre or "<tr><td colspan=3>Ninguna</td></tr>"}</table>

<h2>4. Mitigación — reglas de bloqueo</h2>
<p>Reglas generadas automáticamente para bloquear las IPs atacantes en tu firewall. Desde la plataforma web puedes bloquear una IP con un clic o descargar este archivo.</p>
<pre>{reglas}</pre>

<h2>5. Evaluación del motor</h2>
{met_html or "<p class='nota'>Métricas de precisión/recall disponibles al analizar el dataset etiquetado de ejemplo.</p>"}

<p class="nota">Nota: las detecciones son indicios para revisión de un analista. No confirman compromiso ni atribuyen las IPs a atacantes reales sin evidencia adicional.</p>
</body></html>"""
    open(salida, "w").write(html)
    print(f"Informe generado: {salida}")


if __name__ == "__main__":
    generar(sys.argv[1] if len(sys.argv) > 1 else "datos/access_demo.log")
