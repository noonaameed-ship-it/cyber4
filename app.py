# -*- coding: utf-8 -*-
"""
Cyber4 · interfaz web (Streamlit)
===========================================
Dashboard de investigación de incidentes de seguridad web, 100% local.
Vistas: Resumen ejecutivo · Centro de incidentes · Evidencias · Informe · Historial.

Uso:  python3 -m streamlit run app.py   ->  http://localhost:8501
"""
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import os
import motor, metricas, ia, db, reporte

st.set_page_config(page_title="Cyber4", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

# ---------- paleta ----------
BG = "#0d1220"; CARD = "#161e30"; CARD2 = "#1b2640"; INK = "#eaf0fb"
MUT = "#8c9bb8"; ACC = "#4da3ff"; RED = "#ff5d6c"; GRN = "#35d08a"; AMB = "#ffb02e"
GRAN = "#9E1B32"; LINE = "#243150"
SEV = {"Crítica": RED, "Alta": AMB, "Media": ACC, "Baja": MUT}
PX_TMPL = "plotly_dark"
PX_FONT = dict(family="Inter, system-ui, sans-serif", color=MUT)

# ---------- CSS premium ----------
st.markdown(f"""<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"] {{ font-family:'Inter',system-ui,sans-serif; }}
#MainMenu, header, footer {{ visibility:hidden; }}
.stApp {{ background:linear-gradient(160deg,#0b101c 0%,#0f1526 100%); }}
.block-container {{ padding-top:1.2rem; padding-bottom:2rem; max-width:1400px; }}
section[data-testid="stSidebar"] {{ background:{CARD}; border-right:1px solid {LINE}; }}
section[data-testid="stSidebar"] * {{ color:{INK}; }}
/* header */
.topbar {{ display:flex; justify-content:space-between; align-items:center;
  padding:16px 22px; background:linear-gradient(100deg,{CARD} 0%,{CARD2} 100%);
  border:1px solid {LINE}; border-radius:16px; margin-bottom:20px; }}
.topbar .t {{ font-size:22px; font-weight:800; color:{INK}; }}
.topbar .t span {{ color:{ACC}; }}
.topbar .s {{ font-size:12.5px; color:{MUT}; margin-top:2px; }}
.pill {{ background:#13351f; color:{GRN}; border:1px solid #1d4d2e;
  padding:6px 14px; border-radius:20px; font-size:12.5px; font-weight:600; }}
/* KPI cards */
.kcard {{ background:{CARD}; border:1px solid {LINE}; border-radius:16px;
  padding:18px 20px; position:relative; overflow:hidden; height:108px; }}
.kcard .n {{ font-size:34px; font-weight:800; line-height:1; }}
.kcard .l {{ color:{MUT}; font-size:13px; margin-top:8px; }}
.kcard .bar {{ position:absolute; left:0; bottom:0; height:4px; width:100%; }}
/* section cards */
.scard {{ background:{CARD}; border:1px solid {LINE}; border-radius:16px;
  padding:18px 20px; margin-bottom:8px; }}
.scard h3 {{ font-size:14px; font-weight:600; color:{INK}; margin:0 0 10px; }}
/* severity pill */
.sev {{ padding:3px 12px; border-radius:20px; font-size:12px; font-weight:700; }}
/* incident row */
.inc {{ background:{CARD}; border:1px solid {LINE}; border-left:4px solid {ACC};
  border-radius:12px; padding:14px 18px; margin-bottom:10px;
  display:flex; justify-content:space-between; align-items:center; }}
.inc .ip {{ font-size:16px; font-weight:700; color:{INK}; }}
.inc .meta {{ color:{MUT}; font-size:12.5px; margin-top:3px; }}
.badge {{ background:{CARD2}; color:#9fd0ff; padding:3px 10px; border-radius:14px;
  font-size:11.5px; margin-left:6px; }}
.stDataFrame {{ border:1px solid {LINE}; border-radius:12px; }}
div[data-testid="stMetric"] {{ background:{CARD}; border:1px solid {LINE};
  border-radius:14px; padding:14px 16px; }}
</style>""", unsafe_allow_html=True)


def kcard(col, n, label, color):
    col.markdown(f"""<div class="kcard"><div class="n" style="color:{color}">{n}</div>
      <div class="l">{label}</div><div class="bar" style="background:{color}"></div></div>""",
      unsafe_allow_html=True)


def fig_layout(fig, h=280):
    fig.update_layout(template=PX_TMPL, height=h, font=PX_FONT,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      margin=dict(l=4, r=4, t=10, b=4))
    return fig


# ---------- sidebar ----------
st.sidebar.markdown(f"<div style='font-size:20px;font-weight:800'>🛡️ Cyber4 <span style='color:{ACC}'>AI</span></div>"
                    f"<div style='color:{MUT};font-size:12px;margin-bottom:10px'>Security Analytics & Incident Investigation</div>",
                    unsafe_allow_html=True)
st.sidebar.markdown("---")
fuente = st.sidebar.radio("Fuente de datos", ["Dataset de ejemplo", "Subir archivo .log"])
ruta = None
if fuente == "Dataset de ejemplo":
    ruta = "datos/access_demo.log"
    if not os.path.exists(ruta):
        st.sidebar.error("Falta datos/access_demo.log. Corre: python3 generar_dataset.py")
else:
    up = st.sidebar.file_uploader("Log Apache/Nginx", type=["log", "txt"])
    if up:
        os.makedirs("datos", exist_ok=True)
        ruta = "datos/_subido.log"
        open(ruta, "wb").write(up.read())

if not ruta or not os.path.exists(ruta):
    st.info("Elige el dataset de ejemplo o sube un log para comenzar.")
    st.stop()

df, stats, incidentes = motor.analizar(ruta)
g_ia, anomalas = ia.detectar_anomalias(df)
atk = df[df.categoria != "normal"]

vista = st.sidebar.radio("Vista", ["Resumen ejecutivo", "Centro de incidentes",
                                   "Evidencias", "Informe", "Historial"])
st.sidebar.markdown("---")
if st.sidebar.button("💾 Guardar en historial", use_container_width=True):
    db.guardar(os.path.basename(ruta), incidentes)
    st.sidebar.success("Guardado en SQLite.")

# ---------- topbar ----------
criticos = sum(1 for i in incidentes if i["severidad"] == "Crítica")
st.markdown(f"""<div class="topbar">
  <div><div class="t">Cyber<span>Sentinel</span> AI</div>
  <div class="s">Monitoreo e investigación de incidentes · servidor web · 100% local</div></div>
  <div class="pill">● Operativo · {len(incidentes)} incidentes · {criticos} críticos</div>
</div>""", unsafe_allow_html=True)


# ============ VISTA 1: RESUMEN EJECUTIVO ============
if vista == "Resumen ejecutivo":
    c = st.columns(4)
    kcard(c[0], stats["procesados"], "Peticiones procesadas", ACC)
    kcard(c[1], len(atk), "Tráfico de ataque", RED)
    kcard(c[2], len(incidentes), "Incidentes", AMB)
    kcard(c[3], criticos, "Críticos", RED)
    st.write("")

    col1, col2 = st.columns([1, 1.3])
    with col1:
        # gauge de riesgo (como el mockup)
        riesgo = min(100, int(criticos * 25 + len(atk) / 5))
        st.markdown('<div class="scard"><h3>Nivel de riesgo global</h3></div>', unsafe_allow_html=True)
        gfig = go.Figure(go.Indicator(
            mode="gauge+number", value=riesgo,
            number={"font": {"size": 40, "color": INK}, "suffix": "/100"},
            gauge={"axis": {"range": [0, 100], "tickcolor": MUT},
                   "bar": {"color": RED if riesgo > 60 else AMB},
                   "bgcolor": CARD2, "borderwidth": 0,
                   "steps": [{"range": [0, 40], "color": "#1a3a2a"},
                             {"range": [40, 70], "color": "#3a3320"},
                             {"range": [70, 100], "color": "#3a1f25"}]}))
        st.plotly_chart(fig_layout(gfig, 240), use_container_width=True)
    with col2:
        st.markdown('<div class="scard"><h3>Tipos de ataque detectados</h3></div>', unsafe_allow_html=True)
        tipos = atk.categoria.value_counts()
        pie = px.pie(values=tipos.values, names=tipos.index, hole=0.6,
                     color_discrete_sequence=[RED, AMB, ACC, "#b388ff", GRN])
        pie.update_traces(textposition="outside", textinfo="percent")
        st.plotly_chart(fig_layout(pie, 260), use_container_width=True)

    col3, col4 = st.columns([1.3, 1])
    with col3:
        st.markdown('<div class="scard"><h3>Actividad temporal de ataques</h3></div>', unsafe_allow_html=True)
        if atk.fecha.notna().any():
            serie = atk.set_index("fecha").resample("1D").size()
            ar = px.area(x=serie.index, y=serie.values)
            ar.update_traces(line_color=GRAN, fillcolor="rgba(158,27,50,0.3)")
            ar.update_layout(xaxis_title="", yaxis_title="eventos")
            st.plotly_chart(fig_layout(ar, 260), use_container_width=True)
    with col4:
        st.markdown('<div class="scard"><h3>Incidentes por severidad</h3></div>', unsafe_allow_html=True)
        sev = pd.Series([i["severidad"] for i in incidentes]).value_counts()
        bar = px.bar(x=sev.values, y=sev.index, orientation="h",
                     color=sev.index, color_discrete_map=SEV)
        bar.update_layout(showlegend=False, xaxis_title="", yaxis_title="")
        st.plotly_chart(fig_layout(bar, 260), use_container_width=True)


# ============ VISTA 2: CENTRO DE INCIDENTES ============
elif vista == "Centro de incidentes":
    st.markdown("### Centro de incidentes")
    sevs = st.multiselect("Filtrar por severidad", ["Crítica", "Alta", "Media", "Baja"],
                          default=["Crítica", "Alta", "Media", "Baja"])
    for i in incidentes:
        if i["severidad"] not in sevs:
            continue
        col = SEV[i["severidad"]]
        badges = "".join(f'<span class="badge">{t}</span>' for t in i["tipos"])
        st.markdown(f"""<div class="inc" style="border-left-color:{col}">
          <div><div class="ip">🌐 {i['ip']} {badges}</div>
          <div class="meta">{i['eventos']} eventos · {i['rutas_unicas']} rutas únicas ·
          MITRE {i['mitre']} · confianza {i['confianza']}</div></div>
          <div class="sev" style="background:{col}22;color:{col};border:1px solid {col}">{i['severidad']}</div>
        </div>""", unsafe_allow_html=True)
    st.caption("🧠 La capa de IA (Isolation Forest) marcó como anómalas: " +
               (", ".join(anomalas) if anomalas else "ninguna"))


# ============ VISTA 3: EVIDENCIAS ============
elif vista == "Evidencias":
    st.markdown("### Análisis de evidencias")
    ips = [i["ip"] for i in incidentes]
    sel = st.selectbox("Selecciona un incidente (IP)", ips)
    inc = next(i for i in incidentes if i["ip"] == sel)
    c = st.columns(4)
    kcard(c[0], inc["severidad"], "Severidad", SEV[inc["severidad"]])
    kcard(c[1], inc["eventos"], "Eventos", ACC)
    kcard(c[2], inc["confianza"], "Confianza", AMB)
    kcard(c[3], inc["mitre"], "MITRE ATT&CK", "#b388ff")
    st.write("")
    st.info(f"**Recomendación:** {inc['recomendacion']}")
    st.warning("Nota honesta: es un indicio para revisión; no confirma compromiso "
               "ni atribuye la IP a un atacante real.")
    st.markdown("#### Peticiones que activaron la alerta (evidencia)")
    st.dataframe(pd.DataFrame(inc["evidencia"]), use_container_width=True, hide_index=True)


# ============ VISTA 4: INFORME ============
elif vista == "Informe":
    st.markdown("### Informe técnico")
    if ruta == "datos/access_demo.log":
        m = metricas.evaluar(ruta)
        st.markdown("#### Métricas de evaluación (contra datos etiquetados)")
        c = st.columns(5)
        kcard(c[0], m["precision"], "Precisión", GRN)
        kcard(c[1], m["recall"], "Recall", GRN)
        kcard(c[2], m["falsos_positivos"], "Falsos positivos", AMB)
        kcard(c[3], m["falsos_negativos"], "Falsos negativos", AMB)
        kcard(c[4], f"{m['tiempo_seg']}s", "Tiempo de análisis", ACC)
        st.write("")
    st.markdown("#### Exportar informe")
    if st.button("📄 Generar informe HTML"):
        reporte.generar(ruta)
        with open("informe_incidentes.html") as f:
            st.download_button("⬇️ Descargar informe", f.read(),
                               "informe_incidentes.html", "text/html")
        st.success("Informe generado.")


# ============ VISTA 5: HISTORIAL ============
elif vista == "Historial":
    st.markdown("### Historial de incidentes (SQLite)")
    rows = db.historial()
    if rows:
        st.dataframe(pd.DataFrame(rows, columns=["Fecha", "IP", "Severidad", "Eventos", "MITRE"]),
                     use_container_width=True, hide_index=True)
    else:
        st.info("Sin registros aún. Usa '💾 Guardar en historial' en la barra lateral.")
