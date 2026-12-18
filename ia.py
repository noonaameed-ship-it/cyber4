# -*- coding: utf-8 -*-
"""
Cyber4 · capa de detección de anomalías (sin dependencias pesadas)
==================================================================
Detección de anomalías NO supervisada como complemento al motor de reglas.
Es una capa de apoyo, no la base: las reglas son explicables y defendibles; esto
solo confirma IPs con comportamiento atípico.

Implementación en Python puro: z-score ROBUSTO (mediana + MAD) multivariante.
No requiere scikit-learn/scipy, así el paquete es pequeño y el arranque instantáneo.
El MAD (desviación absoluta mediana) resiste outliers mejor que la desviación
estándar clásica, que es justo lo que queremos al buscar atacantes.
"""
import statistics

_COLS = ["peticiones", "rutas_unicas", "errores", "ataques"]


def features_por_ip(df):
    import pandas as pd
    if df is None or len(df) == 0 or "ip" not in df.columns:
        return pd.DataFrame(columns=["ip"] + _COLS)
    return df.groupby("ip").agg(
        peticiones=("ruta", "size"),
        rutas_unicas=("ruta", "nunique"),
        errores=("codigo", lambda s: (s >= 400).sum()),
        ataques=("categoria", lambda s: (s != "normal").sum()),
    ).reset_index()


def _z_robusto(valores):
    """z-score robusto por columna: |x - mediana| / (1.4826 * MAD)."""
    med = statistics.median(valores)
    mad = statistics.median([abs(v - med) for v in valores]) or 1.0
    esc = 1.4826 * mad
    return [abs(v - med) / esc for v in valores]


def detectar_anomalias(df, contamination=0.08, z_min=3.0):
    g = features_por_ip(df)
    n = len(g)
    if n < 10:
        g = g.copy()
        g["anomalia"] = 1
        return g, []
    # z robusto por feature, y nos quedamos con la peor desviación de cada IP
    zcols = {c: _z_robusto([float(v) for v in g[c]]) for c in _COLS}
    score = [max(zcols[c][i] for c in _COLS) for i in range(n)]
    # umbral: el top `contamination` de IPs, pero solo si superan z_min
    k = max(1, int(n * contamination))
    corte = sorted(score, reverse=True)[k - 1]
    g = g.copy()
    g["score"] = score
    g["anomalia"] = [-1 if s >= corte and s >= z_min else 1 for s in score]
    anomalas = g[g.anomalia == -1].sort_values(
        "ataques", ascending=False)["ip"].tolist()
    return g, anomalas
