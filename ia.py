# -*- coding: utf-8 -*-
"""
Cyber4 · capa opcional de IA
======================================
Detección de anomalías NO supervisada (Isolation Forest) como complemento al
motor de reglas. Es una capa de apoyo, no la base del sistema: las reglas son
explicables y defendibles; la IA solo confirma IPs con comportamiento atípico.
"""
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


def features_por_ip(df):
    return df.groupby("ip").agg(
        peticiones=("ruta", "size"),
        rutas_unicas=("ruta", "nunique"),
        errores=("codigo", lambda s: (s >= 400).sum()),
        ataques=("categoria", lambda s: (s != "normal").sum()),
    ).reset_index()


def detectar_anomalias(df, contamination=0.08):
    g = features_por_ip(df)
    if len(g) < 10:
        return g.assign(anomalia=1), []
    X = StandardScaler().fit_transform(
        g[["peticiones", "rutas_unicas", "errores", "ataques"]])
    g["anomalia"] = IsolationForest(contamination=contamination,
                                    random_state=42).fit_predict(X)
    anomalas = g[g.anomalia == -1].sort_values("ataques", ascending=False)["ip"].tolist()
    return g, anomalas
