# -*- coding: utf-8 -*-
"""
Cyber4 · pruebas automáticas (pytest)
Ejecuta:  pytest -q
"""
import motor, metricas


def test_ingesta_parsea_lineas():
    df, stats = motor.ingesta("datos/access_demo.log")
    assert stats["procesados"] > 1000
    assert stats["descartados"] == 0
    assert set(["ip", "ruta", "codigo"]).issubset(df.columns)


def test_detecta_sqli():
    df, _ = motor.ingesta("datos/access_demo.log")
    df = motor.detectar(df)
    assert (df.categoria == "explotacion_web").sum() > 0


def test_correlacion_genera_incidentes():
    _, _, inc = motor.analizar("datos/access_demo.log")
    assert len(inc) == 4
    assert all("severidad" in i for i in inc)


def test_severidad_critica_para_explotacion():
    _, _, inc = motor.analizar("datos/access_demo.log")
    expl = [i for i in inc if "explotacion_web" in i["tipos"]][0]
    assert expl["severidad"] == "Crítica"


def test_metricas_recall_total():
    m = metricas.evaluar()
    assert m["recall"] == 1.0
    assert m["falsos_negativos"] == 0
