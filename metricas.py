# -*- coding: utf-8 -*-
"""
Cyber4 · métricas de evaluación
=========================================
Compara los incidentes detectados contra las etiquetas reales del dataset
sintético para calcular precisión, recall y falsos positivos de forma honesta.
Uso:  python3 metricas.py
"""
import json, time
import motor


def evaluar(ruta_log="datos/access_demo.log", ruta_etiquetas="datos/etiquetas.json"):
    reales = set(json.load(open(ruta_etiquetas)).keys())
    t0 = time.time()
    df, stats, incidentes = motor.analizar(ruta_log)
    dur = time.time() - t0
    detectadas = {i["ip"] for i in incidentes}
    tp = len(detectadas & reales)
    fp = len(detectadas - reales)
    fn = len(reales - detectadas)
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    return {
        "procesados": stats["procesados"], "descartados": stats["descartados"],
        "ips_reales": len(reales), "ips_detectadas": len(detectadas),
        "verdaderos_positivos": tp, "falsos_positivos": fp, "falsos_negativos": fn,
        "precision": round(precision, 3), "recall": round(recall, 3),
        "tiempo_seg": round(dur, 3),
    }


if __name__ == "__main__":
    m = evaluar()
    print("=" * 50)
    print("MÉTRICAS DE EVALUACIÓN — Cyber4")
    print("=" * 50)
    for k, v in m.items():
        print(f"  {k:22s}: {v}")
