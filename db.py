# -*- coding: utf-8 -*-
"""
Cyber4 · historial de incidentes (SQLite)
===================================================
Guarda cada análisis y sus incidentes para llevar un historial consultable.
"""
import sqlite3, json
from datetime import datetime

DB = "datos/historial.db"


def init():
    c = sqlite3.connect(DB)
    c.execute("""CREATE TABLE IF NOT EXISTS incidentes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fecha_analisis TEXT, archivo TEXT, ip TEXT, severidad TEXT,
        eventos INTEGER, tipos TEXT, mitre TEXT, confianza TEXT)""")
    c.commit(); c.close()


def guardar(archivo, incidentes):
    init()
    c = sqlite3.connect(DB)
    ahora = datetime.now().isoformat(timespec="seconds")
    for i in incidentes:
        c.execute("""INSERT INTO incidentes
            (fecha_analisis,archivo,ip,severidad,eventos,tipos,mitre,confianza)
            VALUES (?,?,?,?,?,?,?,?)""",
            (ahora, archivo, i["ip"], i["severidad"], i["eventos"],
             ", ".join(i["tipos"]), i["mitre"], i["confianza"]))
    c.commit(); c.close()


def historial(limite=100):
    init()
    c = sqlite3.connect(DB)
    rows = c.execute("""SELECT fecha_analisis,ip,severidad,eventos,mitre
        FROM incidentes ORDER BY id DESC LIMIT ?""", (limite,)).fetchall()
    c.close()
    return rows
