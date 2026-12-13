# -*- coding: utf-8 -*-
"""
Cyber4 · agente de ingesta (se instala en cada servidor)
========================================================
Lee el log de un servidor y lo ENVÍA a Cyber4 por la API /api/ingest.
Es la forma realista de "jalar" la info de varios servidores: cada uno corre
este agente (igual que Filebeat o el agente de Wazuh en un SIEM real).

Modos:
  • Enviar un archivo completo una vez:
        python3 agente.py --log /var/log/nginx/access.log --servidor web-01
  • Seguir el log en vivo (como 'tail -f') y enviar lo nuevo:
        python3 agente.py --log /var/log/nginx/access.log --servidor web-01 --seguir

Si tu log no trae el nombre del servidor al inicio, el agente lo antepone
con --servidor, para que Cyber4 sepa de qué servidor viene cada línea.
"""
import argparse, time, sys
try:
    import requests
except ImportError:
    sys.exit("Falta 'requests'. Instala con: pip3 install requests")

ap = argparse.ArgumentParser()
ap.add_argument("--log", required=True, help="ruta del archivo de log del servidor")
ap.add_argument("--servidor", default="", help="nombre del servidor (ej. web-01)")
ap.add_argument("--url", default="http://127.0.0.1:8000/api/ingest", help="API de Cyber4")
ap.add_argument("--seguir", action="store_true", help="seguir el log en vivo (tail -f)")
a = ap.parse_args()


def preparar(linea):
    linea = linea.rstrip("\n")
    if a.servidor and not linea.startswith(a.servidor + " "):
        linea = f"{a.servidor} {linea}"
    return linea


def enviar(lineas):
    texto = "\n".join(preparar(l) for l in lineas if l.strip())
    if not texto:
        return 0
    r = requests.post(a.url, data=texto.encode("utf-8"),
                      headers={"Content-Type": "text/plain"}, timeout=10)
    return r.json().get("recibidas", 0)


def main():
    f = open(a.log, encoding="utf-8", errors="ignore")
    if not a.seguir:
        n = enviar(f.readlines())
        print(f"Enviadas {n} líneas de {a.log} a Cyber4.")
        return
    f.seek(0, 2)  # ir al final
    print(f"Siguiendo {a.log} … (Ctrl+C para parar)")
    buf = []
    while True:
        linea = f.readline()
        if linea:
            buf.append(linea)
            if len(buf) >= 10:
                print(f"  +{enviar(buf)} líneas enviadas")
                buf = []
        else:
            if buf:
                print(f"  +{enviar(buf)} líneas enviadas"); buf = []
            time.sleep(1)


if __name__ == "__main__":
    main()
