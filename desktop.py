# -*- coding: utf-8 -*-
"""
Cyber4 · app de escritorio (Mac / Windows / Linux)
==================================================
Abre Cyber4 en una ventana nativa (sin navegador ni terminal a la vista). Por
dentro levanta el mismo servidor Flask y lo muestra con pywebview; el backend
sigue haciendo el SSH al Mikrotik.

Ejecutar en desarrollo:   python3 desktop.py
Compilar como app:        ver .github/workflows/build.yml (lo hace GitHub Actions)
                          o  pyinstaller (ver README, sección "App de escritorio").
"""
import os
import sys
import time
import socket
import threading


def base_dir():
    """Carpeta de recursos (soporta ejecución normal y empaquetada con PyInstaller)."""
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def puerto_libre(preferido=8000):
    for p in (preferido, 8001, 8010, 8080, 0):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", p))
            port = s.getsockname()[1]
            s.close()
            return port
        except OSError:
            continue
    return preferido


def asegurar_datos():
    """Genera los datos de ejemplo si faltan (sin llamar a python3 externo)."""
    os.makedirs("datos", exist_ok=True)
    if not os.path.exists("datos/access_demo.log"):
        try:
            import importlib
            importlib.import_module("generar_dataset")   # corre al importar
        except Exception as e:                            # noqa: BLE001
            print("Aviso: no se pudo generar el dataset web:", e)
    if not os.path.isdir("logs_ipsec") or not os.listdir("logs_ipsec"):
        try:
            import generar_ejemplos_ipsec
            generar_ejemplos_ipsec.main()
        except Exception as e:                            # noqa: BLE001
            print("Aviso: no se pudieron generar los logs IPsec:", e)


def esperar_servidor(port, timeout=15):
    fin = time.time() + timeout
    while time.time() < fin:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def main():
    os.chdir(base_dir())
    port = puerto_libre()
    os.environ["CYBER4_PORT"] = str(port)

    asegurar_datos()

    import servidor
    servidor.VIVO.iniciar()  # motor de tráfico en vivo

    def run():
        servidor.app.run(host="127.0.0.1", port=port, debug=False,
                         threaded=True, use_reloader=False)
    threading.Thread(target=run, daemon=True).start()
    esperar_servidor(port)

    url = f"http://127.0.0.1:{port}/app"   # la app abre directo al panel, no la landing
    try:
        import webview
        webview.create_window("Cyber4 · SOC", url, width=1280, height=860,
                              min_size=(900, 600))
        webview.start()
    except Exception as e:                                # noqa: BLE001
        # Sin pywebview: abrimos el navegador como respaldo.
        print("pywebview no disponible (", e, ") -> abriendo en el navegador.")
        import webbrowser
        webbrowser.open(url)
        print(f"Cyber4 corriendo en {url}  ·  Ctrl+C para salir.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
