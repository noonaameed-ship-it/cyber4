# -*- coding: utf-8 -*-
"""
Punto de entrada WSGI para producción (gunicorn/uwsgi).
Arranca el motor de monitoreo en vivo y expone `app`.

    gunicorn -w 1 --threads 8 -b 0.0.0.0:8000 wsgi:app
"""
import os
import servidor

# Genera datos de ejemplo si faltan (no depende de python externo en runtime)
if not os.path.exists("datos/access_demo.log"):
    try:
        import generar_dataset  # noqa: F401  (se ejecuta al importar)
    except Exception:
        pass
if not os.path.isdir("logs_ipsec"):
    try:
        import generar_ejemplos_ipsec
        generar_ejemplos_ipsec.main()
    except Exception:
        pass

# Arranca el motor de tráfico en vivo una sola vez
servidor.VIVO.iniciar()

# Objeto WSGI que usa gunicorn
app = servidor.app
