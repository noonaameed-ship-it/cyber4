#!/usr/bin/env bash
# Arranque local rápido de Cyber4 (sin empaquetar). Requiere un Python 3 nativo
# (instálalo una vez desde https://www.python.org/downloads/macos/).
#
#   bash run.sh            # instala deps si faltan y arranca en el puerto 8000
#   CYBER4_PORT=9000 bash run.sh
set -e
cd "$(dirname "$0")"

# localiza un Python 3 real (evita el stub de Apple en /usr/bin sin CLT)
PY=""
for c in /usr/local/bin/python3 /opt/homebrew/bin/python3 \
         /Library/Frameworks/Python.framework/Versions/*/bin/python3 python3; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys' >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  echo "No encuentro un Python 3 utilizable."
  echo "Instálalo una vez: https://www.python.org/downloads/macos/ (universal2 installer)"
  exit 1
fi
echo "Python: $PY ($($PY --version 2>&1))"

# entorno virtual + dependencias (solo la primera vez)
if [ ! -d .venv ]; then
  echo "Creando entorno virtual e instalando dependencias (una sola vez)..."
  "$PY" -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements-app.txt
fi

PORT="${CYBER4_PORT:-8000}"
echo "Cyber4 corriendo en  ->  http://localhost:$PORT/app"
echo "(Ctrl+C para detener)"
CYBER4_PORT="$PORT" .venv/bin/python servidor.py
