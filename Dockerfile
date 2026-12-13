# Cyber4 · imagen de contenedor (producción)
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 CYBER4_PORT=8000

WORKDIR /app

# Dependencias del sistema mínimas (compilación de ruedas científicas)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY . .

# Genera los datos de ejemplo en el build (web + IPsec)
RUN python generar_dataset.py || true && python generar_ejemplos_ipsec.py || true

EXPOSE 8000

# Servidor de producción (gunicorn) sirviendo la app Flask.
# El motor en vivo se arranca en wsgi.py.
CMD ["gunicorn", "-w", "1", "--threads", "8", "-b", "0.0.0.0:8000", "wsgi:app"]
