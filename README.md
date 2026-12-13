# 🛡️ Cyber4

**Plataforma SOC de detección, mitigación y monitoreo de incidentes web con IA.**

Cyber4 analiza logs de servidores web (Apache/Nginx), detecta ataques con reglas
basadas en OWASP Top 10 + una capa de IA, los agrupa en **incidentes priorizados**,
permite **mitigarlos** (bloquear la IP y generar reglas de firewall) y **alerta por
correo** ante incidentes críticos — todo monitoreando varios servidores en tiempo real
desde un dashboard local tipo centro de operaciones de seguridad (SOC).

> Proyecto académico — Curso *Ciberprotección y Ciberdefensa*, MGGSD 4.º Ciclo,
> Escuela de Posgrado UNI. Docente: Mauricio Frayssinet.

---

## ✨ Características

- **Detección por firmas (OWASP Top 10):** SQLi, XSS, escaneo, rutas sensibles,
  inyección de comandos (RCE) y SSRF.
- **Correlación de eventos:** agrupa las peticiones de una misma IP en un solo
  incidente con severidad explicable, en vez de miles de alertas sueltas.
- **IA de apoyo:** modelo no supervisado (Isolation Forest) que marca IPs con
  comportamiento anómalo y confirma lo detectado por las reglas.
- **Mapeo a MITRE ATT&CK:** cada incidente se clasifica con su técnica (T1595, T1190,
  T1110, T1083, T1059…) y una explicación en lenguaje claro.
- **Mitigación desde la plataforma:** bloqueo de IP con un clic y generación de reglas
  listas para `iptables`, Nginx, `.htaccess` y `fail2ban`.
- **Alertas por correo (SMTP):** aviso automático ante incidentes críticos.
- **Monitoreo multi-servidor en vivo:** tráfico en tiempo real con topología de red
  animada; también admite subir tu propio log o cargar 9 escenarios de ejemplo.
- **Módulo VPN / IPsec (Mikrotik):** se conecta por SSH a tu router RouterOS, trae
  los logs de IPsec y detecta intrusiones sobre el túnel (fuerza bruta IKE, escaneo a
  UDP 500/4500, peers no autorizados, paquetes malformados) con reglas de bloqueo
  listas para RouterOS. Ver sección [Módulo IPsec](#-módulo-vpn--ipsec-mikrotik).
- **Informe profesional + historial:** informe técnico descargable (HTML) y registro
  de incidentes en SQLite.
- **100% local:** corre en una laptop, sin enviar datos a la nube.

---

## 🧱 Arquitectura

Dos mitades que se comunican por una API web:

```
Log → Ingesta → Detección (reglas + IA) → Correlación → API (Flask) → Dashboard (ECharts)
```

- **Backend (Python):** lee los logs, detecta y correlaciona ataques, aplica IA,
  calcula métricas, genera informes, bloquea IPs y envía alertas.
- **Frontend (navegador):** dashboard en HTML/CSS/JS con Apache ECharts que consulta
  la API cada 2 segundos y dibuja gauges, topología, gráficos y feed en vivo.

---

## 📁 Estructura del proyecto

| Archivo | Qué hace |
|---|---|
| `motor.py` | Ingesta, normalización, detección por firmas y correlación de incidentes. |
| `motor_vivo.py` | Motor de tráfico en vivo (simula varios servidores en tiempo real). |
| `ia.py` | Detección de anomalías con Isolation Forest (scikit-learn). |
| `metricas.py` | Cálculo de precisión y recall contra datos etiquetados. |
| `mitigacion.py` | Bloqueo de IPs y generación de reglas de firewall. |
| `alertas.py` | Alertas por correo (SMTP) ante incidentes críticos. |
| `reporte.py` | Informe técnico profesional en HTML. |
| `db.py` | Historial de incidentes en SQLite. |
| `servidor.py` | Servidor web (Flask): API y apertura automática del dashboard. |
| `generar_dashboard.py` | Construye el dashboard (HTML/CSS/JS + ECharts). |
| `generar_dataset.py` | Genera un dataset de ejemplo etiquetado. |
| `generar_ejemplos.py` | Genera 9 escenarios de log para cargar en el portal. |
| `agente.py` | Agente de ingesta: envía logs de un servidor a la API (`/api/ingest`). |
| `config.py` | Configuración central (SMTP, destino de alertas, modo de ingesta). |
| `motor_ipsec.py` | Motor de detección de intrusiones sobre logs IPsec de RouterOS. |
| `mikrotik.py` | Conector SSH al Mikrotik: trae los logs de IPsec y peers activos. |
| `ipsec_web.py` | Página web `/ipsec` del módulo VPN y sus endpoints. |
| `generar_ejemplos_ipsec.py` | Genera 6 escenarios de log IPsec para probar/demostrar. |

---

## 🚀 Instalación y uso

Requisitos: **Python 3.9+**.

```bash
# 1) Instalar dependencias (solo la primera vez)
pip3 install -r requirements.txt

# 2) Levantar la plataforma (abre el navegador solo)
python3 servidor.py
```

Se abre en `http://127.0.0.1:8000` en **modo EN VIVO**. Desde la barra superior puedes
alternar a **Subir log** o cargar cualquiera de los 9 ejemplos.

### Configuración de alertas por correo

Edita `config.py` y completa tu cuenta de envío (por ejemplo, Gmail con *contraseña de
aplicación*, o correo institucional por Microsoft 365). El destino de las alertas ya
viene configurado. Si no hay SMTP, las alertas quedan registradas en `alertas.log`.

> ⚠️ Nunca subas contraseñas reales al repositorio. `config.py` debe llevar la cuenta
> de envío vacía en GitHub; cada quien la completa en local.

---

## 💻 App de escritorio (Mac / Windows)

Cyber4 también corre como **app nativa** (ventana propia, sin navegador ni terminal):
por dentro usa la misma interfaz, pero se abre con doble clic. El backend sigue
haciendo el SSH al Mikrotik, cosa que un navegador por sí solo no puede.

### Descargar la app ya compilada

Las apps se compilan solas en **GitHub Actions**:

1. En GitHub, pestaña **Actions** → workflow **"Compilar apps (Mac y Windows)"** → **Run workflow**
   (o publica un tag `v1.0` y se dispara solo).
2. Al terminar, descarga el **Artifact** `Cyber4-macOS` o `Cyber4-Windows`.
3. Descomprime y ejecuta `Cyber4` (en Mac, `Cyber4.app`; en Windows, `Cyber4.exe`).

> Una app de Mac solo puede compilarse en Mac y un `.exe` solo en Windows; por eso
> la compilación la hacen los runners de GitHub, no una sola máquina.

### Probar la ventana nativa sin compilar

```bash
pip install -r requirements.txt
pip install pywebview        # backend de la ventana nativa
python3 desktop.py
```

### Compilar localmente (opcional)

```bash
pip install -r requirements.txt -r requirements-desktop.txt
pyinstaller --noconfirm --windowed --name Cyber4 \
  --collect-all sklearn --collect-all scipy --collect-all pandas \
  --collect-all paramiko --collect-all webview \
  --hidden-import generar_dataset --hidden-import generar_ejemplos_ipsec \
  --add-data "echarts.min.js:." \
  --add-data "logs_ejemplo:logs_ejemplo" \
  --add-data "logs_ipsec:logs_ipsec" \
  desktop.py
# En Windows usa ";" en vez de ":" en los --add-data.
```

---

## 🔐 Módulo VPN / IPsec (Mikrotik)

Analiza las **intrusiones sobre tus túneles IPsec** directamente desde tu router
Mikrotik. La página se conecta sola por **SSH**, trae los logs de IPsec y los analiza.

**Abre:** `http://127.0.0.1:8000/ipsec` (enlace desde el dashboard).

Escribe **host, usuario y contraseña** de tu router, pulsa *Conectar y analizar* y
Cyber4 muestra los incidentes IPsec con su técnica MITRE, evidencia y recomendaciones,
además de **reglas de bloqueo listas para RouterOS**. También puedes *Probar con ejemplo*
usando los 6 escenarios sintéticos (sin router).

### Qué detecta

| Señal | Técnica MITRE |
|---|---|
| Fuerza bruta al IKE / PSK | T1110 |
| Escaneo a los puertos VPN (UDP 500/4500) | T1046 |
| Peer no autorizado intentando levantar túnel | T1133 |
| Paquetes IKE malformados / explotación | T1190 |
| Flood de negociaciones / caídas (DoS, MITM) | T1499 |

### Requisitos en el router

```routeros
/ip service enable ssh          # SSH habilitado
/user add name=cyber4 group=read password=...   # usuario de solo lectura (recomendado)
```

Y que la laptop donde corre Cyber4 **alcance la IP del router**.

### 🔒 Seguridad de credenciales

- Las credenciales las escribes **tú** en el formulario local; se usan solo para
  conectarse a **tu** router.
- **Nunca se suben al repositorio.** Solo se guardan en tu equipo si marcas *"recordar"*,
  en `credenciales_mikrotik.json` (ignorado por `.gitignore`).
- La contraseña nunca se devuelve al navegador ni se registra en logs.

---

## ☁️ Historial en la nube (Supabase · opcional)

El historial de incidentes se guarda en **SQLite local** por defecto. Si quieres
guardarlo en la **nube** (multiusuario), engancha **Supabase** sin cambiar código:

1. Crea un proyecto en [supabase.com](https://supabase.com) y la tabla:
   ```sql
   create table incidentes (
     id bigint generated by default as identity primary key,
     ts timestamptz default now(),
     ip text, severidad text, eventos int, tipos text, mitre text, fuente text );
   ```
2. Instala el cliente y exporta tus llaves:
   ```bash
   pip install -r requirements-nube.txt
   export SUPABASE_URL="https://xxxx.supabase.co"
   export SUPABASE_KEY="tu-key"
   ```
3. Arranca normal. En la sección **Historial** del panel, "Guardar snapshot"
   escribirá en Supabase (si no, cae a local automáticamente).

---

## 🐳 Despliegue con Docker

Para correrlo como un servicio en cualquier servidor, sin instalar nada a mano:

```bash
docker compose up --build
# abre http://localhost:8000
```

Usa **gunicorn** (servidor WSGI de producción) vía `wsgi.py`. La imagen genera los
datos de ejemplo en el build y expone el puerto 8000. La configuración (SMTP, etc.)
se pasa por variables de entorno en `docker-compose.yml`.

---

## 🧪 Pruebas

```bash
pytest
```

---

## 🛠️ Stack técnico

- **Backend:** Python · Flask · gunicorn (WSGI) · pandas · scikit-learn · SQLite · pytest
- **Frontend:** HTML · CSS · JavaScript · Apache ECharts (SPA con barra lateral, tema claro/oscuro)
- **Red / VPN:** paramiko (SSH a Mikrotik/RouterOS)
- **Escritorio:** pywebview · PyInstaller (apps Mac/Windows por GitHub Actions)
- **Infra:** Docker · docker-compose · GitHub Actions (CI)
- **Seguridad:** OWASP Top 10 · MITRE ATT&CK · reglas iptables / fail2ban

---

## 🔭 Roadmap

- Correlación multi-fuente (sumar logs de Windows y de red).
- Agentes en cada servidor (estilo SIEM tipo Wazuh).
- Geolocalización de IPs atacantes.
- Respuesta automática ante ataques críticos.
- Módulo IPsec/VPN: bloqueo automático en el router vía API (hoy genera las reglas).

---

## ⚖️ Honestidad técnica

Las detecciones son **indicios para revisión** de un analista: no afirman que exista un
compromiso real ni atribuyen las IPs a atacantes concretos sin evidencia adicional. Las
métricas (precisión/recall) se calculan sobre un **dataset de demostración controlada** y
se recalculan al ejecutar; no son valores fijos.

---

## 👥 Autores

- Mario Orrego Zárate
- Nayelli Meza Muñoz
- Patrick Suazo Farro

---

## 📄 Licencia

Distribuido bajo licencia MIT. Ver [`LICENSE`](LICENSE).
