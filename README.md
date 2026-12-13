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

## 🧪 Pruebas

```bash
pytest
```

---

## 🛠️ Stack técnico

- **Backend:** Python · Flask · pandas · scikit-learn · SQLite · pytest
- **Frontend:** HTML · CSS · JavaScript · Apache ECharts
- **Seguridad:** OWASP Top 10 · MITRE ATT&CK · reglas iptables / fail2ban

---

## 🔭 Roadmap

- Correlación multi-fuente (sumar logs de Windows y de red).
- Agentes en cada servidor (estilo SIEM tipo Wazuh).
- Geolocalización de IPs atacantes.
- Respuesta automática ante ataques críticos.
- **Módulo IPsec/VPN:** análisis de intrusiones sobre túneles IPsec (Mikrotik/RouterOS).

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
