# Cyber4 · Laboratorio REAL (no simulado)

Este laboratorio demuestra el ciclo real **ataque → log real → syslog → detección en vivo**
en Cyber4, con tus propios equipos (FortiGate, Aruba CX, ESXi, Mikrotik).

> ⚠️ **Solo equipos propios o autorizados.** Son ataques reales; úsalos únicamente
> contra tu laboratorio.

## Arquitectura (cómo encaja)

```
   [ Script de ataque ]  --ataque real-->  [ FortiGate / Aruba / ESXi / Mikrotik ]
   (tu Mac, atacar.sh)                        |  registra el evento (log real)
                                              |  reenvía por syslog (UDP 5514)
                                              v
                                       [ Cyber4 · receptor Syslog ]
                                          auto-detecta el fabricante,
                                          normaliza, correlaciona, MITRE,
                                          score de riesgo, alerta, bloqueo
```

El motor de detección es el mismo para todos; cada fabricante solo **traduce** su
log al formato común (ver `vendors.py`). Por eso es *multivendor de verdad*: varios
equipos mandan a la vez y se detectan juntos.

## Paso a paso

1. **Arranca Cyber4** (la app) y ve a **VPN / IPsec → Syslog (push)**. Deja
   *Fabricante = Auto-detectar*, pulsa **Iniciar receptor** (UDP 5514).

2. **Averigua la IP de tu Mac** en la red del lab:
   ```bash
   ipconfig getifaddr en0   # Wi-Fi   (o en1 / en6 según tu interfaz)
   ```

3. **Prueba el pipeline sin tocar los equipos** (opcional, recomendado primero):
   ```bash
   bash enviar_syslog_prueba.sh 127.0.0.1 5514
   ```
   En Cyber4 deberías ver incidentes de FortiGate, Aruba, ESXi y Mikrotik.

4. **Configura el reenvío de syslog** en cada equipo que quieras monitorear
   (ver `configurar_syslog.md`), apuntando a la IP de tu Mac y puerto 5514.

5. **Lanza un ataque real** contra ese equipo:
   ```bash
   bash atacar.sh 192.168.15.1 todo        # contra tu FortiGate
   bash atacar.sh 10.0.30.1   ikeprobe     # sondeo IKE a tu Mikrotik
   bash atacar.sh <IP_ESXi>   sshbrute     # fuerza bruta SSH a ESXi/Aruba
   ```

6. En **Cyber4** verás los incidentes aparecer en segundos, con su IP de origen,
   técnica MITRE, score de riesgo y recomendación. Puedes **bloquear** (por reglas,
   o por API en RouterOS/FortiGate).

## Tipos de ataque (`atacar.sh`)

| tipo       | qué hace                                  | genera en el equipo        | MITRE |
|------------|-------------------------------------------|----------------------------|-------|
| `scan`     | barrido de puertos TCP                     | logs de escaneo/deny       | T1046 |
| `ikeprobe` | sondas IKE a UDP 500/4500                  | negociaciones IKE fallidas | T1046/T1133 |
| `vpnbrute` | 25 logins HTTPS fallidos (SSL-VPN/admin)   | "login failed" (FortiGate) | T1110 |
| `sshbrute` | 10 logins SSH con usuarios inválidos       | "Failed/invalid user"      | T1110 |
| `todo`     | ejecuta los cuatro                         | —                          | —     |

Todo con herramientas nativas de macOS (`bash`, `curl`, `ssh`, `nc`). No instala nada.
