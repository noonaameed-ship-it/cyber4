#!/usr/bin/env bash
# Envía al receptor de Cyber4 líneas con el formato REAL de un ataque de fuerza
# bruta SSH en RouterOS (Mikrotik). Sirve para ver la DETECCIÓN funcionando aunque
# el router todavía no esté reenviando esos logs.
#   Uso: bash probar_deteccion.sh [IP_CYBER4] [PUERTO]   (def 127.0.0.1 5514)
IP="${1:-127.0.0.1}"; PORT="${2:-5514}"
send(){ (printf '%s\n' "$1" >"/dev/udp/$IP/$PORT") 2>/dev/null || printf '%s\n' "$1" | nc -u -w0 "$IP" "$PORT" 2>/dev/null; }
ATK="203.0.113.9"
echo "Enviando fuerza bruta SSH (formato RouterOS real) desde $ATK a $IP:$PORT ..."
for u in admin root manager cisco test backup oracle svc user1 hpadmin admin root admin; do
  send "<28>$(date '+%b %d %T') MK-SIE system,error,critical login failure for user $u from $ATK via ssh"
  sleep 0.1
done
echo "Listo. En Cyber4 debe aparecer un incidente T1110 (Fuerza bruta) desde $ATK."
