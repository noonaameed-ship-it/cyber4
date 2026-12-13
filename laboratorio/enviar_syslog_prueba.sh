#!/usr/bin/env bash
# Envía líneas de syslog REALES por la red (UDP) al receptor de Cyber4, para
# verificar el pipeline de punta a punta sin tocar los equipos todavía.
# Uso:  bash enviar_syslog_prueba.sh [IP_DE_CYBER4] [PUERTO]   (def: 127.0.0.1 5514)
IP="${1:-127.0.0.1}"; PORT="${2:-5514}"
# /dev/udp (nativo de bash) es más fiable que nc en macOS; nc como respaldo
send(){ (printf '%s\n' "$1" >"/dev/udp/$IP/$PORT") 2>/dev/null || printf '%s\n' "$1" | nc -u -w0 "$IP" "$PORT" 2>/dev/null; }
echo "Enviando syslog multivendor a $IP:$PORT ..."
# FortiGate (IPsec)
for i in $(seq 1 6); do
 send "<180>date=$(date +%F) time=$(date +%T) devname=\"FGT-OFI\" type=\"event\" subtype=\"vpn\" level=\"error\" logdesc=\"IPsec phase 1 error\" msg=\"no SA proposal chosen\" action=\"negotiate\" remip=203.0.113.9 status=\"failure\""
 send "<180>date=$(date +%F) time=$(date +%T) devname=\"FGT-OFI\" type=\"event\" subtype=\"vpn\" level=\"error\" msg=\"invalid payload malformed\" action=\"negotiate\" remip=45.141.84.12 status=\"failure\""
done
# Aruba CX (SSH brute)
for i in $(seq 1 5); do
 send "<38>$(date '+%b %d %T') ARUBA-CX-1 sshd: Failed password for admin from 203.0.113.9 port 50$i"
done
# VMware ESXi
for i in $(seq 1 4); do
 send "<38>$(date '+%b %d %T') esxi01 sshd[1201]: Failed password for root from 45.141.84.12"
done
# Mikrotik (IPsec)
for i in $(seq 1 4); do
 send "<28>$(date '+%b %d %T') MK-SIE ipsec,error phase1 negotiation failed 193.142.58.21[500]"
done
echo "Listo. En Cyber4 -> Syslog en vivo deberías ver FortiGate, Aruba, ESXi y Mikrotik."
