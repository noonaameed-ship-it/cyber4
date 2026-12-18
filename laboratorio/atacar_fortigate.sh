#!/usr/bin/env bash
# ============================================================================
#  Cyber4 · Lanzador de ataque REAL contra el FortiGate propio (laboratorio)
#  USO AUTORIZADO · SOLO sobre tu propio equipo. Genera eventos reales que el
#  FortiGate registra y envía por syslog a Cyber4 para demostrar la detección.
#
#  Uso:   bash atacar_fortigate.sh [IP_DEL_FGT] [PUERTO_ADMIN]
#  Ej:    bash atacar_fortigate.sh 192.168.15.1 4443
# ============================================================================
set -u
FGT="${1:-192.168.15.1}"
PORT="${2:-4443}"
USUARIO="${3:-admin}"

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  Cyber4 · simulacro de ataque contra FortiGate $FGT"
echo "║  (equipo propio · autorizado · para demostrar detección)"
echo "╚══════════════════════════════════════════════════════════════╝"
echo

# ── 1) Fuerza bruta de login de admin (genera 'Admin login failed') ──────────
echo "▶ [1/3] Fuerza bruta de login admin por HTTPS ($PORT)…"
for i in $(seq 1 10); do
  curl -sk -m 5 "https://$FGT:$PORT/logincheck" \
    --data-urlencode "username=$USUARIO" \
    --data-urlencode "secretkey=Wrong_$RANDOM$i" -o /dev/null
  printf "   intento %02d/10\r" "$i"
  sleep 0.4
done
echo "   10 intentos enviados.            "

# ── 2) Fuerza bruta por SSH (otro vector real de login) ──────────────────────
echo "▶ [2/3] Intentos de SSH con clave inválida…"
if command -v ssh >/dev/null 2>&1; then
  for i in $(seq 1 5); do
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 \
        -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
        "$USUARIO@$FGT" "exit" >/dev/null 2>&1 <<< "clave_falsa_$i"
    printf "   intento ssh %d/5\r" "$i"
  done
  echo "   5 intentos SSH enviados.        "
else
  echo "   (ssh no disponible, salto este vector)"
fi

# ── 3) Escaneo de puertos (reconocimiento) ───────────────────────────────────
echo "▶ [3/3] Escaneo de puertos (reconocimiento)…"
for p in 22 23 80 443 4443 500 4500 8080 8443 10443; do
  (nc -z -G 2 "$FGT" "$p" >/dev/null 2>&1 && echo "   puerto $p ABIERTO") &
done
wait
echo

echo "✔ Ataque lanzado. Abre Cyber4 → VPN/IPsec. En segundos deberías ver:"
echo "   · Eventos de ataque > 0"
echo "   · Incidente auth_fallida (MITRE T1110)"
echo "   · Tu IP en 'Top IPs atacantes'"
echo
echo "   (Si no aparece, el FGT puede no enviar esos eventos por syslog;"
echo "    usa el ataque por login de VPN, que sí fluye seguro.)"
