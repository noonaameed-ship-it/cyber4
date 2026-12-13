# -*- coding: utf-8 -*-
"""
Cyber4 · generador de logs IPsec de ejemplo (RouterOS)
======================================================
Crea logs sintéticos realistas de IPsec de un Mikrotik, con tráfico normal y
ataques claramente etiquetados, para probar y demostrar el módulo VPN sin
tocar un router real. Formato parecido al de `/log print`.

Escenarios (carpeta logs_ipsec/):
  01_vpn_normal          — túnel sano con una oficina
  02_fuerza_bruta_ike    — muchos intentos de auth fallidos desde una IP
  03_escaneo_vpn         — sondeo a UDP 500/4500 desde varias IPs
  04_peer_no_autorizado  — IP desconocida intentando levantar túnel
  05_exploit_malformado  — paquetes IKE malformados (fuzzing/explotación)
  06_mixto_realista      — un poco de todo, como un día real expuesto
"""
import os
import random
from datetime import datetime, timedelta

random.seed(7)
OUT = "logs_ipsec"

PEER_OK = "190.113.45.10"      # oficina legítima (socio)
GW = "200.48.225.130"          # IP pública del Mikrotik (contexto)

NORMALES = [
    "ipsec,info new ike2 SA (R): {gw}[500]-{ip}[500] spi:{spi}",
    "ipsec,info,account peer authorized {ip}",
    "ipsec,info respond new phase 2 {ip}",
    "ipsec,info established phase 2 with {ip}",
    "ipsec,info initiate new phase 1 (Identity Protection): {gw}[500]<=>{ip}[500]",
]

ATAQUES = {
    "fuerza_bruta_ike": [
        "ipsec,error {ip} phase1 negotiation failed due to time up {ip}[500]",
        "ipsec,error,ike2 {ip} AUTHENTICATION_FAILED",
        "ipsec,error peer {ip} pre-shared key mismatch",
        "ipsec,error {ip} notification INVALID_ID_INFORMATION",
        "ipsec,error {ip} hash payload mismatch",
    ],
    "escaneo_vpn": [
        "ipsec,error {ip} failed to pre-process ph1 packet {ip}[500]",
        "ipsec,error {ip} phase1 negotiation failed {ip}[4500]",
        "ipsec,error received broken message from {ip}[500]",
    ],
    "peer_no_autorizado": [
        "ipsec,error could not find configuration for {ip}",
        "ipsec,error {ip} no proposal chosen",
        "ipsec,error respond new phase 1 from unknown peer {ip}[500]",
        "ipsec,error {ip} no suitable proposal found",
    ],
    "exploit_malformado": [
        "ipsec,error {ip} payload malformed",
        "ipsec,error {ip} invalid next payload type",
        "ipsec,error {ip} parsing packet failed, possible cause: wrong password",
        "ipsec,error {ip} invalid hash value",
        "ipsec,error packet shorter than isakmp header length from {ip}[500]",
    ],
}


def ts(dt):
    return dt.strftime("%b/%d %H:%M:%S").lower()


def linea(plantilla, ip, dt):
    msg = plantilla.format(ip=ip, gw=GW, spi=f"0x{random.randint(0, 0xffffffff):08x}")
    return f"{ts(dt)} {msg}"


def ruido_normal(dt, n):
    out = []
    for _ in range(n):
        out.append(linea(random.choice(NORMALES), PEER_OK, dt))
        dt += timedelta(seconds=random.randint(20, 400))
    return out, dt


def rafaga(tipo, ip, dt, n):
    out = []
    for _ in range(n):
        out.append(linea(random.choice(ATAQUES[tipo]), ip, dt))
        dt += timedelta(seconds=random.randint(1, 6))
    return out, dt


def escribir(nombre, lineas):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, nombre), "w", encoding="utf-8") as f:
        f.write("\n".join(lineas) + "\n")
    print(f"  {nombre}: {len(lineas)} líneas")


def mezclar(bloques):
    """Intercala bloques por tiempo aproximado (ya vienen en orden temporal)."""
    todo = [l for b in bloques for l in b]
    return todo


def main():
    t0 = datetime(2026, 12, 12, 8, 0, 0)

    # 01 — normal
    n, _ = ruido_normal(t0, 30)
    escribir("01_vpn_normal.log", n)

    # 02 — fuerza bruta IKE
    base, t = ruido_normal(t0, 10)
    atk, _ = rafaga("fuerza_bruta_ike", "45.141.84.12", t0 + timedelta(minutes=5), 38)
    escribir("02_fuerza_bruta_ike.log", mezclar([base, atk]))

    # 03 — escaneo desde varias IPs
    base, _ = ruido_normal(t0, 8)
    scans = []
    for ip in ["91.219.236.18", "193.169.255.7", "80.94.95.112"]:
        s, _ = rafaga("escaneo_vpn", ip, t0 + timedelta(minutes=random.randint(2, 20)), 10)
        scans.append(s)
    escribir("03_escaneo_vpn.log", mezclar([base] + scans))

    # 04 — peer no autorizado
    base, _ = ruido_normal(t0, 12)
    atk, _ = rafaga("peer_no_autorizado", "103.152.118.44", t0 + timedelta(minutes=10), 16)
    escribir("04_peer_no_autorizado.log", mezclar([base, atk]))

    # 05 — exploit / paquetes malformados
    base, _ = ruido_normal(t0, 8)
    atk, _ = rafaga("exploit_malformado", "185.220.101.5", t0 + timedelta(minutes=7), 14)
    escribir("05_exploit_malformado.log", mezclar([base, atk]))

    # 06 — mixto realista
    base, _ = ruido_normal(t0, 20)
    b1, _ = rafaga("fuerza_bruta_ike", "45.141.84.12", t0 + timedelta(minutes=12), 22)
    b2, _ = rafaga("escaneo_vpn", "91.219.236.18", t0 + timedelta(minutes=25), 12)
    b3, _ = rafaga("peer_no_autorizado", "103.152.118.44", t0 + timedelta(minutes=40), 9)
    b4, _ = rafaga("exploit_malformado", "185.220.101.5", t0 + timedelta(minutes=55), 7)
    escribir("06_mixto_realista.log", mezclar([base, b1, b2, b3, b4]))

    print(f"\nListo. Logs IPsec de ejemplo en ./{OUT}/")


if __name__ == "__main__":
    main()
