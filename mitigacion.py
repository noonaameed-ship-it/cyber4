# -*- coding: utf-8 -*-
"""
Cyber4 · mitigación desde la plataforma
=======================================
Genera reglas de bloqueo listas para aplicar (iptables, Apache .htaccess,
Nginx y fail2ban) a partir de las IPs atacantes detectadas, y mantiene una
lista de bloqueo en memoria que el motor en vivo usa para "cortar" el tráfico
de las IPs ya bloqueadas (simulación de respuesta inmediata).
"""

# IPs bloqueadas durante la sesión (respuesta "ipso facto")
BLOQUEADAS = set()


def bloquear(ip):
    BLOQUEADAS.add(ip)
    return list(BLOQUEADAS)


def desbloquear(ip):
    BLOQUEADAS.discard(ip)
    return list(BLOQUEADAS)


def esta_bloqueada(ip):
    return ip in BLOQUEADAS


def reglas_para(ips):
    """Devuelve las reglas de bloqueo para una lista de IPs, por tecnología."""
    ips = [i for i in ips if i]
    return {
        "iptables": [f"iptables -A INPUT -s {ip} -j DROP" for ip in ips],
        "nginx": [f"deny {ip};" for ip in ips],
        "htaccess": ["<RequireAll>", "  Require all granted",
                     *[f"  Require not ip {ip}" for ip in ips], "</RequireAll>"],
        "fail2ban": ["fail2ban-client set nginx-http-auth banip " + " ".join(ips)] if ips else [],
    }


def texto_reglas(ips):
    r = reglas_para(ips)
    out = ["# ===== Cyber4 · reglas de bloqueo generadas =====",
           f"# IPs: {len(ips)}", "",
           "## iptables (firewall Linux)", *r["iptables"], "",
           "## Nginx (dentro de server{})", *r["nginx"], "",
           "## Apache .htaccess", *r["htaccess"], "",
           "## fail2ban", *r["fail2ban"]]
    return "\n".join(out) + "\n"
