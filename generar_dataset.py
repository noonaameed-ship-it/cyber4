# -*- coding: utf-8 -*-
"""
Cyber4 · generador de dataset sintético ETIQUETADO
============================================================
Crea un log de servidor web (formato combined Apache/Nginx) con tráfico normal
y cuatro escenarios de ataque claramente etiquetados, más un archivo de
etiquetas (etiquetas.json) con las IPs maliciosas y su escenario, para poder
calcular métricas (precisión, recall) de forma honesta.

Uso:  python3 generar_dataset.py
Salida:  datos/access_demo.log  y  datos/etiquetas.json
"""
import os, json, random, datetime

random.seed(2026)
os.makedirs("datos", exist_ok=True)
start = datetime.datetime(2026, 2, 1, 0, 0, 0)
lines = []

normal_paths = ["/", "/index.html", "/productos", "/nosotros", "/contacto",
                "/blog", "/css/style.css", "/js/app.js", "/img/logo.png",
                "/favicon.ico", "/api/productos", "/login", "/carrito"]
good_uas = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/119.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1 Mobile Safari/604.1",
]
good_ips = [f"190.40.{random.randint(10,99)}.{random.randint(2,254)}" for _ in range(40)]


def L(ip, ts, method, path, code, size, ua):
    t = ts.strftime("%d/%b/%Y:%H:%M:%S -0500")
    return f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {code} {size} "-" "{ua}"'


etiquetas = {}   # ip -> escenario

# --- Tráfico normal ---
t = start
for _ in range(1500):
    t += datetime.timedelta(seconds=random.randint(20, 400))
    ip = random.choice(good_ips)
    code = random.choices([200, 200, 304, 404, 302], [62, 12, 10, 8, 8])[0]
    lines.append((t, L(ip, t, random.choice(["GET", "GET", "POST"]),
                       random.choice(normal_paths), code,
                       random.randint(200, 8000), random.choice(good_uas))))

# --- Escenario 1: escaneo de rutas (reconocimiento) ---
ip1 = "185.220.101.47"; etiquetas[ip1] = "escaneo_rutas"
ta = start + datetime.timedelta(days=5, hours=1)
rutas_scan = ["/wp-admin/", "/wp-login.php", "/.env", "/.git/config", "/admin",
              "/phpmyadmin/", "/config.php", "/backup.sql", "/.aws/credentials",
              "/administrator/", "/server-status", "/.ssh/id_rsa", "/api/v1/users",
              "/xmlrpc.php", "/vendor/", "/.svn/", "/old/", "/test/", "/tmp/"]
for _ in range(45):
    ta += datetime.timedelta(seconds=random.randint(1, 5))
    lines.append((ta, L(ip1, ta, "GET", random.choice(rutas_scan),
                       random.choice([404, 403, 404, 404]), random.randint(0, 300),
                       "Mozilla/5.0 (compatible; Nmap Scripting Engine)")))

# --- Escenario 2: fuerza bruta HTTP a /login ---
ip2 = "203.0.113.77"; etiquetas[ip2] = "fuerza_bruta"
tb = start + datetime.timedelta(days=11, hours=3)
for _ in range(40):
    tb += datetime.timedelta(seconds=random.randint(1, 4))
    lines.append((tb, L(ip2, tb, "POST", "/login", 401, 120, "python-requests/2.31")))

# --- Escenario 3: exploración de rutas sensibles (path traversal / LFI) ---
ip3 = "103.75.201.4"; etiquetas[ip3] = "rutas_sensibles"
tc = start + datetime.timedelta(days=17, hours=2)
lfi = ["/download?file=../../../../etc/passwd", "/view?page=../../../../../etc/shadow",
       "/img?src=../../../../etc/passwd%00", "/../../../../windows/win.ini",
       "/index.php?page=....//....//etc/passwd"]
for _ in range(22):
    tc += datetime.timedelta(seconds=random.randint(3, 15))
    lines.append((tc, L(ip3, tc, "GET", random.choice(lfi),
                       random.choice([403, 404, 400]), random.randint(0, 300), "curl/8.1.2")))

# --- Escenario 4: posible explotación web (SQLi/XSS con errores 500) ---
ip4 = "45.141.84.12"; etiquetas[ip4] = "explotacion_web"
td = start + datetime.timedelta(days=23, hours=4)
expl = ["/productos?id=1' OR '1'='1", "/productos?id=1 UNION SELECT user,pass FROM users--",
        "/buscar?q=1' AND SLEEP(5)--", "/comentario?txt=<script>alert(1)</script>",
        "/perfil?nombre=<svg/onload=alert(1)>", "/api?id=-1' UNION SELECT version()--"]
for _ in range(26):
    td += datetime.timedelta(seconds=random.randint(2, 12))
    lines.append((td, L(ip4, td, "GET", random.choice(expl),
                       random.choice([500, 500, 403, 200]), random.randint(0, 500), "sqlmap/1.7")))

lines.sort(key=lambda x: x[0])
with open("datos/access_demo.log", "w") as f:
    f.write("\n".join(l[1] for l in lines) + "\n")
json.dump(etiquetas, open("datos/etiquetas.json", "w"), indent=2, ensure_ascii=False)

print(f"Dataset generado: datos/access_demo.log  ({len(lines)} peticiones)")
print(f"Etiquetas: {len(etiquetas)} IPs maliciosas -> datos/etiquetas.json")
for ip, esc in etiquetas.items():
    print(f"   {ip:18s}  {esc}")
