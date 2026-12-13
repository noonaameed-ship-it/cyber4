# -*- coding: utf-8 -*-
"""
Cyber4 · genera varios logs de ejemplo para subir/mostrar en el portal
======================================================================
Crea escenarios variados en logs_ejemplo/ para demostrar la plataforma.
Cada archivo evidencia una situación distinta. Uso:  python3 generar_ejemplos.py
"""
import os, random, datetime
random.seed(11)
os.makedirs("logs_ejemplo", exist_ok=True)
NORMAL = ["/", "/index.html", "/productos", "/nosotros", "/contacto", "/blog",
          "/css/style.css", "/js/app.js", "/img/logo.png", "/api/productos", "/login", "/carrito"]
UA_OK = ["Mozilla/5.0 (Macintosh) Chrome/120", "Mozilla/5.0 (Windows NT 10.0) Chrome/119",
         "Mozilla/5.0 (iPhone) Safari/604"]


def L(ip, ts, metodo, ruta, codigo, ua):
    t = ts.strftime("%d/%b/%Y:%H:%M:%S -0500")
    return f'{ip} - - [{t}] "{metodo} {ruta} HTTP/1.1" {codigo} {random.randint(200,6000)} "-" "{ua}"'


def escribir(nombre, lineas):
    lineas.sort(key=lambda x: x[0])
    with open(f"logs_ejemplo/{nombre}", "w") as f:
        f.write("\n".join(l[1] for l in lineas) + "\n")
    print(f"  {nombre}  ({len(lineas)} peticiones)")


def normales(t0, n, ips):
    out, t = [], t0
    for _ in range(n):
        t += datetime.timedelta(seconds=random.randint(10, 300))
        out.append((t, L(random.choice(ips), t, random.choice(["GET", "GET", "POST"]),
                    random.choice(NORMAL), random.choice([200, 200, 304, 404]), random.choice(UA_OK))))
    return out


def rafaga(ip, t0, rutas, ua, codigos, n, metodo="GET"):
    out, t = [], t0
    for _ in range(n):
        t += datetime.timedelta(seconds=random.randint(1, 6))
        out.append((t, L(ip, t, metodo, random.choice(rutas), random.choice(codigos), ua)))
    return out


base = datetime.datetime(2026, 10, 20, 8, 0, 0)
IOK = [f"190.40.{random.randint(10,99)}.{random.randint(2,254)}" for _ in range(30)]
SCAN = ["/wp-admin/", "/.env", "/.git/config", "/admin", "/phpmyadmin/", "/config.php",
        "/backup.sql", "/.aws/credentials", "/administrator/", "/server-status", "/.ssh/id_rsa",
        "/xmlrpc.php", "/vendor/", "/.svn/", "/old/", "/test/"]
SQLI = ["/productos?id=1' OR '1'='1", "/api?id=1 UNION SELECT user,pass FROM users--",
        "/buscar?q=1' AND SLEEP(5)--", "/login?u=admin'--", "/item?id=-1' UNION SELECT version()--"]
LFI = ["/download?file=../../../../etc/passwd", "/view?page=../../../../etc/shadow",
       "/img?src=../../../../etc/passwd%00", "/index.php?page=....//....//etc/passwd"]
RCE = ["/ping?host=127.0.0.1;cat /etc/passwd", "/exec?cmd=|ls -la /", "/api?x=$(whoami)",
       "/tools?run=;id", "/run?c=&&cat /etc/passwd"]
SSRF = ["/fetch?url=http://169.254.169.254/latest/meta-data/", "/proxy?url=http://localhost:8080/admin",
        "/img?url=http://127.0.0.1:22", "/load?url=http://169.254.169.254/latest/meta-data/iam/"]

# 01 Día tranquilo (estado NORMAL)
e = normales(base, 950, IOK)
e += rafaga("185.9.12.4", base+datetime.timedelta(hours=3), SCAN[:4], "Mozilla/5.0", [404, 403], 7)
escribir("01_dia_tranquilo.log", e)

# 02 Escaneo / reconocimiento (Nmap + Nikto)
e = normales(base, 700, IOK)
e += rafaga("185.220.101.47", base+datetime.timedelta(hours=1), SCAN, "Mozilla/5.0 (compatible; Nmap Scripting Engine)", [404, 403], 55)
e += rafaga("45.83.64.9", base+datetime.timedelta(hours=5), SCAN, "Nikto/2.5", [404, 403, 404], 38)
escribir("02_escaneo_reconocimiento.log", e)

# 03 Fuerza bruta al login (botnet)
e = normales(base, 800, IOK)
for ip in ["203.0.113.77", "198.51.100.23", "203.0.113.200", "45.90.11.6", "193.27.14.2"]:
    e += rafaga(ip, base+datetime.timedelta(hours=random.randint(1, 20)), ["/login"],
                "python-requests/2.31", [401], random.randint(18, 32), metodo="POST")
escribir("03_fuerza_bruta_login.log", e)

# 04 Inyección SQL dirigida (CRÍTICO)
e = normales(base, 650, IOK)
e += rafaga("45.141.84.12", base+datetime.timedelta(hours=2), SQLI, "sqlmap/1.7", [500, 500, 403, 200], 44)
escribir("04_inyeccion_sql.log", e)

# 05 Ejecución remota de comandos / RCE (CRÍTICO)
e = normales(base, 600, IOK)
e += rafaga("91.219.236.18", base+datetime.timedelta(hours=3), RCE, "curl/8.1.2", [500, 403, 500], 36)
escribir("05_rce_comandos.log", e)

# 06 SSRF a metadatos del cloud (CRÍTICO)
e = normales(base, 620, IOK)
e += rafaga("193.142.58.21", base+datetime.timedelta(hours=4), SSRF, "python-requests/2.31", [500, 403, 200], 30)
escribir("06_ssrf_cloud.log", e)

# 07 Fuga de datos (SQLi masivo + rutas sensibles)
e = normales(base, 700, IOK)
e += rafaga("45.133.1.9", base+datetime.timedelta(hours=5),
            ["/api/clientes?id=1' UNION SELECT email,password FROM users--",
             "/export?tabla=usuarios' OR '1'='1"]+LFI, "python-requests/2.31", [200, 500, 403], 48)
escribir("07_fuga_datos.log", e)

# 08 Ataque masivo (todo a la vez — CRÍTICO)
e = normales(base, 1200, IOK)
e += rafaga("45.141.84.12", base+datetime.timedelta(days=1, hours=1), SQLI, "sqlmap/1.7", [500, 403], 35)
e += rafaga("103.75.201.4", base+datetime.timedelta(days=1, hours=2), LFI, "curl/8.1", [403, 404], 25)
e += rafaga("185.220.101.47", base+datetime.timedelta(days=1, hours=3), SCAN, "Nmap", [404, 403], 50)
e += rafaga("91.219.236.18", base+datetime.timedelta(days=1, hours=4), RCE, "curl", [500, 403], 28)
e += rafaga("193.142.58.21", base+datetime.timedelta(days=1, hours=5), SSRF, "python-requests", [500, 403], 22)
escribir("08_ataque_masivo.log", e)

# 09 Semana realista (tráfico alto con ataques esporádicos)
e = normales(base, 2200, IOK)
e += rafaga("185.220.101.47", base+datetime.timedelta(days=2, hours=2), SCAN, "Nmap", [404], 20)
e += rafaga("203.0.113.77", base+datetime.timedelta(days=4, hours=9), ["/login"], "python-requests", [401], 16, metodo="POST")
e += rafaga("45.141.84.12", base+datetime.timedelta(days=6, hours=14), SQLI, "sqlmap/1.7", [500, 403], 12)
escribir("09_semana_realista.log", e)

print("\nListos. En el portal: menú 'Logs de ejemplo' (o botón '📂 Subir log').")
