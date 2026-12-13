# -*- coding: utf-8 -*-
"""
Cyber4 · motor de monitoreo en vivo
===================================
Genera tráfico web sintético en tiempo real (normal + ráfagas de ataque) y
mantiene un estado actualizado para el dashboard. Simula un SOC monitoreando
un servidor en vivo, sin tocar ningún sistema real.
"""
import random, threading, time
from datetime import datetime
import pandas as pd
import motor
import mitigacion
import generar_dashboard as gen

NORMAL = ["/", "/index.html", "/productos", "/nosotros", "/contacto", "/blog",
          "/css/style.css", "/js/app.js", "/img/logo.png", "/api/productos", "/login", "/carrito"]
UA_OK = ["Mozilla/5.0 (Macintosh) Chrome/120", "Mozilla/5.0 (Windows NT 10.0) Chrome/119",
         "Mozilla/5.0 (iPhone) Safari/604"]
IP_OK = [f"190.40.{random.randint(10,99)}.{random.randint(2,254)}" for _ in range(30)]
SERVIDORES = ["web-01", "web-02", "api-01", "tienda-01"]
# cada escenario de ataque golpea a un servidor concreto
ATK_SERVER = {"escaneo_rutas":"web-01","fuerza_bruta":"tienda-01","rutas_sensibles":"web-02","explotacion_web":"api-01","inyeccion_comandos":"api-01","ssrf":"web-02"}

ATAQUES = {
    "escaneo_rutas": ("185.220.101.47", ["/wp-admin/", "/.env", "/.git/config", "/admin",
                      "/phpmyadmin/", "/backup.sql", "/.aws/credentials", "/xmlrpc.php"],
                      "Nmap Scripting Engine", [404, 403]),
    "fuerza_bruta": ("203.0.113.77", ["/login"], "python-requests/2.31", [401]),
    "rutas_sensibles": ("103.75.201.4", ["/download?file=../../../../etc/passwd",
                        "/view?page=../../../../etc/shadow", "/../../../../windows/win.ini"],
                        "curl/8.1.2", [403, 404]),
    "explotacion_web": ("45.141.84.12", ["/productos?id=1' OR '1'='1",
                        "/buscar?q=1' AND SLEEP(5)--", "/comentario?txt=<script>alert(1)</script>"],
                        "sqlmap/1.7", [500, 403]),
    "inyeccion_comandos": ("91.219.236.18", ["/ping?host=127.0.0.1;cat /etc/passwd",
                           "/exec?cmd=|ls -la /", "/api?x=$(whoami)", "/tools?run=;id"],
                           "curl/8.1.2", [500, 403]),
    "ssrf": ("193.142.58.21", ["/fetch?url=http://169.254.169.254/latest/meta-data/",
             "/proxy?url=http://localhost:8080/admin", "/img?url=http://127.0.0.1:22"],
             "python-requests/2.31", [500, 403]),
}


class MotorVivo:
    def __init__(self, maxlen=3000):
        self.eventos = []
        self.maxlen = maxlen
        self.lock = threading.Lock()
        self.simular = True            # DEMO: genera tráfico simulado; REAL: apagado
        self.corriendo = False
        self._sembrar()

    def _linea(self, ip, metodo, ruta, codigo, ua, servidor=None):
        return {"fecha": datetime.now(), "ip": ip, "metodo": metodo,
                "ruta": ruta, "codigo": codigo, "ua": ua,
                "servidor": servidor or random.choice(SERVIDORES)}

    def _sembrar(self):
        # arranca con algo de historia para que no esté vacío
        for _ in range(120):
            ip = random.choice(IP_OK)
            self.eventos.append(self._linea(ip, "GET", random.choice(NORMAL),
                                random.choice([200, 200, 304, 404]), random.choice(UA_OK)))

    def _tick(self):
        nuevos = []
        # tráfico normal
        for _ in range(random.randint(2, 6)):
            nuevos.append(self._linea(random.choice(IP_OK), random.choice(["GET", "GET", "POST"]),
                          random.choice(NORMAL), random.choice([200, 200, 304, 404]), random.choice(UA_OK)))
        # ráfaga de ataque ocasional
        if random.random() < 0.45:
            esc = random.choice(list(ATAQUES))
            ip, rutas, ua, codigos = ATAQUES[esc]
            if not mitigacion.esta_bloqueada(ip):   # si está bloqueada, el firewall la corta
                metodo = "POST" if esc == "fuerza_bruta" else "GET"
                srv = ATK_SERVER.get(esc, random.choice(SERVIDORES))
                for _ in range(random.randint(3, 9)):
                    nuevos.append(self._linea(ip, metodo, random.choice(rutas),
                                  random.choice(codigos), ua, servidor=srv))
        with self.lock:
            self.eventos.extend(nuevos)
            if len(self.eventos) > self.maxlen:
                self.eventos = self.eventos[-self.maxlen:]

    def _loop(self):
        while self.corriendo:
            if self.simular:
                self._tick()
            time.sleep(1.5)

    def modo_demo(self):
        self.simular = True

    def modo_real(self):
        """Apaga el simulador y limpia el tráfico simulado (datos reales solamente)."""
        self.simular = False
        with self.lock:
            self.eventos = []

    def iniciar(self):
        if not self.corriendo:
            self.corriendo = True
            threading.Thread(target=self._loop, daemon=True).start()

    def ingerir(self, texto):
        """Recibe líneas de log de un servidor externo (API) y las agrega al buffer."""
        from datetime import datetime as _dt
        n = 0
        with self.lock:
            for linea in texto.splitlines():
                m = motor.LOG.search(linea)
                if not m:
                    continue
                d = m.groupdict()
                try:
                    f = _dt.strptime(d["fecha"].split()[0], "%d/%b/%Y:%H:%M:%S")
                except Exception:
                    f = _dt.now()
                self.eventos.append({"fecha": f, "ip": d["ip"], "metodo": d["metodo"],
                    "ruta": d["ruta"], "codigo": int(d["codigo"]), "ua": d["ua"],
                    "servidor": d.get("servidor") or "externo"})
                n += 1
            if len(self.eventos) > self.maxlen:
                self.eventos = self.eventos[-self.maxlen:]
        return n

    def simular(self, escenario=None, intensidad=1):
        """Inyecta una oleada sintética de ataque (para demostración en vivo).

        Devuelve el escenario usado, la IP y cuántos eventos se añadieron.
        """
        try:
            intensidad = max(1, min(6, int(intensidad)))
        except Exception:
            intensidad = 1
        if escenario not in ATAQUES:
            escenario = random.choice(list(ATAQUES))
        ip, rutas, ua, codigos = ATAQUES[escenario]
        metodo = "POST" if escenario == "fuerza_bruta" else "GET"
        srv = ATK_SERVER.get(escenario, random.choice(SERVIDORES))
        nuevos = []
        for _ in range(12 * intensidad):
            nuevos.append(self._linea(ip, metodo, random.choice(rutas),
                          random.choice(codigos), ua, servidor=srv))
        with self.lock:
            self.eventos.extend(nuevos)
            if len(self.eventos) > self.maxlen:
                self.eventos = self.eventos[-self.maxlen:]
        return {"escenario": escenario, "ip": ip, "eventos": len(nuevos), "servidor": srv}

    def snapshot(self):
        with self.lock:
            df = pd.DataFrame(list(self.eventos))
        df = motor.detectar(df)
        incidentes = motor.correlacionar(df)
        return gen.empaquetar(df, incidentes)
