# -*- coding: utf-8 -*-
"""
Cyber4 · servidor local con monitoreo en vivo
==============================================
Un comando levanta el dashboard SOC y lo abre solo en el navegador.

Por defecto arranca en MODO VIVO: un motor de tráfico sintético alimenta el
panel en tiempo real (eventos, incidentes y alertas en directo), como si
estuviera monitoreando un servidor web. También puedes subir tu propio log
para analizarlo de forma estática.

Uso:  python3 servidor.py        ->  abre http://127.0.0.1:8000
"""
import os, sys, json, threading, webbrowser
from flask import Flask, request, redirect, send_file, Response, jsonify
import generar_dashboard as gen
import mitigacion, alertas, reporte, motor
import pandas as pd
from motor_vivo import MotorVivo
import ipsec_web   # módulo VPN / IPsec (Mikrotik)
import panel       # app unificada (SOC)
import nube        # persistencia de incidentes (Supabase o local)

app = Flask(__name__)
ESTADO = {"modo": "vivo", "log": None}
PUERTO = int(os.environ.get("CYBER4_PORT", "8000"))
VIVO = MotorVivo()

ipsec_web.registrar(app)   # añade /ipsec y /api/ipsec/*
panel.registrar(app, VIVO) # añade / (app unificada), /world.json y /api/panel


def _revisar_alertas(data):
    """Dispara una alerta por cada incidente crítico nuevo (deduplicado)."""
    import webhook
    estados = []
    for i in data.get("incidentes", []):
        if i.get("sev") == "Crítica":
            inc = {"ip": i["ip"], "severidad": i["sev"], "eventos": i["ev"],
                   "tipos": i["tipos"], "mitre": i["mitre"]}
            estados.append(alertas.enviar_alerta(inc))
            if webhook.configurado():
                webhook.enviar(inc)
    return estados


def _ejemplos():
    d = "logs_ejemplo"
    if not os.path.isdir(d):
        return []
    return sorted(f for f in os.listdir(d) if f.endswith(".log"))


def _etiqueta_ejemplo(f):
    import re
    s = re.sub(r"^\d+_", "", f[:-4]).replace("_", " ")
    return s[:1].upper() + s[1:]


def inyectar(data, live):
    vivo_on = "on" if ESTADO["modo"] == "vivo" else ""
    arch_on = "on" if ESTADO["modo"] == "archivo" else ""
    actual = os.path.basename(ESTADO["log"]) if ESTADO["log"] else ""
    etiqueta = f"📂 {actual}" if (arch_on and not actual.startswith("_")) else "📂 Subir log"
    opts = '<option value="">Logs de ejemplo…</option>' + "".join(
        f'<option value="{f}" {"selected" if f==actual else ""}>{_etiqueta_ejemplo(f)}</option>'
        for f in _ejemplos())
    upload = f"""
      <div class="seg">
        <a class="segbtn {vivo_on}" href="/vivo">● En vivo</a>
        <form method="post" action="/upload" enctype="multipart/form-data" style="margin:0">
          <label class="segbtn {arch_on}" style="cursor:pointer">{etiqueta}
            <input type="file" name="log" accept=".log,.txt" style="display:none" onchange="this.form.submit()"></label>
        </form>
      </div>
      <select class="segsel" onchange="if(this.value)location.href='/ejemplo?f='+encodeURIComponent(this.value)">{opts}</select>
      <a class="segbtn" href="/ipsec" title="Análisis de intrusiones IPsec/VPN (Mikrotik)" style="margin-left:8px">🔐 VPN / IPsec</a>"""
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    html = gen.PLANTILLA.replace("/*DATA*/", payload)
    html = html.replace("<!--UPLOAD-->", upload).replace("/*LIVE*/", "true" if live else "false")
    return html


@app.route("/clasico")
def index():
    """Dashboard web clásico (el original). La portada ahora es la app unificada."""
    if ESTADO["modo"] == "vivo":
        return Response(inyectar(VIVO.snapshot(), True), mimetype="text/html")
    return Response(inyectar(gen.recolectar(ESTADO["log"]), False), mimetype="text/html")


@app.route("/api/live")
def api_live():
    data = VIVO.snapshot()
    data["alertas"] = _revisar_alertas(data)   # correo ante incidentes críticos
    return jsonify(data)


@app.route("/api/bloquear")
def api_bloquear():
    """Mitigación inmediata: bloquea una IP (el motor deja de recibir su tráfico)."""
    ip = request.args.get("ip", "")
    if ip:
        mitigacion.bloquear(ip)
    return jsonify({"bloqueadas": sorted(mitigacion.BLOQUEADAS)})


@app.route("/api/desbloquear")
def api_desbloquear():
    ip = request.args.get("ip", "")
    if ip:
        mitigacion.desbloquear(ip)
    return jsonify({"bloqueadas": sorted(mitigacion.BLOQUEADAS)})


@app.route("/api/reglas")
def api_reglas():
    """Devuelve las reglas de bloqueo (iptables/nginx/htaccess/fail2ban)."""
    ips = request.args.getlist("ip") or sorted(mitigacion.BLOQUEADAS)
    return jsonify(mitigacion.reglas_para(ips))


@app.route("/descargar/reglas")
def descargar_reglas():
    ips = request.args.getlist("ip") or sorted(mitigacion.BLOQUEADAS)
    return Response(mitigacion.texto_reglas(ips), mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=cyber4_reglas_bloqueo.txt"})


@app.route("/descargar/informe")
def descargar_informe():
    if ESTADO["modo"] == "archivo" and ESTADO["log"]:
        reporte.generar(ESTADO["log"], salida="informe_cyber4.html")
    else:
        df = motor.detectar(pd.DataFrame(list(VIVO.eventos)))
        reporte.generar(salida="informe_cyber4.html", df=df)
    return send_file("informe_cyber4.html", as_attachment=True,
                     download_name="informe_cyber4.html")


@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """Los servidores envían aquí sus líneas de log (texto plano o campo 'log')."""
    texto = request.get_data(as_text=True) or ""
    if request.form.get("log"):
        texto = request.form["log"]
    n = VIVO.ingerir(texto)
    return jsonify({"recibidas": n})


@app.route("/api/test-alerta")
def api_test_alerta():
    """Envía una alerta de prueba para verificar la configuración de correo."""
    estado = alertas.enviar_alerta({"ip": "203.0.113.200", "severidad": "Crítica",
        "eventos": 40, "tipos": ["Prueba de alerta"], "mitre": "T1110"})
    return jsonify(estado)


@app.route("/api/config")
def api_config():
    import config as cfg
    import webhook
    return jsonify({
        "alert_to": cfg.ALERT_TO,
        "smtp_ok": alertas._configurado(),
        "umbrales": motor.UMBRALES,
        "servidores": list(getattr(__import__("motor_vivo"), "SERVIDORES", [])),
        "webhook_ok": webhook.configurado(),
    })


@app.route("/api/config", methods=["POST"])
def api_config_set():
    import webhook
    d = request.get_json(force=True, silent=True) or {}
    for k, v in (d.get("umbrales") or {}).items():
        if k in motor.UMBRALES:
            try:
                motor.UMBRALES[k] = int(v)
            except Exception:
                pass
    if "webhook_url" in d:
        webhook.set_url(d.get("webhook_url") or "")
    return jsonify({"ok": True, "umbrales": motor.UMBRALES, "webhook_ok": webhook.configurado()})


@app.route("/api/simular")
def api_simular():
    """Inyecta una oleada de ataque sintética para demostración en vivo."""
    esc = request.args.get("escenario") or None
    inten = request.args.get("intensidad", 2)
    res = VIVO.simular(esc, inten)
    return jsonify({"ok": True, **res})


@app.route("/api/ipsec/syslog/iniciar", methods=["POST"])
def api_syslog_iniciar():
    import colectores
    d = request.get_json(force=True, silent=True) or {}
    try:
        res = colectores.SYSLOG.iniciar(int(d.get("puerto", 5514)))
        return jsonify({"ok": True, **res})
    except Exception as e:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(e)[:160]})


@app.route("/api/ipsec/syslog/detener", methods=["POST"])
def api_syslog_detener():
    import colectores
    return jsonify({"ok": True, **colectores.SYSLOG.detener()})


@app.route("/api/ipsec/syslog/demo", methods=["POST"])
def api_syslog_demo():
    import colectores
    from datetime import datetime
    h = datetime.now().strftime("%H:%M:%S")
    muestras = [
        f'date=2026-12-13 time={h} devname="FGT-OFI" type="event" subtype="vpn" level="error" logdesc="IPsec phase 1 error" msg="no SA proposal chosen" action="negotiate" remip=203.0.113.9 status="failure"',
        f'date=2026-12-13 time={h} devname="FGT-OFI" type="event" subtype="vpn" level="error" msg="invalid payload malformed" action="negotiate" remip=45.141.84.12 status="failure"',
        f'<38>Dec 13 {h} ARUBA-CX-1 sshd: Failed password for admin from 203.0.113.9 port 50001',
        f'<38>Dec 13 {h} esxi01 sshd[1201]: Failed password for root from 45.141.84.12',
        f'<28>Dec 13 {h} MK-SIE ipsec,error phase1 negotiation failed 193.142.58.21[500]',
        f'1,2026/12/13 {h},001801,THREAT,vulnerability,10,,,,45.141.84.12,10.0.0.5,,deny,brute-force attempt',
        f'<38>Dec 13 {h} WIN-DC01 Microsoft-Windows-Security-Auditing: EventID=4625 An account failed to log on. Source Network Address: 193.142.58.21',
    ] * 3
    n = colectores.SYSLOG.inyectar(muestras)
    return jsonify({"ok": True, "inyectadas": n})


def _lineas_escenario_fgt():
    """Genera las líneas de una campaña de ataque realista (formato de log
    auténtico) contra el FortiGate: 5 técnicas MITRE + multivendor."""
    from datetime import datetime, timedelta
    base = datetime.now()
    def t(seg):
        return (base + timedelta(seconds=seg)).strftime("%H:%M:%S")
    fecha = base.strftime("%Y-%m-%d")
    A, B, C = "193.142.58.21", "45.141.84.12", "203.0.113.9"   # atacantes
    L = []
    def fgt(seg, **kv):
        campos = " ".join(f'{k}="{v}"' for k, v in kv.items())
        L.append(f'date={fecha} time={t(seg)} devname="FGT-OFI" devid="FG100ETK19023368" {campos}')
    # 1) Reconocimiento / escaneo de puertos VPN  (T1046)
    for i, p in enumerate((500, 4500, 4443, 10443, 443)):
        fgt(i, type="utm", subtype="anomaly", level="warning", logdesc="Anomaly detected",
            attack="tcp_port_scan", action="detected", srcip=A, dstport=p,
            msg=f"port scan on {p}/tcp from {A}")
    # 2) Fuerza bruta de login de admin  (T1110)
    for i in range(12):
        fgt(6 + i, logid="0100032002", type="event", subtype="system", level="alert",
            logdesc="Admin login failed", action="login", status="failed", user="admin",
            srcip=A, method="https", msg=f"Administrator admin login failed from {A}")
    # 3) Exploit: payload IKE malformado  (T1190)
    for i in range(3):
        fgt(20 + i, type="event", subtype="vpn", level="error", logdesc="IPsec phase1 error",
            action="negotiate", status="failure", remip=A,
            msg="invalid payload malformed, possible exploit attempt")
    # 4) Peer IPsec no autorizado  (T1133)
    for i in range(4):
        fgt(24 + i, type="event", subtype="vpn", level="error", logdesc="IPsec negotiate error",
            action="negotiate", status="failure", remip=B,
            msg="unknown gateway, invalid peer tried to connect")
    # 5) Denegación de servicio: negociación IKE fallida en ráfaga  (T1499)
    for i in range(8):
        fgt(28 + i, type="event", subtype="vpn", level="error", logdesc="IPsec phase1 error",
            action="negotiate", status="failure", remip=C,
            msg="no SA proposal chosen, repeated negotiation flood")
    # Multivendor: el mismo atacante visto por otros equipos (demuestra correlación)
    L.append(f'<28>Dec 17 {t(10)} MK-SIE ipsec,error phase1 negotiation failed {A}[500]')
    L.append(f'<38>Dec 17 {t(12)} SW-ARUBA-CX sshd: Failed password for admin from {A} port 50022')
    L.append(f'1,{fecha}/{t(14)},001801,THREAT,vulnerability,10,,,,{A},10.0.0.5,,deny,brute-force attempt')
    return L, [A, B, C]


@app.route("/api/ipsec/syslog/escenario", methods=["POST"])
def api_syslog_escenario():
    """Inyecta la campaña de ataque IPsec por el motor de detección real."""
    import colectores
    L, ips = _lineas_escenario_fgt()
    n = colectores.SYSLOG.inyectar(L)
    return jsonify({"ok": True, "inyectadas": n, "ips": ips})


@app.route("/api/demo_total", methods=["POST", "GET"])
def api_demo_total():
    """UN clic que LLENA TODO para presentar: pone el dashboard en modo DEMO,
    lanza TODOS los escenarios de ataque en el motor principal (Resumen, Mapa,
    Tráfico web, Triaje, Campaña, MITRE) e inyecta la campaña IPsec. Todo pasa
    por los motores de detección reales."""
    import colectores, motor_vivo
    # 1) modo DEMO para que el dashboard principal muestre los datos
    try:
        VIVO.modo_demo()
    except Exception:
        VIVO.sim_on = True
    # 2) lanzar TODOS los escenarios de ataque (llena el panel principal)
    escenarios = []
    for esc in motor_vivo.ATAQUES:
        try:
            escenarios.append(VIVO.simular(esc, 4))
        except Exception:
            pass
    main_ev = sum(e.get("eventos", 0) for e in escenarios)
    # 3) inyectar la campaña IPsec (llena la página VPN/IPsec)
    L, ips = _lineas_escenario_fgt()
    ipsec_n = colectores.SYSLOG.inyectar(L)
    # 4) guardar un snapshot en el historial (llena Historial)
    try:
        inc = VIVO.snapshot().get("incidentes", [])
        nube.guardar_incidentes(inc, fuente="demo")
    except Exception:
        pass
    return jsonify({"ok": True, "modo": "demo",
                    "eventos_panel": main_ev, "escenarios": len(escenarios),
                    "ipsec_inyectadas": ipsec_n, "ips": ips})


@app.route("/api/atacar_real", methods=["POST"])
def api_atacar_real():
    """Lanza un ataque REAL contra el FortiGate propio desde esta misma máquina
    (Cyber4 corre en tu Mac, que SÍ alcanza el FGT). Autorizado: equipo propio.
    Ejecuta fuerza bruta de login + escaneo de puertos en segundo plano."""
    import threading, socket, ssl, urllib.request, urllib.parse, random
    d = request.get_json(force=True, silent=True) or {}
    host = (d.get("host") or "192.168.15.1").strip()
    puerto = int(d.get("puerto", 4443))
    usuario = (d.get("usuario") or "admin").strip()
    gateway = (d.get("gateway") or "").strip()   # SSL-VPN público, p.ej. 186.96.185.79:7200
    vpn_user = (d.get("vpn_user") or "p.suazo").strip()

    def _post(url, datos):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            req = urllib.request.Request(url, data=urllib.parse.urlencode(datos).encode(),
                                         headers={"User-Agent": "Mozilla/5.0 Cyber4-Lab",
                                                  "Content-Type": "application/x-www-form-urlencoded"})
            urllib.request.urlopen(req, timeout=5, context=ctx).read()
        except Exception:
            pass

    def _correr():
        # 1) fuerza bruta de login de ADMIN (evento de sistema)
        for i in range(8):
            _post(f"https://{host}:{puerto}/logincheck",
                  {"username": usuario, "secretkey": f"ClaveMala_{random.randint(1000,9999)}_{i}"})
        # 2) fuerza bruta de SSL-VPN en el GATEWAY PÚBLICO (evento de usuario que el
        #    FGT SÍ reenvía). Golpeamos el portal SSL-VPN con el usuario real y
        #    contraseñas malas → "SSL VPN login fail".
        destinos = []
        if gateway:
            destinos.append(gateway if ":" in gateway else f"{gateway}:443")
        for pv in (443, 10443, puerto):
            destinos.append(f"{host}:{pv}")
        for dst in destinos:
            for i in range(8):
                _post(f"https://{dst}/remote/logincheck",
                      {"ajax": "1", "username": vpn_user,
                       "credential": f"MalaClave_{random.randint(1000,9999)}", "realm": ""})
        # 3) escaneo de puertos (reconocimiento)
        for p in (22, 23, 80, 443, 4443, 500, 4500, 8080, 8443, 10443):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect((host, p))
                s.close()
            except Exception:
                pass

    threading.Thread(target=_correr, daemon=True).start()
    return jsonify({"ok": True, "host": host, "puerto": puerto,
                    "mensaje": "Ataque real lanzado contra tu FortiGate: fuerza bruta de admin + "
                               "fuerza bruta de SSL-VPN (evento de usuario) + escaneo de puertos. "
                               "Los intentos de SSL-VPN deberían reenviarse por syslog y detectarse."})


@app.route("/api/ipsec/syslog/limpiar", methods=["POST"])
def api_syslog_limpiar():
    import colectores
    return jsonify(colectores.SYSLOG.limpiar())


@app.route("/api/ipsec/syslog/estado")
def api_syslog_estado():
    import colectores, ipsec_web
    vendor = request.args.get("vendor", "auto")
    st = colectores.SYSLOG.estado()
    vendores = {}
    if colectores.SYSLOG.lineas():
        r = colectores.SYSLOG.analizar(vendor=vendor)
        vendores = r["contexto"].get("vendores", {})
        resp = ipsec_web._respuesta(
            "syslog · " + (r["contexto"].get("vendor") or "auto"),
            r["contexto"], r["stats"], r["incidentes"], r["eventos"], r["lineas"])
    else:
        resp = None
    return jsonify({"receptor": st, "analisis": resp, "vendores": vendores})


@app.route("/api/ipsec/api/estado", methods=["POST"])
def api_ros_estado():
    import colectores, ipsec_web
    d = request.get_json(force=True, silent=True) or {}
    try:
        info = colectores.api_estado(d["host"], d["usuario"], d["password"],
                                     int(d.get("puerto", 443)),
                                     bool(d.get("tls", True)))
    except Exception as e:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(e)[:180]})
    import motor_ipsec
    ev, stats, inc = motor_ipsec.analizar(info["lineas"], servidor=info["identidad"])
    resp = ipsec_web._respuesta("RouterOS REST API", {"identidad": info["identidad"],
            "peers_activos": []}, stats, inc, ev, info["lineas"])
    resp["ok"] = True
    resp["n_peers_api"] = len(info.get("peers", []))
    return jsonify(resp)


@app.route("/api/ipsec/fortigate/monitor", methods=["POST"])
def api_fgt_monitor():
    import colectores, ipsec_web, vendors
    d = request.get_json(force=True, silent=True) or {}
    try:
        lineas, ctx = colectores.fortigate_monitor(
            d["host"], d["token"], int(d.get("puerto", 443)))
    except Exception as e:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(e)[:200]})
    ev, stats, inc, _v = vendors.analizar(lineas, servidor=ctx["identidad"],
                                          vendor="fortigate")
    resp = ipsec_web._respuesta("FortiGate API (" + d["host"] + ")", ctx,
                                stats, inc, ev, lineas)
    resp["ok"] = True
    resp["tuneles"] = ctx.get("tuneles", [])
    resp["tuneles_error"] = ctx.get("tuneles_error")
    resp["fuentes_log"] = ctx.get("fuentes_log")
    resp["n_lineas"] = ctx.get("n_lineas", 0)
    return jsonify(resp)


@app.route("/api/ipsec/api/bloquear", methods=["POST"])
def api_ros_bloquear():
    import colectores
    d = request.get_json(force=True, silent=True) or {}
    try:
        res = colectores.api_bloquear(d["host"], d["usuario"], d["password"],
                                      d["ip"], puerto=int(d.get("puerto", 443)),
                                      tls=bool(d.get("tls", True)))
        return jsonify({"ok": True, **res})
    except Exception as e:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(e)[:180]})


@app.route("/api/ipsec/snmp", methods=["POST"])
def api_snmp():
    import colectores
    d = request.get_json(force=True, silent=True) or {}
    res = colectores.snmp_salud(d.get("host"), d.get("usuario"),
                                d.get("auth_pass"), d.get("priv_pass"),
                                int(d.get("puerto", 161)))
    return jsonify(res)


@app.route("/api/responder/catalogo")
def api_responder_catalogo():
    import respuesta
    ip = request.args.get("ip", "")
    return jsonify({"ip": ip, "vendores": respuesta.catalogo(ip)})


@app.route("/api/responder/bloquear", methods=["POST"])
def api_responder_bloquear():
    import respuesta
    d = request.get_json(force=True, silent=True) or {}
    res = respuesta.bloquear_api(d.get("vendor"), d.get("ip"), d.get("host", ""),
                                 d.get("usuario", ""), d.get("password", ""),
                                 d.get("token", ""), int(d.get("puerto", 443)))
    return jsonify(res)


@app.route("/api/webhook/test")
def api_webhook_test():
    import webhook
    estado = webhook.enviar({"ip": "203.0.113.200", "pais": "Prueba", "severidad": "Crítica",
        "eventos": 40, "tipos": ["Prueba de webhook"], "mitre": "T1110"}, forzar=True)
    return jsonify(estado)


@app.route("/informe")
def informe_inline():
    import tempfile
    df = motor.detectar(pd.DataFrame(list(VIVO.eventos)))
    salida = os.path.join(tempfile.gettempdir(), "informe_cyber4.html")
    reporte.generar(salida=salida, df=df)
    html = open(salida, encoding="utf-8").read()
    volver = ('<style>@media print{.c4volver{display:none!important}}</style>'
              '<div class=c4volver style="position:fixed;top:12px;left:12px;z-index:99999">'
              '<a href="/app" style="background:#14202e;color:#fff;text-decoration:none;'
              'padding:9px 16px;border-radius:9px;font:600 13px system-ui,sans-serif;'
              'box-shadow:0 6px 20px -8px #000">← Volver al panel</a></div>')
    if "<body>" in html:
        html = html.replace("<body>", "<body>" + volver, 1)
    else:
        html = volver + html
    if request.args.get("print"):
        html = html.replace("</body>",
            "<script>window.onload=function(){setTimeout(function(){window.print()},500)}</script></body>")
    return Response(html, mimetype="text/html")


@app.route("/api/guardar")
def api_guardar():
    """Guarda los incidentes actuales en el historial (Supabase o local)."""
    inc = VIVO.snapshot().get("incidentes", [])
    return jsonify(nube.guardar_incidentes(inc, fuente="web"))


@app.route("/api/historial")
def api_historial():
    return jsonify({"destino": nube.destino(), "items": nube.historial(50)})


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("log")
    if f and f.filename:
        os.makedirs("datos", exist_ok=True)
        ruta = os.path.join("datos", "_subido.log")
        f.save(ruta)
        ESTADO["modo"] = "archivo"
        ESTADO["log"] = ruta
    return redirect("/")


@app.route("/vivo")
def vivo():
    ESTADO["modo"] = "vivo"
    return redirect("/")


@app.route("/ejemplo")
def ejemplo():
    """Carga un log de ejemplo del portal con un clic."""
    f = os.path.basename(request.args.get("f", ""))
    ruta = os.path.join("logs_ejemplo", f)
    if f.endswith(".log") and os.path.exists(ruta):
        ESTADO["modo"] = "archivo"
        ESTADO["log"] = ruta
    return redirect("/")


def recurso(nombre):
    """Resuelve un archivo de datos tanto en desarrollo como empaquetado (PyInstaller)."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, nombre)


@app.route("/echarts.min.js")
def echarts():
    return send_file(recurso("echarts.min.js"))


def abrir():
    webbrowser.open(f"http://127.0.0.1:{PUERTO}")


def main():
    if not os.path.exists("datos/access_demo.log"):
        print("Generando dataset de ejemplo...")
        os.system("python3 generar_dataset.py")
    if not os.path.isdir("logs_ipsec"):
        print("Generando logs IPsec de ejemplo...")
        os.system("python3 generar_ejemplos_ipsec.py")
    VIVO.iniciar()
    print("=" * 54)
    print(" 🛡️  Cyber4 · SOC en vivo")
    print(f" App   http://127.0.0.1:{PUERTO}         (app unificada: mapa, web, VPN…)")
    print(f" VPN   http://127.0.0.1:{PUERTO}/ipsec   (análisis IPsec/Mikrotik)")
    print(" Monitoreo en tiempo real activo · Ctrl+C para detener")
    print("=" * 54)
    threading.Timer(1.2, abrir).start()
    app.run(port=PUERTO, debug=False, threaded=True)


if __name__ == "__main__":
    main()
