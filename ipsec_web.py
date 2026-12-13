# -*- coding: utf-8 -*-
"""
Cyber4 · módulo web IPsec / VPN
===============================
Página integrada en el servidor (/ipsec) donde el usuario escribe las
credenciales de su Mikrotik una sola vez, Cyber4 se conecta solo por SSH,
trae los logs de IPsec, los analiza y muestra las intrusiones — con
explicación MITRE, recomendaciones y reglas de bloqueo para RouterOS.

Seguridad: las credenciales NO se suben al repositorio. Solo se guardan en
este equipo si el usuario marca "recordar", en credenciales_mikrotik.json
(archivo ignorado por .gitignore). La contraseña nunca se devuelve al cliente.

Se activa desde servidor.py con:  ipsec_web.registrar(app)
"""
import os
import json
from flask import request, jsonify, Response

import motor_ipsec
import mikrotik

CRED_FILE = "credenciales_mikrotik.json"
DIR_EJEMPLOS = "logs_ipsec"


# ───────────────────────── credenciales locales ─────────────────────────
def _guardar_cred(d):
    try:
        with open(CRED_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f)
    except Exception:
        pass


def _cargar_cred():
    try:
        with open(CRED_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _borrar_cred():
    try:
        os.remove(CRED_FILE)
    except Exception:
        pass


# ───────────────────────── armado de la respuesta ─────────────────────────
def _mitre_detectado(incidentes):
    codes = []
    for i in incidentes:
        for c in i.get("tecnicas", []):
            if c not in codes:
                codes.append(c)
    return {c: list(motor_ipsec.MITRE_DESC.get(c, (c, ""))) for c in codes}


def _estado(stats):
    if stats.get("criticos"):
        return "CRÍTICO", "#ff5d6c"
    if stats.get("incidentes"):
        return "ATENCIÓN", "#ffb02e"
    return "NORMAL", "#35d08a"


def _respuesta(fuente, contexto, stats, incidentes):
    estado, color = _estado(stats)
    return {
        "fuente": fuente,
        "estado": estado, "estado_color": color,
        "contexto": contexto or {},
        "stats": stats,
        "mitre": _mitre_detectado(incidentes),
        "incidentes": incidentes,
    }


# ───────────────────────── reglas de bloqueo RouterOS ─────────────────────────
def reglas_routeros(ips):
    if not ips:
        return "# Sin IPs que bloquear."
    out = ["# Cyber4 · reglas de bloqueo para RouterOS (Mikrotik)",
           "# Pega esto en la terminal del router. Bloquea a los atacantes IPsec.",
           ""]
    for ip in ips:
        out.append(f'/ip firewall address-list add list=cyber4_block address={ip} '
                   f'comment="Cyber4 IPsec attacker"')
    out.append("")
    out.append('/ip firewall filter add chain=input src-address-list=cyber4_block '
               'action=drop comment="Cyber4: drop IPsec attackers" place-before=0')
    out.append('/ip firewall raw add chain=prerouting src-address-list=cyber4_block '
               'action=drop comment="Cyber4: drop early"')
    return "\n".join(out)


# ───────────────────────── registro de rutas ─────────────────────────
def registrar(app):

    @app.route("/ipsec")
    def ipsec_pagina():
        cred = _cargar_cred()
        return Response(_PAGINA.replace("/*CRED*/", json.dumps({
            "host": cred.get("host", ""), "usuario": cred.get("usuario", ""),
            "puerto": cred.get("puerto", 22), "recordar": bool(cred),
        })), mimetype="text/html")

    @app.route("/api/ipsec/ejemplos")
    def ipsec_ejemplos():
        if not os.path.isdir(DIR_EJEMPLOS):
            return jsonify([])
        return jsonify(sorted(f for f in os.listdir(DIR_EJEMPLOS) if f.endswith(".log")))

    @app.route("/api/ipsec/demo")
    def ipsec_demo():
        f = os.path.basename(request.args.get("f", "06_mixto_realista.log"))
        ruta = os.path.join(DIR_EJEMPLOS, f)
        if not (f.endswith(".log") and os.path.exists(ruta)):
            return jsonify({"error": "Ejemplo no encontrado."}), 404
        texto = open(ruta, encoding="utf-8", errors="ignore").read()
        _ev, stats, inc = motor_ipsec.analizar(texto, servidor=f.replace(".log", ""))
        return jsonify(_respuesta(f"Ejemplo: {f}",
                                  {"identidad": f.replace('.log', ''), "peers_activos": []},
                                  stats, inc))

    @app.route("/api/ipsec/pull", methods=["POST"])
    def ipsec_pull():
        d = request.get_json(force=True, silent=True) or {}
        host = (d.get("host") or "").strip()
        usuario = (d.get("usuario") or "").strip()
        password = d.get("password") or ""
        puerto = d.get("puerto") or 22
        if not host or not usuario:
            return jsonify({"error": "Faltan host y usuario."}), 400
        # recordar (o no) en este equipo — NUNCA en el repo
        if d.get("recordar"):
            _guardar_cred({"host": host, "usuario": usuario, "puerto": puerto,
                           "password": password})
        else:
            _borrar_cred()
        try:
            r = mikrotik.analizar_router(host, usuario, password, puerto)
        except mikrotik.ErrorMikrotik as e:
            return jsonify({"error": str(e)}), 200
        except Exception as e:                               # noqa: BLE001
            return jsonify({"error": f"Error inesperado: {e}"}), 200
        return jsonify(_respuesta(f"Router {r['contexto'].get('identidad') or host}",
                                  r["contexto"], r["stats"], r["incidentes"]))

    @app.route("/api/ipsec/reglas")
    def ipsec_reglas():
        ips = request.args.getlist("ip")
        return Response(reglas_routeros(ips), mimetype="text/plain",
                        headers={"Content-Disposition":
                                 "attachment; filename=cyber4_reglas_mikrotik.txt"})

    @app.route("/api/ipsec/olvidar")
    def ipsec_olvidar():
        _borrar_cred()
        return jsonify({"ok": True})


# ───────────────────────── la página (HTML) ─────────────────────────
_PAGINA = r"""<!doctype html><html lang=es><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Cyber4 · VPN / IPsec</title><style>
:root{--gran:#9E1B32;--teal:#1aa89a;--bg:#0e1420;--card:#161e2e;--line:#243049;
--tx:#e7edf6;--mut:#8ba0bd}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);
font-family:system-ui,Segoe UI,Arial;line-height:1.5}
header{background:linear-gradient(90deg,#0b1320,#15243a);border-bottom:1px solid var(--line);
padding:14px 22px;display:flex;align-items:center;gap:12px}
.logo{width:34px;height:34px;border-radius:9px;background:var(--gran);display:flex;
align-items:center;justify-content:center;font-weight:800;color:#fff}
header b{font-size:18px}header .sub{color:var(--mut);font-size:13px}
a.volver{margin-left:auto;color:var(--teal);text-decoration:none;font-size:14px}
.wrap{max-width:1000px;margin:22px auto;padding:0 18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;
padding:18px 20px;margin-bottom:18px}
h2{margin:0 0 4px;font-size:16px}.hint{color:var(--mut);font-size:13px;margin:0 0 14px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:620px){.grid{grid-template-columns:1fr}}
label{display:block;font-size:12.5px;color:var(--mut);margin:0 0 4px}
input{width:100%;background:#0c1322;border:1px solid var(--line);border-radius:9px;
padding:10px 12px;color:var(--tx);font-size:14px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:14px}
button{background:var(--gran);color:#fff;border:0;border-radius:9px;padding:11px 18px;
font-size:14px;font-weight:600;cursor:pointer}button.sec{background:#223052}
button:disabled{opacity:.5;cursor:default}
select{background:#0c1322;border:1px solid var(--line);border-radius:9px;color:var(--tx);
padding:10px 12px;font-size:14px}
.chk{display:flex;align-items:center;gap:7px;color:var(--mut);font-size:13px}
.chk input{width:auto}
.kpis{display:flex;gap:10px;flex-wrap:wrap;margin:6px 0 2px}
.kpi{background:#0c1322;border:1px solid var(--line);border-radius:11px;padding:10px 16px;
text-align:center;min-width:92px}.kpi b{display:block;font-size:22px}.kpi span{font-size:11.5px;color:var(--mut)}
.estado{display:inline-block;padding:5px 14px;border-radius:16px;font-weight:800;color:#0b1320;font-size:13px}
.inc{border:1px solid var(--line);border-left-width:5px;border-radius:10px;padding:12px 15px;margin:10px 0;background:#121a28}
.inc h3{margin:0;font-size:15px;display:flex;justify-content:space-between;align-items:center;cursor:pointer}
.pill{font-size:11px;padding:3px 10px;border-radius:12px;font-weight:700}
.meta{color:var(--mut);font-size:12.5px;margin:6px 0}
.det{display:none;margin-top:10px;border-top:1px dashed var(--line);padding-top:10px}
.det.open{display:block}
.mitre{background:#0c1322;border-radius:8px;padding:8px 11px;margin:6px 0;font-size:13px}
.mitre b{color:var(--teal)}
ul{margin:6px 0 2px 18px}li{margin:3px 0;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}
td,th{text-align:left;padding:5px 7px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut)}
.msg{color:var(--mut);font-size:13px}.err{color:#ff8a95}
.tag{font-size:11px;color:var(--mut);background:#0c1322;border:1px solid var(--line);
border-radius:7px;padding:2px 8px;margin-right:5px;display:inline-block}
code{background:#0c1322;padding:1px 6px;border-radius:5px;font-size:12.5px}
</style></head><body>
<header>
  <div class=logo>C4</div>
  <div><b>Cyber4 · VPN / IPsec</b><div class=sub>Análisis de intrusiones sobre tus túneles IPsec (Mikrotik)</div></div>
  <a class=volver href="/">← Volver al dashboard web</a>
</header>
<div class=wrap>

  <div class=card>
    <h2>Conectar a tu Mikrotik</h2>
    <p class=hint>Escribe las credenciales de tu router. Cyber4 se conecta por SSH, trae los
      logs de IPsec y los analiza. Nada se guarda en el repositorio; solo en este equipo si marcas "recordar".</p>
    <div class=grid>
      <div><label>Host / IP del router</label><input id=host placeholder="192.168.88.1"></div>
      <div><label>Puerto SSH</label><input id=puerto placeholder="22" value="22"></div>
      <div><label>Usuario</label><input id=usuario placeholder="admin" autocomplete=off></div>
      <div><label>Contraseña</label><input id=password type=password autocomplete=off></div>
    </div>
    <div class=row>
      <button id=btnGo onclick="conectar()">🔌 Conectar y analizar</button>
      <label class=chk><input type=checkbox id=recordar> Recordar en este equipo</label>
      <span style="margin-left:auto"></span>
      <select id=ejemplo></select>
      <button class=sec onclick="demo()">▶ Probar con ejemplo</button>
    </div>
    <p id=msg class=msg style="margin-top:12px"></p>
  </div>

  <div id=resultado></div>
</div>

<script>
const CRED = /*CRED*/;
(function(){ if(CRED.host)q('#host').value=CRED.host;
  if(CRED.usuario)q('#usuario').value=CRED.usuario;
  if(CRED.puerto)q('#puerto').value=CRED.puerto;
  if(CRED.recordar)q('#recordar').checked=true; })();
function q(s){return document.querySelector(s)}
function esc(s){return (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
const SEVCOL={'Crítica':'#ff5d6c','Alta':'#ffb02e','Media':'#4da3ff','Baja':'#8c9bb8'};

fetch('/api/ipsec/ejemplos').then(r=>r.json()).then(list=>{
  const s=q('#ejemplo'); s.innerHTML=list.map(f=>`<option value="${f}">${f.replace('.log','')}</option>`).join('');
});

function setMsg(t,err){q('#msg').innerHTML=t; q('#msg').className=err?'err':'msg';}

async function conectar(){
  const host=q('#host').value.trim(), usuario=q('#usuario').value.trim();
  if(!host||!usuario){setMsg('Faltan host y usuario.',true);return;}
  q('#btnGo').disabled=true; setMsg('Conectando por SSH y trayendo los logs de IPsec…');
  try{
    const r=await fetch('/api/ipsec/pull',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({host,usuario,password:q('#password').value,
        puerto:q('#puerto').value||22,recordar:q('#recordar').checked})});
    const d=await r.json(); pintar(d);
  }catch(e){setMsg('Error de red: '+e,true);}
  q('#btnGo').disabled=false;
}
async function demo(){
  setMsg('Analizando log de ejemplo…');
  const f=q('#ejemplo').value;
  const r=await fetch('/api/ipsec/demo?f='+encodeURIComponent(f));
  pintar(await r.json());
}
function pintar(d){
  if(d.error){setMsg('⚠ '+esc(d.error),true); q('#resultado').innerHTML=''; return;}
  setMsg('Fuente: '+esc(d.fuente));
  const s=d.stats, ctx=d.contexto||{};
  const ips=d.incidentes.map(i=>i.ip);
  let mitre='';
  for(const [c,v] of Object.entries(d.mitre||{}))
    mitre+=`<div class=mitre><b>${esc(c)}</b> — ${esc(v[0])}<br><span class=msg>${esc(v[1])}</span></div>`;
  let incs=d.incidentes.map((i,idx)=>{
    const col=SEVCOL[i.severidad]||'#888';
    const recs=(i.recomendacion||[]).map(x=>`<li>${esc(x)}</li>`).join('');
    const evid=(i.evidencia||[]).slice(0,12).map(e=>`<tr><td>${esc(e.tiempo)}</td>
      <td><span class=tag>${esc(e.categoria)}</span></td><td class=msg>${esc(e.mensaje)}</td></tr>`).join('');
    const tecs=(i.tecnicas||[]).map(c=>`<span class=tag>${esc(c)}</span>`).join('');
    return `<div class=inc style="border-left-color:${col}">
      <h3 onclick="document.getElementById('det${idx}').classList.toggle('open')">
        <span>🖧 ${esc(i.ip)} ${tecs}</span>
        <span class=pill style="background:${col}22;color:${col};border:1px solid ${col}">${esc(i.severidad)}</span></h3>
      <div class=meta>${i.eventos} eventos · ${esc(i.tipos.join(', '))} · MITRE ${esc(i.mitre)} · confianza ${esc(i.confianza)} · puertos ${esc((i.puertos||[]).join(', ')||'—')}</div>
      <div class=det id=det${idx}>
        <b style="color:${col}">Recomendaciones de mitigación</b><ul>${recs}</ul>
        <b style="color:${col}">Evidencia (muestras)</b>
        <table><tr><th>Hora</th><th>Tipo</th><th>Mensaje del log</th></tr>${evid}</table>
      </div></div>`;
  }).join('');
  if(!d.incidentes.length) incs='<div class=card><b style="color:#35d08a">✓ Sin incidentes.</b> No se detectaron intrusiones IPsec en estos logs.</div>';
  const reglas = ips.length? `<div class=row><button class=sec onclick="location.href='/api/ipsec/reglas?${ips.map(ip=>'ip='+encodeURIComponent(ip)).join('&')}'">⬇ Descargar reglas de bloqueo (RouterOS)</button></div>`:'';
  q('#resultado').innerHTML=`
    <div class=card>
      <h2>Resultado — <span class=estado style="background:${d.estado_color}">${esc(d.estado)}</span></h2>
      <p class=hint>Router: <b>${esc(ctx.identidad||'—')}</b> · peers activos: ${(ctx.peers_activos||[]).length}</p>
      <div class=kpis>
        <div class=kpi><b>${s.procesados}</b><span>Eventos IPsec</span></div>
        <div class=kpi><b>${s.eventos_ataque}</b><span>Eventos de ataque</span></div>
        <div class=kpi><b>${s.incidentes}</b><span>Incidentes</span></div>
        <div class=kpi><b style="color:#ff5d6c">${s.criticos}</b><span>Críticos</span></div>
      </div>
      ${reglas}
    </div>
    ${mitre?`<div class=card><h2>Técnicas MITRE ATT&CK detectadas</h2>${mitre}</div>`:''}
    ${incs}`;
}
</script>
</body></html>"""
