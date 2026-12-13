# -*- coding: utf-8 -*-
"""
Cyber4 · app unificada (SOC) — consola de operaciones
=====================================================
Una sola aplicación, estilo producto SIEM comercial: barra lateral, datos
densos y en movimiento (contadores animados, flujo de eventos en vivo,
sparklines, consola animada, mapa mundial de amenazas), con tema grafito
profesional y modo claro.

Secciones: Resumen · Mapa de amenazas · Tráfico web · VPN/IPsec · Pipeline ·
Consola en vivo · MITRE.  Consume /api/panel.  Se activa con panel.registrar(app, VIVO).
"""
from flask import request, jsonify, Response, send_file
import geoip


def registrar(app, vivo):

    @app.route("/")
    def panel_home():
        theme = request.args.get("theme", "")
        html = _PAGINA
        if theme in ("light", "dark"):
            html = html.replace("<html lang=es>", f"<html lang=es data-theme={theme}>")
        return Response(html, mimetype="text/html")

    @app.route("/world.json")
    def world_json():
        return send_file("world.json")

    @app.route("/api/panel")
    def api_panel():
        data = vivo.snapshot()
        geo = geoip.puntos_de_incidentes(data.get("incidentes", []))
        return jsonify({"web": data, "geo": geo, "sede": geoip.SEDE})


_PAGINA = r"""<!doctype html><html lang=es><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Cyber4 · SOC</title>
<script src="/echarts.min.js"></script>
<style>
:root{--bg:#090d14;--bg2:#0c1019;--card:#111826;--card2:#0e1420;--elev:#141d2e;
--line:#1c2638;--line2:#2a3750;--ink:#e9eff9;--ink2:#c3cedf;--mut:#8493ab;
--acc:#5b8cff;--acc2:#37e0d6;--red:#ff4d5e;--amb:#ffab38;--blue:#39a7ff;--grn:#2ddf9b;--vio:#a78bfa;
--glow:0 0 0 1px rgba(91,140,255,.0),0 8px 30px -12px rgba(0,0,0,.6);
--accGrad:linear-gradient(135deg,#5b8cff,#37e0d6)}
:root[data-theme=light]{--bg:#f4f6fb;--bg2:#ffffff;--card:#ffffff;--card2:#f7f9fd;--elev:#ffffff;
--line:#e6eaf2;--line2:#d4dae6;--ink:#0d1420;--ink2:#2e3a4d;--mut:#64718a;
--acc:#3a6df0;--acc2:#0fb6c2;--red:#e23b50;--amb:#c77d12;--blue:#2f7fe0;--grn:#0ea06b}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter',system-ui,'Segoe UI',Arial;color:var(--ink);min-height:100vh;display:flex;
background:var(--bg);-webkit-font-smoothing:antialiased;transition:background .25s}
::-webkit-scrollbar{width:9px;height:9px}::-webkit-scrollbar-thumb{background:var(--line2);border-radius:6px}
/* rail */
.rail{width:70px;background:var(--bg2);border-right:1px solid var(--line);display:flex;flex-direction:column;
align-items:center;padding:14px 0;gap:3px;position:sticky;top:0;height:100vh;z-index:20}
.brand{width:40px;height:40px;margin-bottom:16px;cursor:pointer;color:var(--acc)}
.brand .sweep{transform-origin:24px 24px;animation:radar 2.6s linear infinite}
@keyframes radar{to{transform:rotate(360deg)}}
.ico{width:46px;height:44px;border-radius:12px;display:grid;place-items:center;color:var(--mut);font-size:18px;
cursor:pointer;transition:.16s;position:relative}
.ico:hover{background:var(--card);color:var(--ink)}
.ico.on{color:var(--acc)}.ico.on::before{content:"";position:absolute;left:-14px;top:9px;bottom:9px;width:3px;border-radius:3px;background:var(--accGrad)}
.ico.on{background:linear-gradient(135deg,rgba(91,140,255,.16),rgba(55,224,214,.05))}
.ico .tip{position:absolute;left:52px;background:var(--elev);border:1px solid var(--line);padding:5px 10px;border-radius:8px;font-size:12px;white-space:nowrap;opacity:0;pointer-events:none;transition:.15s;color:var(--ink);z-index:40}
.ico:hover .tip{opacity:1}
/* shell */
main{flex:1;min-width:0;display:flex;flex-direction:column;height:100vh;overflow:hidden}
.top{display:flex;align-items:center;gap:14px;padding:13px 24px;border-bottom:1px solid var(--line);background:var(--bg2);position:relative}
.top::after{content:"";position:absolute;left:0;right:0;bottom:-1px;height:1px;background:linear-gradient(90deg,transparent,rgba(91,140,255,.5),transparent);animation:scan 6s linear infinite}
@keyframes scan{0%{transform:translateX(-30%);opacity:0}20%{opacity:1}80%{opacity:1}100%{transform:translateX(30%);opacity:0}}
.top h1{font-size:16px;font-weight:700;letter-spacing:.2px}.crumb{color:var(--mut);font-size:12.5px}
.chipbar{margin-left:auto;display:flex;align-items:center;gap:10px}
.chip{display:flex;align-items:center;gap:7px;background:var(--card);border:1px solid var(--line);border-radius:9px;padding:6px 11px;font-size:12px;color:var(--ink2)}
.chip b{color:var(--ink)}
.live{display:flex;align-items:center;gap:7px;color:var(--grn);font-size:12px;font-weight:600}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--grn);box-shadow:0 0 0 0 rgba(45,223,155,.6);animation:pl 1.5s infinite}
@keyframes pl{0%{box-shadow:0 0 0 0 rgba(45,223,155,.5)}70%{box-shadow:0 0 0 7px rgba(45,223,155,0)}100%{box-shadow:0 0 0 0 rgba(45,223,155,0)}}
.tbtn{width:36px;height:36px;border-radius:9px;border:1px solid var(--line);background:transparent;color:var(--mut);cursor:pointer;font-size:15px;display:grid;place-items:center}
.tbtn:hover{color:var(--ink);background:var(--card)}
.scroll{flex:1;overflow:auto;padding:20px 24px;scroll-behavior:smooth}
.sec{display:none}.sec.on{display:block;animation:fade .32s ease}
@keyframes fade{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
/* grid */
.bento{display:grid;grid-template-columns:repeat(12,1fr);gap:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:15px 17px;position:relative;box-shadow:var(--glow)}
.card.pad0{padding:0;overflow:hidden}
.card h3{font-size:11px;color:var(--mut);font-weight:700;margin-bottom:11px;letter-spacing:.7px;text-transform:uppercase;display:flex;align-items:center;gap:7px}
.col2{grid-column:span 2}.col3{grid-column:span 3}.col4{grid-column:span 4}.col5{grid-column:span 5}.col6{grid-column:span 6}.col7{grid-column:span 7}.col8{grid-column:span 8}.col12{grid-column:span 12}
@media(max-width:1050px){.col2,.col3,.col4,.col5,.col6,.col7,.col8{grid-column:span 6}}
@media(max-width:620px){.col2,.col3,.col4,.col5,.col6,.col7,.col8{grid-column:span 12}}
/* kpi */
.kpi .n{font-size:32px;font-weight:800;line-height:1;letter-spacing:-.5px;font-variant-numeric:tabular-nums}
.kpi .l{color:var(--mut);font-size:11.5px;margin-top:5px;text-transform:uppercase;letter-spacing:.5px}
.kpi .foot{display:flex;align-items:center;justify-content:space-between;margin-top:10px}
.delta{font-size:11.5px;font-weight:700;display:flex;align-items:center;gap:3px}
.spark{width:84px;height:26px}
.ch{width:100%;height:230px}.ch.sm{height:150px}.ch.big{height:62vh;min-height:440px}
.pill{font-size:10.5px;padding:3px 9px;border-radius:20px;font-weight:700;white-space:nowrap;letter-spacing:.3px}
/* tables */
.tbl{width:100%;border-collapse:collapse;font-size:12.5px}
.tbl th{text-align:left;color:var(--mut);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;padding:7px 10px;border-bottom:1px solid var(--line)}
.tbl td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
.tbl tr:last-child td{border-bottom:0}.tbl tbody tr{transition:background .15s}.tbl tbody tr:hover{background:var(--card2)}
.mono{font-family:'JetBrains Mono',ui-monospace,Menlo,monospace}
.flag{font-size:15px;margin-right:6px}
.mini{height:6px;border-radius:4px;background:var(--line);overflow:hidden;min-width:70px}.mini>i{display:block;height:100%;transition:width .5s}
.srv{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.srv .r{display:flex;justify-content:space-between;align-items:center}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.tag{font-size:10.5px;color:var(--mut);background:var(--card2);border:1px solid var(--line);border-radius:6px;padding:2px 7px;margin-right:4px;display:inline-block}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--mut);font-size:12px;margin-top:10px}
/* consola */
.console{background:#06090f;border:1px solid var(--line);border-radius:12px;padding:12px 15px;font-family:'JetBrains Mono',ui-monospace,Menlo,monospace;font-size:12.5px;height:64vh;overflow:auto}
.cl{padding:3px 0;white-space:nowrap;border-bottom:1px solid rgba(255,255,255,.03)}
.cl.in{animation:slin .4s ease}@keyframes slin{from{opacity:0;transform:translateX(-8px)}to{opacity:1;transform:none}}
.cl .t{color:#4a627f}.cl .ip{color:#7fb0ff}.cl.atk{color:#ff93a0}.cl.ok{color:#79b89f}.cl .b{background:#1a2740;border-radius:4px;padding:0 5px;margin-left:4px}
/* pipeline */
.pipe{display:flex;align-items:stretch;gap:0;flex-wrap:wrap}
.stage{flex:1;min-width:150px;background:var(--card2);border:1px solid var(--line);border-radius:14px;padding:16px;text-align:center}
.stage .e{font-size:24px}.stage h4{margin:8px 0 5px;font-size:14px}.stage p{color:var(--mut);font-size:12px;line-height:1.45}
.arrow{align-self:center;color:var(--acc);font-size:20px;padding:0 6px;animation:ar 1.5s infinite}
@keyframes ar{0%,100%{opacity:.35;transform:translateX(0)}50%{opacity:1;transform:translateX(3px)}}
.mitreG{display:grid;grid-template-columns:repeat(5,1fr);gap:11px}@media(max-width:900px){.mitreG{grid-template-columns:repeat(2,1fr)}}
.mcell{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:13px;border-top:3px solid var(--line2)}
.mcell.on{border-top-color:var(--red);box-shadow:0 0 0 1px rgba(255,77,94,.22)}
.mcell .tac{color:var(--mut);font-size:11px}.mcell .tec{font-weight:800;margin:3px 0;font-size:15px}.mcell .d{color:var(--mut);font-size:11.5px;margin-top:6px}
iframe{width:100%;height:calc(100vh - 118px);border:0;border-radius:14px;background:var(--bg)}
</style></head><body>
<div class=rail>
  <svg class=brand viewBox="0 0 48 48" fill="none" stroke="currentColor" onclick="go('resumen')">
    <circle cx=24 cy=24 r=19 stroke-width=2 opacity=.85/><circle cx=24 cy=24 r=11.5 stroke-width=1.3 opacity=.4/>
    <circle cx=24 cy=24 r=4 stroke-width=1.3 opacity=.6/>
    <line x1=24 y1=4 x2=24 y2=44 stroke-width=.8 opacity=.16/><line x1=4 y1=24 x2=44 y2=24 stroke-width=.8 opacity=.16/>
    <g class=sweep><path d="M24 24L43 15" stroke-width=2.4 stroke-linecap=round/><circle cx=43 cy=15 r=2.6 fill=currentColor stroke=none/></g>
  </svg>
  <div class="ico on" data-s=resumen onclick="go('resumen')">▦<span class=tip>Resumen</span></div>
  <div class=ico data-s=mapa onclick="go('mapa')">🌍<span class=tip>Mapa de amenazas</span></div>
  <div class=ico data-s=web onclick="go('web')">🛡<span class=tip>Tráfico web</span></div>
  <div class=ico data-s=vpn onclick="go('vpn')">🔐<span class=tip>VPN / IPsec</span></div>
  <div class=ico data-s=pipe onclick="go('pipe')">🔧<span class=tip>Cómo funciona</span></div>
  <div class=ico data-s=consola onclick="go('consola')">🖥<span class=tip>Consola en vivo</span></div>
  <div class=ico data-s=mitre onclick="go('mitre')">🎯<span class=tip>MITRE ATT&CK</span></div>
</div>
<main>
  <div class=top>
    <h1 id=secTitle>Resumen</h1><span class=crumb>· SOC Cyber4</span>
    <div class=chipbar>
      <div class=chip>🌐 <b id=cClock>--:--:--</b></div>
      <div class=chip>⚡ <b><span id=cEps>0</span>/s</b> eventos</div>
      <div class=chip>🛡 Nivel <b id=cLevel>—</b></div>
      <div class=live><span class=pulse></span>EN VIVO</div>
      <button class=tbtn id=themeBtn onclick="toggleTheme()" title="Tema claro/oscuro">☾</button>
    </div>
  </div>
  <div class=scroll>
    <!-- RESUMEN -->
    <section class="sec on" id=s_resumen>
      <div class=bento>
        <div class="card col3 kpi"><div class=n id=kPet>0</div><div class=l>Peticiones</div>
          <div class=foot><span class=delta id=dPet></span><svg class=spark id=spPet></svg></div></div>
        <div class="card col3 kpi"><div class=n id=kAtk style=color:var(--amb)>0</div><div class=l>Eventos de ataque</div>
          <div class=foot><span class=delta id=dAtk></span><svg class=spark id=spAtk></svg></div></div>
        <div class="card col3 kpi"><div class=n id=kInc>0</div><div class=l>Incidentes</div>
          <div class=foot><span class=delta id=dInc></span><svg class=spark id=spInc></svg></div></div>
        <div class="card col3 kpi"><div class=n id=kCrit style=color:var(--red)>0</div><div class=l>Críticos</div>
          <div class=foot><span class=delta id=dCrit></span><span class=mono style=color:var(--mut);font-size:11px id=kTasa>0%</span></div></div>

        <div class="card col8"><h3>⚡ Flujo de eventos en vivo</h3><div class="ch sm" id=cEpsChart></div></div>
        <div class="card col4"><h3>Salud del sistema</h3><div class="ch sm" id=cGauge></div></div>

        <div class="card col4"><h3>Tipos de ataque</h3><div class=ch id=cTipos></div></div>
        <div class="card col4"><h3>🌍 Orígenes por país</h3><div class=ch id=cPais></div></div>
        <div class="card col4"><h3>Servidores</h3><div id=srvBox style="display:flex;flex-direction:column;gap:9px"></div></div>

        <div class="card col12"><h3>Incidentes activos</h3>
          <table class=tbl><thead><tr><th>Severidad</th><th>Origen</th><th>País</th><th>Técnica</th><th>Eventos</th><th>Confianza</th><th>Hora</th></tr></thead>
          <tbody id=incTbody></tbody></table></div>
      </div>
    </section>
    <!-- MAPA -->
    <section class=sec id=s_mapa>
      <div class="card pad0"><div style="padding:14px 17px 4px"><h3 style=margin:0>🌍 Mapa mundial de amenazas · origen de los ataques → Lima</h3></div>
        <div class="ch big" id=cMapa></div>
        <div class=legend style="padding:0 17px 14px">
          <span><span class=dot style="background:var(--acc)"></span>Nuestra sede (Lima)</span>
          <span><span class=dot style="background:#ff4d5e"></span>Crítica</span>
          <span><span class=dot style="background:#ffab38"></span>Alta</span>
          <span><span class=dot style="background:#39a7ff"></span>Media / Baja</span></div></div>
    </section>
    <!-- WEB -->
    <section class=sec id=s_web>
      <div class=bento>
        <div class="card col8"><h3>Topología de ataque</h3><div id=topo></div></div>
        <div class="card col4"><h3>Incidentes</h3><div id=incWeb style="max-height:440px;overflow:auto"></div></div>
        <div class="card col12"><h3>Activos monitoreados</h3><div id=actBox style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px"></div></div>
      </div>
    </section>
    <!-- VPN -->
    <section class=sec id=s_vpn><iframe id=vpnFrame src="about:blank"></iframe></section>
    <!-- PIPELINE -->
    <section class=sec id=s_pipe>
      <div class=card><h3>Cómo funciona Cyber4 · del log a la respuesta</h3>
        <div class=pipe>
          <div class=stage><div class=e>📥</div><h4>1 · Ingesta</h4><p>Lee los logs (web o IPsec) y ordena cada línea en campos.</p></div><div class=arrow>➜</div>
          <div class=stage><div class=e>🔎</div><h4>2 · Detección</h4><p>Reglas OWASP + firmas marcan cada evento como normal o ataque.</p></div><div class=arrow>➜</div>
          <div class=stage><div class=e>🧠</div><h4>3 · IA</h4><p>Isolation Forest confirma las IPs con comportamiento anómalo.</p></div><div class=arrow>➜</div>
          <div class=stage><div class=e>🧩</div><h4>4 · Correlación</h4><p>Agrupa por IP en incidentes con severidad y técnica MITRE.</p></div><div class=arrow>➜</div>
          <div class=stage><div class=e>🛡</div><h4>5 · Respuesta</h4><p>Alerta, bloquea la IP y genera reglas de firewall.</p></div>
        </div></div>
    </section>
    <!-- CONSOLA -->
    <section class=sec id=s_consola><div class=card><h3>🖥 Consola en vivo · peticiones entrantes (tail -f)</h3><div class=console id=consoleBox></div></div></section>
    <!-- MITRE -->
    <section class=sec id=s_mitre><div class=card><h3>🎯 MITRE ATT&CK · técnicas observadas</h3><div class=mitreG id=mitreBox></div></div></section>
  </div>
</main>
<script>
let D=null,C={},mapReady=false,vpnLoaded=false,cur='resumen';
let prev={proc:0,atk:0,inc:0,crit:0},epsN=[],epsA=[],hist={pet:[],atk:[],inc:[]},lastKeys=new Set();
const TITLES={resumen:'Resumen',mapa:'Mapa de amenazas',web:'Tráfico web',vpn:'VPN / IPsec',pipe:'Cómo funciona',consola:'Consola en vivo',mitre:'MITRE ATT&CK'};
const SEV={'Crítica':'#ff4d5e','Alta':'#ffab38','Media':'#39a7ff','Baja':'#8493ab'};
const FLAG={'Rusia':'🇷🇺','Ucrania':'🇺🇦','Alemania':'🇩🇪','Países Bajos':'🇳🇱','India':'🇮🇳','Brasil':'🇧🇷','Rumanía':'🇷🇴','Vietnam':'🇻🇳','Estados Unidos':'🇺🇸','China':'🇨🇳','Reino Unido':'🇬🇧','Francia':'🇫🇷','Nigeria':'🇳🇬','Corea del Sur':'🇰🇷','Irán':'🇮🇷','Turquía':'🇹🇷','México':'🇲🇽','Indonesia':'🇮🇩','Canadá':'🇨🇦','Sudáfrica':'🇿🇦','Perú':'🇵🇪'};
const ce=id=>document.getElementById(id);
const esc=s=>(s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const CV=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim()||'#888';
const TT=()=>({backgroundColor:CV('--elev'),borderColor:CV('--line'),textStyle:{color:CV('--ink')}});

function go(s){cur=s;
  document.querySelectorAll('.ico').forEach(i=>i.classList.toggle('on',i.dataset.s===s));
  document.querySelectorAll('.sec').forEach(x=>x.classList.remove('on'));
  ce('s_'+s).classList.add('on'); ce('secTitle').textContent=TITLES[s];
  if(s==='vpn'&&!vpnLoaded){ce('vpnFrame').src='/ipsec?embed=1';vpnLoaded=true;}
  if(s==='mapa')setTimeout(initMapa,30);
  render(); setTimeout(()=>Object.values(C).forEach(c=>{try{c.resize()}catch(e){}}),60);}

/* ---- contadores animados ---- */
function animNum(el,to){const from=+(el.dataset.v||0);if(from===to){el.textContent=to;return;}
  el.dataset.v=to;const t0=performance.now(),dur=600;
  (function step(t){const k=Math.min(1,(t-t0)/dur);el.textContent=Math.round(from+(to-from)*(1-Math.pow(1-k,3)));
   if(k<1)requestAnimationFrame(step);})(t0);}
function delta(el,now,was){const d=now-was;el.innerHTML=d===0?'<span style=color:var(--mut)>—</span>':
  (d>0?`<span style=color:var(--red)>▲ ${d}</span>`:`<span style=color:var(--grn)>▼ ${-d}</span>`);}
function spark(el,arr,color){if(!el)return;const w=84,h=26,n=arr.length;if(n<2){el.innerHTML='';return;}
  const mx=Math.max(...arr,1),pts=arr.map((v,i)=>[i/(n-1)*w,h-2-(v/mx)*(h-4)]);
  const d=pts.map((p,i)=>(i?'L':'M')+p[0].toFixed(1)+' '+p[1].toFixed(1)).join(' ');
  el.setAttribute('viewBox',`0 0 ${w} ${h}`);
  el.innerHTML=`<path d="${d} L${w} ${h} L0 ${h} Z" fill="${color}22"/><path d="${d}" fill=none stroke="${color}" stroke-width=1.6/>`;}

async function tick(){try{const r=await fetch('/api/panel');D=await r.json();stream();render();}catch(e){}}
function stream(){const s=D.web.stats;
  const dP=Math.max(0,s.procesados-prev.proc),dA=Math.max(0,s.ataques-prev.atk);
  if(prev.proc){epsN.push(dP-dA<0?0:dP-dA);epsA.push(dA);if(epsN.length>40){epsN.shift();epsA.shift();}}
  hist.pet.push(s.procesados);hist.atk.push(s.ataques);hist.inc.push(s.incidentes);
  ['pet','atk','inc'].forEach(k=>{if(hist[k].length>24)hist[k].shift();});
  ce('cEps').textContent=Math.round((dP)/1.5);
}
function render(){if(!D)return;const w=D.web,s=w.stats;
  // nivel de amenaza
  const lvl=s.criticos?['CRÍTICO','var(--red)']:s.incidentes?['ELEVADO','var(--amb)']:['NORMAL','var(--grn)'];
  ce('cLevel').textContent=lvl[0];ce('cLevel').style.color=lvl[1];
  if(cur==='resumen'){
    animNum(ce('kPet'),s.procesados);animNum(ce('kAtk'),s.ataques);animNum(ce('kInc'),s.incidentes);animNum(ce('kCrit'),s.criticos);
    delta(ce('dPet'),s.procesados,prev.proc||s.procesados);delta(ce('dAtk'),s.ataques,prev.atk||s.ataques);
    delta(ce('dInc'),s.incidentes,prev.inc||s.incidentes);delta(ce('dCrit'),s.criticos,prev.crit||s.criticos);
    ce('kTasa').textContent=(s.procesados?Math.round(100*s.ataques/s.procesados):0)+'% tasa';
    spark(ce('spPet'),hist.pet,CV('--blue'));spark(ce('spAtk'),hist.atk,CV('--amb'));spark(ce('spInc'),hist.inc,CV('--red'));
    gauge('cGauge',s.health);epsChart();dona('cTipos',w.por_tipo);paisChart();srvBox(w.activos);incTable(w.incidentes);
  }
  if(cur==='mapa')updateMapa();
  if(cur==='web'){topo(w);incList(w.incidentes,'incWeb');actBox(w.activos);}
  if(cur==='consola')consola(w.feed);
  if(cur==='mitre')mitre(w.mitre);
  prev={proc:s.procesados,atk:s.ataques,inc:s.incidentes,crit:s.criticos};
}
/* ---- charts ---- */
function mk(id){if(C[id])return C[id];const el=ce(id);if(!el)return null;C[id]=echarts.init(el);return C[id];}
function gauge(id,v){const c=mk(id);if(!c)return;c.setOption({series:[{type:'gauge',min:0,max:100,radius:'94%',center:['50%','60%'],
  progress:{show:true,width:9,roundCap:true,itemStyle:{color:v>=70?CV('--grn'):v>=40?CV('--amb'):CV('--red')}},
  axisLine:{roundCap:true,lineStyle:{width:9,color:[[1,CV('--line')]]}},axisTick:{show:false},splitLine:{show:false},axisLabel:{show:false},
  pointer:{width:3,length:'62%',itemStyle:{color:CV('--ink')}},anchor:{show:true,size:7,itemStyle:{color:CV('--ink')}},
  detail:{valueAnimation:true,fontSize:30,fontWeight:800,color:CV('--ink'),offsetCenter:[0,'26%'],formatter:'{value}'},
  title:{show:true,offsetCenter:[0,'58%'],color:CV('--mut'),fontSize:11,formatter:'Índice de salud'},data:[{value:v}]}]});}
function epsChart(){const c=mk('cEpsChart');if(!c)return;const x=epsN.map((_,i)=>i);
  c.setOption({grid:{left:30,right:12,top:12,bottom:16},tooltip:Object.assign({trigger:'axis'},TT()),
   legend:{data:['Normal','Ataque'],right:0,top:0,textStyle:{color:CV('--mut'),fontSize:10},icon:'roundRect',itemWidth:9,itemHeight:9},
   xAxis:{type:'category',data:x,show:false,boundaryGap:false},
   yAxis:{type:'value',splitLine:{lineStyle:{color:CV('--line')}},axisLabel:{color:CV('--mut'),fontSize:9}},
   animationDuration:300,
   series:[{name:'Normal',type:'line',stack:'e',smooth:.4,symbol:'none',areaStyle:{color:'rgba(57,167,255,.18)'},lineStyle:{width:1.5,color:CV('--blue')},data:epsN},
    {name:'Ataque',type:'line',stack:'e',smooth:.4,symbol:'none',areaStyle:{color:'rgba(255,77,94,.28)'},lineStyle:{width:1.5,color:CV('--red')},data:epsA}]});}
function dona(id,obj){const c=mk(id);if(!c)return;const col={'Escaneo de rutas':'#39a7ff','Fuerza bruta':'#ffab38','Rutas sensibles':'#a78bfa','Explotación web':'#ff4d5e','Inyección de comandos':'#37e0d6','SSRF':'#f0a6ff'};
  const data=Object.entries(obj).map(([k,v])=>({name:k,value:v,itemStyle:{color:col[k]||'#39a7ff'}}));
  c.setOption({tooltip:Object.assign({trigger:'item'},TT()),legend:{type:'scroll',bottom:0,textStyle:{color:CV('--mut'),fontSize:10}},
   series:[{type:'pie',radius:['48%','74%'],center:['50%','44%'],label:{show:false},itemStyle:{borderColor:CV('--card'),borderWidth:3},
    data:data.length?data:[{name:'sin ataques',value:1,itemStyle:{color:CV('--line')}}]}]});}
function paisChart(){const c=mk('cPais');if(!c||!D.geo)return;const agg={};
  D.geo.forEach(g=>{agg[g.pais]=(agg[g.pais]||0)+(g.eventos||1);});
  const e=Object.entries(agg).sort((a,b)=>b[1]-a[1]).slice(0,7).reverse();
  c.setOption({grid:{left:100,right:18,top:8,bottom:8},tooltip:Object.assign({trigger:'axis',axisPointer:{type:'shadow'}},TT()),
   xAxis:{type:'value',splitLine:{lineStyle:{color:CV('--line')}},axisLabel:{color:CV('--mut'),fontSize:9}},
   yAxis:{type:'category',data:e.map(x=>(FLAG[x[0]]||'🏴')+' '+x[0]),axisLabel:{color:CV('--ink2'),fontSize:11},axisLine:{show:false},axisTick:{show:false}},
   series:[{type:'bar',data:e.map(x=>x[1]),barWidth:'56%',itemStyle:{color:CV('--acc'),borderRadius:[0,5,5,0]}}]});}
function srvBox(act){ce('srvBox').innerHTML=(act||[]).map(a=>{const col=a.estado==='Crítico'?'#ff4d5e':a.estado==='Atención'?'#ffab38':'#2ddf9b';
  return `<div class=srv><div class=r><b style=font-size:13px>🖥 ${esc(a.nombre)}</b><span class=pill style="background:${col}22;color:${col}">${a.estado}</span></div>
   <div style="color:var(--mut);font-size:11px;margin:5px 0">${a.peticiones} pet · ${a.ataques} ataque · ${a.incidentes} inc</div>
   <div class=mini><i style="width:${a.salud}%;background:${col}"></i></div></div>`;}).join('')||'<span style=color:var(--mut)>—</span>';}
function incTable(inc){const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);
  ce('incTbody').innerHTML=(inc||[]).slice(0,10).map(i=>{const col=SEV[i.sev]||'#888',p=ipP[i.ip]||'—';
   return `<tr><td><span class=pill style="background:${col}22;color:${col}">${esc(i.sev)}</span></td>
    <td class=mono style=color:var(--ink)>${esc(i.ip)}</td><td>${FLAG[p]?`<span class=flag>${FLAG[p]}</span>`:''}${esc(p)}</td>
    <td>${esc((i.tipos||[]).join(', '))} <span class=tag>${esc(i.mitre)}</span></td>
    <td class=mono>${i.ev}</td>
    <td><div style=display:flex;align-items:center;gap:7px><div class=mini style=width:60px><i style="width:${i.conf==='Alta'?90:i.conf==='Media'?55:25}%;background:${col}"></i></div><span style=color:var(--mut);font-size:11px>${esc(i.conf)}</span></div></td>
    <td style=color:var(--mut)>${esc(i.ini)}</td></tr>`;}).join('')||'<tr><td colspan=7 style=color:var(--mut)>Sin incidentes</td></tr>';}
function incList(inc,box){const ipP={};(D.geo||[]).forEach(g=>ipP[g.ip]=g.pais);
  ce(box).innerHTML=(inc||[]).map(i=>{const col=SEV[i.sev]||'#888',p=ipP[i.ip]||'';
  return `<div class=srv style=margin-bottom:8px;border-left:3px solid ${col}><div class=r><b class=mono>${FLAG[p]||''} ${esc(i.ip)}</b><span class=pill style="background:${col}22;color:${col}">${esc(i.sev)}</span></div>
   <div style="color:var(--mut);font-size:11px;margin-top:4px">${i.ev} ev · ${esc((i.tipos||[]).join(', '))} · ${esc(i.mitre)}</div></div>`;}).join('')||'<span style=color:var(--mut)>Sin incidentes</span>';}
function actBox(act){ce('actBox').innerHTML=(act||[]).map(a=>{const col=a.estado==='Crítico'?'#ff4d5e':a.estado==='Atención'?'#ffab38':'#2ddf9b';
  return `<div class=srv><div class=r><b>🖥 ${esc(a.nombre)}</b><span class=pill style="background:${col}22;color:${col}">${a.estado}</span></div>
   <div style="font-size:26px;font-weight:800;margin-top:5px">${a.salud}<span style=font-size:12px;color:var(--mut)> / 100</span></div>
   <div style="color:var(--mut);font-size:11px">${a.peticiones} pet · ${a.ataques} ataque · ${a.criticos} críticos</div></div>`;}).join('');}
function consola(feed){const b=ce('consoleBox');if(!b)return;const keys=new Set();
  b.innerHTML=(feed||[]).map(f=>{const k=f.hora+f.ip+f.ruta;keys.add(k);const nw=!lastKeys.has(k);
   return `<div class="cl ${f.cat==='ataque'?'atk':'ok'} ${nw?'in':''}"><span class=t>${esc(f.hora)}</span> <span class=ip>${esc(f.ip)}</span> ${esc(f.metodo)} ${esc(f.ruta)} <span class=b>${f.codigo}</span></div>`;}).join('');
  lastKeys=keys;}
function mitre(mx){ce('mitreBox').innerHTML=(mx||[]).map(m=>`<div class="mcell ${m.observado?'on':''}">
  <div class=tac>${esc(m.tactica)}</div><div class=tec>${esc(m.tecnica)}</div><div>${esc(m.nombre)}</div><div class=d>${esc(m.desc)}</div>
  <div style=margin-top:8px><span class=pill style="background:${m.observado?'rgba(255,77,94,.15)':'rgba(130,147,171,.12)'};color:${m.observado?'#ff4d5e':'#8493ab'}">${m.observado?'● Detectada':'○ Sin señales'}</span></div></div>`).join('');}

/* ---- topología web ---- */
function topo(w){const act=w.activos&&w.activos.length?w.activos:[{nombre:'web-01',estado:'OK'},{nombre:'web-02',estado:'OK'},{nombre:'api-01',estado:'OK'},{nombre:'tienda-01',estado:'OK'}];
  const bloq=w.bloqueadas||[],atks=(w.incidentes||[]).slice(0,4),sy=i=>70+i*70;
  const servers=act.slice(0,4).map((a,i)=>{const col=a.estado==='Crítico'?'#ff4d5e':a.estado==='Atención'?'#ffab38':'#2ddf9b';
   return `<line x1="560" y1="150" x2="760" y2="${sy(i)}" stroke="${col}" stroke-width="1.3" opacity=".45"/>
    <g><rect x="760" y="${sy(i)-22}" width="150" height="44" rx="9" fill="var(--card2)" stroke="${col}" stroke-width="1.5"/>
    <text x="784" y="${sy(i)+5}" font-size="15">🖥</text><text x="806" y="${sy(i)+5}" fill="var(--ink2)" font-size="12">${esc(a.nombre)}</text></g>`;}).join('');
  const atkN=atks.map((it,k)=>{const col=SEV[it.sev]||'#ff4d5e',x=120+k*95,y=430,bl=bloq.includes(it.ip);
   return `<line x1="${x}" y1="${y-14}" x2="330" y2="168" stroke="${bl?'#55627a':col}" stroke-width="1.5" stroke-dasharray="5 6" class="${bl?'':'flow'}" opacity=".8"/>
    <polygon points="${x},${y-12} ${x+10},${y+7} ${x-10},${y+7}" fill="${col}22" stroke="${col}" stroke-width="1.4"/>
    <text x="${x}" y="${y+22}" fill="${col}" font-size="9.5" text-anchor="middle">${esc(it.ip)}</text>${bl?`<text x="${x}" y="${y-20}" font-size="12" text-anchor="middle">🔒</text>`:''}`;}).join('');
  ce('topo').innerHTML=`<svg viewBox="0 0 950 480" style=width:100%;height:auto>
   <text x="120" y="150" font-size="26" text-anchor="middle">🌐</text><text x="120" y="182" fill="var(--mut)" font-size="12" text-anchor="middle">Internet</text>
   <line x1="150" y1="150" x2="300" y2="150" stroke="var(--line2)" stroke-width="2"/>
   <rect x="300" y="122" width="62" height="56" rx="10" fill="var(--card2)" stroke="var(--acc)" stroke-width="1.8"/><text x="331" y="157" font-size="20" text-anchor="middle">🛡</text>
   <text x="331" y="198" fill="var(--mut)" font-size="12" text-anchor="middle">Firewall</text>
   <line x1="362" y1="150" x2="560" y2="150" stroke="var(--line2)" stroke-width="2"/><circle cx="560" cy="150" r="5" fill="var(--acc)"/>
   ${servers}${atkN}</svg>
   <div class=legend><span><span class=dot style=background:#2ddf9b></span>Servidor sano</span><span><span class=dot style=background:#ff4d5e></span>Bajo ataque</span><span>🔒 IP bloqueada</span></div>`;}

/* ---- mapa ---- */
function initMapa(){if(mapReady){updateMapa();return;}
  fetch('/world.json').then(r=>r.json()).then(wj=>{echarts.registerMap('world',wj);C.cMapa=echarts.init(ce('cMapa'));
   C.cMapa.setOption({backgroundColor:'transparent',
    geo:{map:'world',roam:true,zoom:1.2,center:[-30,20],silent:true,itemStyle:{areaColor:CV('--card2'),borderColor:CV('--line2'),borderWidth:.6},emphasis:{disabled:true}},
    series:[{name:'arc',type:'lines',coordinateSystem:'geo',zlevel:2,effect:{show:true,period:4,trailLength:.25,symbol:'arrow',symbolSize:5,color:CV('--ink')},lineStyle:{width:1,opacity:.55,curveness:.3},data:[]},
     {name:'atk',type:'effectScatter',coordinateSystem:'geo',zlevel:3,rippleEffect:{brushType:'stroke',scale:3.2},symbolSize:8,data:[]},
     {name:'sede',type:'effectScatter',coordinateSystem:'geo',zlevel:4,rippleEffect:{scale:5},symbolSize:13,itemStyle:{color:CV('--acc')},label:{show:true,formatter:'Lima',position:'right',color:CV('--acc2'),fontSize:11},data:[]}]});
   mapReady=true;updateMapa();});}
function updateMapa(){if(!mapReady||!D||!C.cMapa)return;const sede=D.sede,geo=D.geo||[];
  C.cMapa.setOption({series:[
   {name:'arc',data:geo.map(g=>({coords:[[g.lon,g.lat],[sede.lon,sede.lat]],lineStyle:{color:SEV[g.sev]||'#39a7ff'}}))},
   {name:'atk',data:geo.map(g=>({name:(FLAG[g.pais]||'')+' '+g.pais+' · '+g.ip,value:[g.lon,g.lat,g.eventos],itemStyle:{color:SEV[g.sev]||'#39a7ff'}}))},
   {name:'sede',data:[{name:sede.nombre,value:[sede.lon,sede.lat]}]}]});}

/* ---- tema + reloj ---- */
function applyTheme(t){const light=t==='light';document.documentElement.setAttribute('data-theme',light?'light':'dark');
  const b=ce('themeBtn');if(b)b.textContent=light?'☀':'☾';try{localStorage.setItem('c4theme',light?'light':'dark')}catch(e){}
  Object.values(C).forEach(c=>{try{c.dispose()}catch(e){}});C={};mapReady=false;render();if(cur==='mapa')setTimeout(initMapa,20);}
function toggleTheme(){applyTheme(document.documentElement.getAttribute('data-theme')==='light'?'dark':'light');}
(function(){let t='dark';try{t=localStorage.getItem('c4theme')||'dark'}catch(e){}document.documentElement.setAttribute('data-theme',t);const b=ce('themeBtn');if(b)b.textContent=t==='light'?'☀':'☾';})();
setInterval(()=>{const d=new Date();ce('cClock').textContent=d.toLocaleTimeString('es-PE',{hour12:false});},1000);
window.addEventListener('resize',()=>Object.values(C).forEach(c=>{try{c.resize()}catch(e){}}));
const stl=document.createElement('style');stl.textContent='.flow{animation:dash 1s linear infinite}@keyframes dash{to{stroke-dashoffset:-22}}';document.head.appendChild(stl);
tick();setInterval(tick,1500);
</script>
</body></html>"""
