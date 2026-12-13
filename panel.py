# -*- coding: utf-8 -*-
"""
Cyber4 · app unificada (SOC)
============================
Una sola aplicación con barra lateral que reúne todo el proyecto:
  • Resumen (bento)   • Mapa mundial de amenazas   • Tráfico web
  • VPN / IPsec       • Pipeline (cómo funciona)    • Consola en vivo   • MITRE

Consume los datos en vivo del MotorVivo (vía /api/panel) y reutiliza el módulo
IPsec. Se activa desde servidor.py con:  panel.registrar(app, VIVO)
"""
import os
import json
from flask import request, jsonify, Response, send_file

import geoip


def registrar(app, vivo):

    @app.route("/")
    def panel_home():
        return Response(_PAGINA, mimetype="text/html")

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
:root{--bg:#0a0a0c;--bg2:#0e0e11;--card:#121216;--card2:#0f0f13;--line:#232329;
--ink:#f5f5f7;--mut:#9a9aa6;--teal:#6e5bff;--teal2:#9d90ff;--red:#ff5a6a;--amb:#f5b22d;
--blue:#5aa2ff;--grn:#37d39a;--vio:#b98bff;--glass:rgba(110,91,255,.14)}
:root[data-theme=light]{--bg:#fbfbfd;--bg2:#ffffff;--card:#ffffff;--card2:#f7f7fb;--line:#e8e8ef;
--ink:#101014;--mut:#6b6b76;--teal:#5b4bff;--teal2:#7a6bff;--red:#e23b50;--amb:#bd7c08;
--blue:#2f6fe0;--grn:#0e9f6a;--glass:rgba(91,75,255,.10)}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter',system-ui,'Segoe UI',Arial;color:var(--ink);min-height:100vh;display:flex;
background:var(--bg);transition:background .25s,color .25s;-webkit-font-smoothing:antialiased}
::-webkit-scrollbar{width:9px;height:9px}::-webkit-scrollbar-thumb{background:var(--line);border-radius:6px}
/* rail */
.rail{width:72px;background:var(--bg2);border-right:1px solid var(--line);display:flex;flex-direction:column;
align-items:center;padding:16px 0;gap:4px;position:sticky;top:0;height:100vh;z-index:10}
.brand{width:40px;height:40px;margin-bottom:18px;cursor:pointer;color:var(--teal)}
.brand .sweep{transform-origin:24px 24px;animation:radar 3.2s linear infinite}
@keyframes radar{to{transform:rotate(360deg)}}
.ico{width:46px;height:46px;border-radius:12px;display:grid;place-items:center;color:var(--mut);font-size:19px;
cursor:pointer;transition:.15s;position:relative}
.ico:hover{background:var(--card);color:var(--ink)}
.ico.on{background:var(--glass);color:var(--teal);box-shadow:inset 0 0 0 1px var(--teal)}
.ico .tip{position:absolute;left:54px;background:#12243a;padding:4px 10px;border-radius:7px;font-size:12px;white-space:nowrap;opacity:0;pointer-events:none;transition:.15s;color:var(--ink);z-index:30}
.ico:hover .tip{opacity:1}
/* layout */
main{flex:1;min-width:0;display:flex;flex-direction:column;height:100vh;overflow:hidden}
.top{display:flex;align-items:center;gap:14px;padding:14px 26px;border-bottom:1px solid var(--line);background:var(--bg2)}
.tbtn{width:38px;height:38px;border-radius:10px;border:1px solid var(--line);background:transparent;color:var(--mut);cursor:pointer;font-size:16px;display:grid;place-items:center;transition:.15s}
.tbtn:hover{color:var(--ink);background:var(--card)}
.top h1{font-size:17px;font-weight:700;letter-spacing:.2px}.top .crumb{color:var(--mut);font-size:13px}
.live{margin-left:auto;display:flex;align-items:center;gap:8px;color:var(--mut);font-size:12.5px}
.blink{width:9px;height:9px;border-radius:50%;background:var(--red);box-shadow:0 0 0 0 rgba(255,93,108,.6);animation:bl 1.6s infinite}
@keyframes bl{0%{box-shadow:0 0 0 0 rgba(255,93,108,.55)}70%{box-shadow:0 0 0 8px rgba(255,93,108,0)}100%{box-shadow:0 0 0 0 rgba(255,93,108,0)}}
.scroll{flex:1;overflow:auto;padding:22px 26px}
.sec{display:none}.sec.on{display:block;animation:fade .3s}
@keyframes fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
/* cards / bento */
.bento{display:grid;grid-template-columns:repeat(12,1fr);gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:17px 19px}
.card h3{font-size:11.5px;color:var(--mut);font-weight:600;margin-bottom:12px;letter-spacing:.6px;text-transform:uppercase}
.col3{grid-column:span 3}.col4{grid-column:span 4}.col5{grid-column:span 5}.col6{grid-column:span 6}.col7{grid-column:span 7}.col8{grid-column:span 8}.col12{grid-column:span 12}
@media(max-width:1000px){.col3,.col4,.col5,.col6,.col7,.col8{grid-column:span 12}}
.kpi .n{font-size:34px;font-weight:800;line-height:1}.kpi .l{color:var(--mut);font-size:12px;margin-top:5px}
.kpi .sub{font-size:11px;margin-top:8px}
.ch{width:100%;height:230px}.ch.sm{height:150px}.ch.big{height:460px}
.pill{font-size:11px;padding:3px 10px;border-radius:12px;font-weight:700;white-space:nowrap}
.inc{display:flex;align-items:center;gap:10px;padding:9px 11px;border:1px solid var(--line);border-left-width:3px;border-radius:10px;margin-bottom:8px;background:var(--card2)}
.inc b{font-size:13px}.inc .m{color:var(--mut);font-size:11.5px}
.srv{display:flex;flex-direction:column;gap:3px;background:#0c1724;border:1px solid var(--line);border-radius:12px;padding:13px 15px;background:var(--card2)}
.srv .top2{display:flex;justify-content:space-between;align-items:center}
.bar{height:6px;border-radius:4px;background:var(--line);overflow:hidden;margin-top:6px}.bar>i{display:block;height:100%}
table{width:100%;border-collapse:collapse;font-size:12.5px}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}th{color:var(--mut);font-weight:600}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
/* consola */
.console{background:#08080b;border:1px solid var(--line);border-radius:14px;padding:14px 16px;font-family:'JetBrains Mono',ui-monospace,Menlo,monospace;font-size:12.5px;height:66vh;overflow:auto}
.cl{padding:2px 0;white-space:nowrap;border-bottom:1px solid rgba(255,255,255,.03)}
.cl .t{color:#54708f}.cl .ip{color:#9fc7ff}.cl.atk{color:#ff93a0}.cl.ok{color:#8fb4a8}
/* pipeline */
.pipe{display:flex;align-items:stretch;gap:0;flex-wrap:wrap}
.stage{flex:1;min-width:150px;background:var(--card2);border:1px solid var(--line);border-radius:14px;padding:16px;position:relative;text-align:center}
.stage .e{font-size:26px}.stage h4{margin:8px 0 5px;font-size:14px}.stage p{color:var(--mut);font-size:12px;line-height:1.45}
.arrow{align-self:center;color:var(--teal);font-size:22px;padding:0 6px;animation:pulseA 1.6s infinite}
@keyframes pulseA{0%,100%{opacity:.4;transform:translateX(0)}50%{opacity:1;transform:translateX(3px)}}
.mitreG{display:grid;grid-template-columns:repeat(5,1fr);gap:12px}@media(max-width:900px){.mitreG{grid-template-columns:repeat(2,1fr)}}
.mcell{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px;border-top:3px solid var(--line)}
.mcell.on{border-top-color:var(--red);box-shadow:0 0 0 1px rgba(255,93,108,.25)}
.mcell .tac{color:var(--mut);font-size:11px}.mcell .tec{font-weight:800;margin:3px 0}.mcell .d{color:var(--mut);font-size:11.5px;margin-top:6px}
iframe{width:100%;height:calc(100vh - 120px);border:0;border-radius:14px;background:var(--bg)}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--mut);font-size:12px;margin-top:8px}
</style></head><body>
<div class=rail>
  <svg class=brand viewBox="0 0 48 48" fill="none" stroke="currentColor" onclick="go('resumen')" title="Cyber4">
    <circle cx=24 cy=24 r=19 stroke-width=2 opacity=.9/>
    <circle cx=24 cy=24 r=11 stroke-width=1.4 opacity=.4/>
    <line x1=24 y1=4 x2=24 y2=44 stroke-width=1 opacity=.18/>
    <line x1=4 y1=24 x2=44 y2=24 stroke-width=1 opacity=.18/>
    <g class=sweep><path d="M24 24L43 15.5" stroke-width=2.4 stroke-linecap=round/>
      <circle cx=43 cy=15.5 r=2.6 fill="currentColor" stroke=none/></g>
  </svg>
  <div class="ico on" data-s=resumen onclick="go('resumen')">▦<span class=tip>Resumen</span></div>
  <div class="ico" data-s=mapa onclick="go('mapa')">🌍<span class=tip>Mapa de amenazas</span></div>
  <div class="ico" data-s=web onclick="go('web')">🛡️<span class=tip>Tráfico web</span></div>
  <div class="ico" data-s=vpn onclick="go('vpn')">🔐<span class=tip>VPN / IPsec</span></div>
  <div class="ico" data-s=pipe onclick="go('pipe')">🔧<span class=tip>Cómo funciona</span></div>
  <div class="ico" data-s=consola onclick="go('consola')">🖥️<span class=tip>Consola en vivo</span></div>
  <div class="ico" data-s=mitre onclick="go('mitre')">🎯<span class=tip>MITRE ATT&CK</span></div>
</div>
<main>
  <div class=top>
    <h1 id=secTitle>Resumen</h1><span class=crumb>· SOC Cyber4 · 100% local</span>
    <div class=live><span class=blink></span><span id=liveTxt>en vivo</span></div>
    <button class=tbtn id=themeBtn onclick="toggleTheme()" title="Cambiar tema (oscuro/claro)">☾</button>
  </div>
  <div class=scroll>
    <!-- RESUMEN -->
    <section class="sec on" id=s_resumen>
      <div class=bento>
        <div class="card col3 kpi"><h3>Salud del sistema</h3><div class=ch sm id=cGauge></div></div>
        <div class="card col3"><h3>Indicadores</h3>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
            <div><div class=n id=kPet style="font-size:26px;font-weight:800">—</div><div class=l>Peticiones</div></div>
            <div><div class=n id=kAtk style="font-size:26px;font-weight:800;color:var(--amb)">—</div><div class=l>Ataques</div></div>
            <div><div class=n id=kInc style="font-size:26px;font-weight:800">—</div><div class=l>Incidentes</div></div>
            <div><div class=n id=kCrit style="font-size:26px;font-weight:800;color:var(--red)">—</div><div class=l>Críticos</div></div>
          </div></div>
        <div class="card col6"><h3>Actividad de ataques</h3><div class=ch sm id=cTime></div></div>
        <div class="card col4"><h3>Tipos de ataque</h3><div class=ch id=cTipos></div></div>
        <div class="card col4"><h3>Servidores</h3><div id=srvBox style="display:flex;flex-direction:column;gap:9px"></div></div>
        <div class="card col4"><h3>Incidentes recientes</h3><div id=incBox></div></div>
      </div>
    </section>
    <!-- MAPA -->
    <section class=sec id=s_mapa>
      <div class=card><h3>Mapa mundial de amenazas · origen de los ataques → Lima</h3>
        <div class="ch big" id=cMapa></div>
        <div class=legend>
          <span><span class=dot style="background:var(--teal)"></span>Nuestra sede (Lima)</span>
          <span><span class=dot style="background:#ff5d6c"></span>Crítica</span>
          <span><span class=dot style="background:#ffb02e"></span>Alta</span>
          <span><span class=dot style="background:#4da3ff"></span>Media / Baja</span>
        </div></div>
    </section>
    <!-- WEB -->
    <section class=sec id=s_web>
      <div class=bento>
        <div class="card col8"><h3>Topología de ataque</h3><div id=topo></div></div>
        <div class="card col4"><h3>Incidentes</h3><div id=incWeb style="max-height:420px;overflow:auto"></div></div>
        <div class="card col12"><h3>Activos monitoreados</h3><div id=actBox style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px"></div></div>
      </div>
    </section>
    <!-- VPN -->
    <section class=sec id=s_vpn>
      <iframe id=vpnFrame src="about:blank" title="VPN / IPsec"></iframe>
    </section>
    <!-- PIPELINE -->
    <section class=sec id=s_pipe>
      <div class=card><h3>Cómo funciona Cyber4 · del log a la respuesta</h3>
        <div class=pipe>
          <div class=stage><div class=e>📥</div><h4>1 · Ingesta</h4><p>Lee los logs (web o IPsec) y ordena cada línea en campos.</p></div>
          <div class=arrow>➜</div>
          <div class=stage><div class=e>🔎</div><h4>2 · Detección</h4><p>Reglas OWASP + firmas marcan cada evento como normal o ataque.</p></div>
          <div class=arrow>➜</div>
          <div class=stage><div class=e>🧠</div><h4>3 · IA</h4><p>Isolation Forest confirma las IPs con comportamiento anómalo.</p></div>
          <div class=arrow>➜</div>
          <div class=stage><div class=e>🧩</div><h4>4 · Correlación</h4><p>Agrupa por IP en incidentes con severidad y técnica MITRE.</p></div>
          <div class=arrow>➜</div>
          <div class=stage><div class=e>🛡️</div><h4>5 · Respuesta</h4><p>Alerta, bloquea la IP y genera reglas de firewall.</p></div>
        </div>
        <p style="color:var(--mut);font-size:13px;margin-top:16px">La misma tubería corre en vivo y sobre cualquier log que subas, tanto para tráfico web como para IPsec.</p>
      </div>
    </section>
    <!-- CONSOLA -->
    <section class=sec id=s_consola>
      <div class=card><h3>Consola en vivo · peticiones entrantes (tail -f)</h3>
        <div class=console id=consoleBox></div></div>
    </section>
    <!-- MITRE -->
    <section class=sec id=s_mitre>
      <div class=card><h3>MITRE ATT&CK · técnicas observadas</h3><div class=mitreG id=mitreBox></div></div>
    </section>
  </div>
</main>
<script>
let D=null, C={}, mapReady=false, vpnLoaded=false, cur='resumen';
const TITLES={resumen:'Resumen',mapa:'Mapa de amenazas',web:'Tráfico web',vpn:'VPN / IPsec',pipe:'Cómo funciona',consola:'Consola en vivo',mitre:'MITRE ATT&CK'};
const SEV={'Crítica':'#ff5d6c','Alta':'#ffb02e','Media':'#4da3ff','Baja':'#8c9bb8'};
const q=s=>document.querySelector(s), ce=s=>document.getElementById(s);
function esc(s){return(s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
const CV=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim()||'#888';
const TT=()=>({backgroundColor:CV('--card2'),borderColor:CV('--line'),textStyle:{color:CV('--ink')}});

function go(s){
  cur=s;
  document.querySelectorAll('.ico').forEach(i=>i.classList.toggle('on',i.dataset.s===s));
  document.querySelectorAll('.sec').forEach(x=>x.classList.remove('on'));
  ce('s_'+s).classList.add('on'); ce('secTitle').textContent=TITLES[s];
  if(s==='vpn'&&!vpnLoaded){ce('vpnFrame').src='/ipsec?embed=1';vpnLoaded=true;}
  if(s==='mapa')setTimeout(initMapa,30);
  render();
  setTimeout(()=>Object.values(C).forEach(c=>{try{c.resize()}catch(e){}}),60);
}

async function tick(){
  try{const r=await fetch('/api/panel');D=await r.json();render();}catch(e){}
}
function render(){
  if(!D)return; const w=D.web, st=w.stats;
  if(cur==='resumen'){
    ce('kPet').textContent=st.procesados; ce('kAtk').textContent=st.ataques;
    ce('kInc').textContent=st.incidentes; ce('kCrit').textContent=st.criticos;
    gauge('cGauge',st.health);
    line('cTime',w.timeline);
    dona('cTipos',w.por_tipo);
    srvBox(w.activos,'srvBox');
    incList(w.incidentes.slice(0,6),'incBox');
  }
  if(cur==='mapa')updateMapa();
  if(cur==='web'){ topo(w); incList(w.incidentes,'incWeb'); actBox(w.activos); }
  if(cur==='consola')consola(w.feed);
  if(cur==='mitre')mitre(w.mitre);
}

/* ---- charts ---- */
function mk(id){if(C[id])return C[id];const el=ce(id);if(!el)return null;C[id]=echarts.init(el);return C[id];}
function gauge(id,v){const c=mk(id);if(!c)return;c.setOption({series:[{type:'gauge',min:0,max:100,radius:'96%',center:['50%','62%'],
  progress:{show:true,width:10,itemStyle:{color:v>=70?'#35d08a':v>=40?'#ffb02e':'#ff5d6c'}},
  axisLine:{lineStyle:{width:10,color:[[1,CV('--line')]]}},axisTick:{show:false},splitLine:{show:false},axisLabel:{show:false},
  pointer:{width:4,itemStyle:{color:CV('--ink')}},anchor:{show:true,size:8,itemStyle:{color:CV('--ink')}},
  detail:{valueAnimation:true,fontSize:30,color:CV('--ink'),offsetCenter:[0,'28%'],formatter:'{value}'},
  title:{show:true,offsetCenter:[0,'60%'],color:CV('--mut'),fontSize:11,formatter:'En riesgo'},data:[{value:v}]}]});}
function line(id,tl){const c=mk(id);if(!c)return;c.setOption({grid:{left:34,right:12,top:14,bottom:22},
  tooltip:Object.assign({trigger:'axis'},TT()),
  xAxis:{type:'category',data:tl.map(x=>x[0]),axisLine:{lineStyle:{color:CV('--line')}},axisLabel:{color:CV('--mut'),fontSize:10}},
  yAxis:{type:'value',splitLine:{lineStyle:{color:CV('--line')}},axisLabel:{color:CV('--mut')}},
  series:[{type:'line',smooth:true,symbol:'none',data:tl.map(x=>x[1]),areaStyle:{color:'rgba(255,93,108,.14)'},lineStyle:{color:'#ff5d6c',width:2}}]});}
function dona(id,obj){const c=mk(id);if(!c)return;const col={'Escaneo de rutas':'#4da3ff','Fuerza bruta':'#ffb02e','Rutas sensibles':'#b98bff','Explotación web':'#ff5d6c','Inyección de comandos':'#38c7b8','SSRF':'#f0a6ff'};
  const data=Object.entries(obj).map(([k,v])=>({name:k,value:v,itemStyle:{color:col[k]||'#4da3ff'}}));
  c.setOption({tooltip:Object.assign({trigger:'item'},TT()),
   legend:{type:'scroll',bottom:0,textStyle:{color:CV('--mut'),fontSize:10}},
   series:[{type:'pie',radius:['46%','72%'],center:['50%','44%'],label:{show:false},itemStyle:{borderColor:CV('--card'),borderWidth:2},
     data:data.length?data:[{name:'sin ataques',value:1,itemStyle:{color:'#24405a'}}]}]});}

function srvBox(act,box){ce(box).innerHTML=(act||[]).map(a=>{
  const col=a.estado==='Crítico'?'#ff5d6c':a.estado==='Atención'?'#ffb02e':'#35d08a';
  return `<div class=srv><div class=top2><b style="font-size:13px">🖥️ ${esc(a.nombre)}</b>
    <span class=pill style="background:${col}22;color:${col}">${a.estado}</span></div>
    <div class=m style="color:var(--mut);font-size:11.5px">${a.peticiones} pet · ${a.ataques} ataque · ${a.incidentes} inc</div>
    <div class=bar><i style="width:${a.salud}%;background:${col}"></i></div></div>`;}).join('')||'<span class=m>—</span>';}

function incList(inc,box){ce(box).innerHTML=(inc||[]).map(i=>{const col=SEV[i.sev]||'#888';
  return `<div class=inc style="border-left-color:${col}"><div style="flex:1"><b>${esc(i.ip)}</b>
    <div class=m>${i.ev} eventos · ${esc((i.tipos||[]).join(', '))} · ${esc(i.mitre)}</div></div>
    <span class=pill style="background:${col}22;color:${col}">${esc(i.sev)}</span></div>`;}).join('')||'<span class=m>Sin incidentes</span>';}

function actBox(act){ce('actBox').innerHTML=(act||[]).map(a=>{
  const col=a.estado==='Crítico'?'#ff5d6c':a.estado==='Atención'?'#ffb02e':'#35d08a';
  return `<div class=srv><div class=top2><b>🖥️ ${esc(a.nombre)}</b><span class=pill style="background:${col}22;color:${col}">${a.estado}</span></div>
   <div style="font-size:26px;font-weight:800;margin-top:4px">${a.salud}<span style="font-size:12px;color:var(--mut)"> / 100</span></div>
   <div class=m style="color:var(--mut);font-size:11.5px">${a.peticiones} pet · ${a.ataques} ataque · ${a.criticos} críticos</div></div>`;}).join('');}

function consola(feed){const b=ce('consoleBox');if(!b)return;
  b.innerHTML=(feed||[]).map(f=>`<div class="cl ${f.cat==='ataque'?'atk':'ok'}"><span class=t>${esc(f.hora)}</span>
   <span class=ip>${esc(f.ip)}</span> ${esc(f.metodo)} ${esc(f.ruta)} <b>${f.codigo}</b></div>`).join('');}

function mitre(mx){ce('mitreBox').innerHTML=(mx||[]).map(m=>`<div class="mcell ${m.observado?'on':''}">
   <div class=tac>${esc(m.tactica)}</div><div class=tec>${esc(m.tecnica)}</div><div>${esc(m.nombre)}</div>
   <div class=d>${esc(m.desc)}</div>
   <div style="margin-top:7px"><span class=pill style="background:${m.observado?'#ff5d6c22':'#24405a44'};color:${m.observado?'#ff5d6c':'#7f99b5'}">${m.observado?'Detectada':'Sin señales'}</span></div></div>`).join('');}

/* ---- topología web (SVG) ---- */
function topo(w){
  const act=w.activos&&w.activos.length?w.activos:[{nombre:'web-01',estado:'OK'},{nombre:'web-02',estado:'OK'},{nombre:'api-01',estado:'OK'},{nombre:'tienda-01',estado:'OK'}];
  const bloq=w.bloqueadas||[];
  const atks=(w.incidentes||[]).slice(0,4);
  const sy=i=>70+i*70;
  const servers=act.slice(0,4).map((a,i)=>{const col=a.estado==='Crítico'?'#ff5d6c':a.estado==='Atención'?'#ffb02e':'#35d08a';
    return `<g><rect x="760" y="${sy(i)-22}" width="150" height="44" rx="9" fill="#0c1a2a" stroke="${col}" stroke-width="1.6"/>
      <text x="784" y="${sy(i)+5}" font-size="15">🖥️</text><text x="806" y="${sy(i)+5}" fill="#dce8f6" font-size="12">${esc(a.nombre)}</text></g>
      <line x1="560" y1="150" x2="760" y2="${sy(i)}" stroke="${col}" stroke-width="1.4" opacity=".5"/>`;}).join('');
  const atkNodes=atks.map((it,k)=>{const col=SEV[it.sev]||'#ff5d6c';const x=120+k*95, y=430;
    const blocked=bloq.includes(it.ip);
    return `<line x1="${x}" y1="${y-14}" x2="330" y2="168" stroke="${blocked?'#55627a':col}" stroke-width="1.5" stroke-dasharray="5 6" class="${blocked?'':'flow'}" opacity=".8"/>
      <g><polygon points="${x},${y-12} ${x+10},${y+7} ${x-10},${y+7}" fill="${col}22" stroke="${col}" stroke-width="1.4"/>
      <text x="${x}" y="${y+22}" fill="${col}" font-size="9.5" text-anchor="middle">${esc(it.ip)}</text>
      ${blocked?`<text x="${x}" y="${y-20}" font-size="12" text-anchor="middle">🔒</text>`:''}</g>`;}).join('');
  ce('topo').innerHTML=`<svg viewBox="0 0 950 480" style="width:100%;height:auto">
    <defs><linearGradient id="tg2" x1=0 y1=0 x2=1 y2=0><stop offset=0 stop-color="#2fd4c4"/><stop offset=1 stop-color="#1aa89a"/></linearGradient></defs>
    <text x="120" y="150" font-size="26" text-anchor="middle">🌐</text><text x="120" y="182" fill="var(--mut)" font-size="12" text-anchor="middle">Internet</text>
    <line x1="150" y1="150" x2="300" y2="150" stroke="#2a3a57" stroke-width="2"/>
    <g><rect x="300" y="122" width="62" height="56" rx="10" fill="#10263a" stroke="url(#tg2)" stroke-width="1.8"/>
      <text x="331" y="157" font-size="20" text-anchor="middle">🛡️</text></g>
    <text x="331" y="198" fill="var(--mut)" font-size="12" text-anchor="middle">Firewall</text>
    <line x1="362" y1="150" x2="560" y2="150" stroke="#2a3a57" stroke-width="2"/>
    <circle cx="560" cy="150" r="5" fill="#2fd4c4"/>
    ${servers}${atkNodes}
  </svg>
  <div class=legend><span><span class=dot style="background:#35d08a"></span>Servidor sano</span>
   <span><span class=dot style="background:#ff5d6c"></span>Bajo ataque</span>
   <span>🔒 IP bloqueada (cortada en el firewall)</span></div>`;}

/* ---- mapa mundial ---- */
function initMapa(){
  if(mapReady){updateMapa();return;}
  fetch('/world.json').then(r=>r.json()).then(wj=>{
    echarts.registerMap('world',wj); C.cMapa=echarts.init(ce('cMapa'));
    C.cMapa.setOption({backgroundColor:'transparent',
      geo:{map:'world',roam:true,zoom:1.2,center:[-30,20],silent:true,
        itemStyle:{areaColor:CV('--card'),borderColor:CV('--line'),borderWidth:.6},
        emphasis:{disabled:true}},
      series:[
        {name:'arc',type:'lines',coordinateSystem:'geo',zlevel:2,polyline:false,
          effect:{show:true,period:4,trailLength:.25,symbol:'arrow',symbolSize:5,color:'#fff'},
          lineStyle:{width:1,opacity:.55,curveness:.3},data:[]},
        {name:'atk',type:'effectScatter',coordinateSystem:'geo',zlevel:3,
          rippleEffect:{brushType:'stroke',scale:3.2},symbolSize:8,data:[]},
        {name:'sede',type:'effectScatter',coordinateSystem:'geo',zlevel:4,
          rippleEffect:{scale:4.5},symbolSize:13,itemStyle:{color:CV('--teal')},
          label:{show:true,formatter:'Lima',position:'right',color:CV('--teal2'),fontSize:11},data:[]}
      ]});
    mapReady=true; updateMapa();
  });
}
function updateMapa(){
  if(!mapReady||!D||!C.cMapa)return;
  const sede=D.sede, geo=D.geo||[];
  const arcs=geo.map(g=>({coords:[[g.lon,g.lat],[sede.lon,sede.lat]],
    lineStyle:{color:SEV[g.sev]||'#4da3ff'}}));
  const pts=geo.map(g=>({name:g.pais+' · '+g.ip,value:[g.lon,g.lat,g.eventos],
    itemStyle:{color:SEV[g.sev]||'#4da3ff'}}));
  C.cMapa.setOption({series:[
    {name:'arc',data:arcs},{name:'atk',data:pts},
    {name:'sede',data:[{name:sede.nombre,value:[sede.lon,sede.lat]}]}
  ]});
}
window.addEventListener('resize',()=>Object.values(C).forEach(c=>{try{c.resize()}catch(e){}}));
/* animación de líneas de ataque de la topología */
const stl=document.createElement('style');stl.textContent='.flow{animation:dash 1s linear infinite}@keyframes dash{to{stroke-dashoffset:-22}}';document.head.appendChild(stl);
function applyTheme(t){const light=t==='light';
  document.documentElement.setAttribute('data-theme',light?'light':'dark');
  const b=ce('themeBtn'); if(b)b.textContent=light?'☀':'☾';
  try{localStorage.setItem('c4theme',light?'light':'dark')}catch(e){}
  Object.values(C).forEach(c=>{try{c.dispose()}catch(e){}}); C={}; mapReady=false;
  render(); if(cur==='mapa')setTimeout(initMapa,20);}
function toggleTheme(){applyTheme(document.documentElement.getAttribute('data-theme')==='light'?'dark':'light');}
(function(){let t='dark';try{t=localStorage.getItem('c4theme')||'dark'}catch(e){}
  document.documentElement.setAttribute('data-theme',t); const b=ce('themeBtn'); if(b)b.textContent=t==='light'?'☀':'☾';})();
tick(); setInterval(tick,2500);
</script>
</body></html>"""
