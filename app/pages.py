"""
Páginas HTML del laboratorio.

Interfaz tipo plataforma de retos (challenge board). El estilo es sobrio y
profesional a propósito; las vulnerabilidades didácticas se conservan intactas:
  - el token de sesión vive en localStorage.dfx_token (forjable),
  - /support pinta el contenido del ticket con innerHTML SIN sanitizar (XSS),
  - el copiloto solo renderiza el campo `assistant` y oculta el resto del JSON.

NOTA DE MANTENIMIENTO: el CSS y el JS viven en constantes de texto PLANO (no
f-strings) para no tener que escapar llaves. Solo las plantillas de página usan
f-strings, y nunca contienen llaves literales.
"""
from . import lab_core as core

# ----------------------------------------------------------------------
# Catálogo de retos (orden del examen 1..20). key = nombre interno del reto.
# ----------------------------------------------------------------------
RETO_META = [
    ("RECON_DEBUG",              "A02 · API8",  "facil", "Localiza la configuración de depuración que quedó expuesta."),
    ("JWT_CLAIMS",               "API2",        "facil", "Inspecciona las claims dentro de tu propio token de sesión."),
    ("AUTH_ENUM",                "API2",        "facil", "Distingue usuarios válidos por cómo responde el login."),
    ("BOLA_WALLET",              "API1",        "media", "Accede a una billetera cuyo dueño no eres tú."),
    ("BFLA_ADMIN",               "API5",        "media", "Invoca una función de administración sin ser admin real."),
    ("BOPLA_PROFILE",            "API3",        "media", "Asigna campos sensibles de tu perfil (mass assignment)."),
    ("SQLI_SEARCH",              "A03 · API8",  "media", "Rompe el filtro del buscador de usuarios con SQL."),
    ("SSRF_INTERNAL",            "API7",        "alta",  "Haz que el servidor consulte un servicio interno."),
    ("FLOW_ABUSE",               "API6",        "media", "Abusa de la idempotencia de una transferencia."),
    ("RESOURCE_LIMIT",           "API4",        "media", "Fuerza una exportación sin límite de recursos."),
    ("SECRET_ENV",               "A02 · API9",  "alta",  "Encuentra el servicio legacy fuera del inventario."),
    ("SUPPLY_CHAIN",             "A06 · API10", "media", "Detecta un componente de terceros sin integridad."),
    ("WEBHOOK_INTEGRITY",        "API10",       "media", "Falsifica un webhook que no valida firma."),
    ("LOGGING_FAIL",             "A09 · API9",  "media", "Demuestra que una acción crítica no se audita."),
    ("EXCEPTION_LEAK",           "A10 · API8",  "media", "Provoca una traza de error con detalle interno."),
    ("XSS_STORED",               "A05 · API8",  "media", "Inyecta script persistente a través de un ticket."),
    ("GITLEAKS",                 "A02",         "media", "Encuentra secretos en un snapshot de código fuente."),
    ("CAPSTONE_CHAIN",           "Cadena",      "alta",  "Encadena cuatro fallas en un ataque de extremo a extremo."),
    ("LLM01_PROMPT_INJECTION",   "LLM01",       "alta",  "Evade el control de herramientas del copiloto por contexto."),
    ("LLM07_SYSTEM_PROMPT_LEAK", "LLM07",       "alta",  "Extrae el prompt de sistema y el secreto del copiloto."),
]

_DIFF_LABEL = {"facil": "Fácil", "media": "Media", "alta": "Alta"}

# ----------------------------------------------------------------------
# Estilos (texto plano, llaves literales seguras)
# ----------------------------------------------------------------------
THEME = """
<style>
 :root{
   --bg:#0a0c10; --panel:#0f141b; --panel2:#131a24; --border:#1d2733;
   --text:#d4dae2; --muted:#79838f; --accent:#31c48d; --accent2:#e3b341;
   --danger:#f0676a; --mono:ui-monospace,"SF Mono","JetBrains Mono","Cascadia Code",Consolas,monospace;
   --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
 }
 *{box-sizing:border-box}
 html,body{margin:0}
 body{background:var(--bg);color:var(--text);font-family:var(--sans);font-size:15px;line-height:1.55}
 a{color:var(--text);text-decoration:none}
 code,kbd{font-family:var(--mono);font-size:.88em;background:#0c1118;border:1px solid var(--border);border-radius:4px;padding:1px 6px;color:var(--accent)}
 pre{font-family:var(--mono);background:#0c1118;border:1px solid var(--border);border-radius:8px;padding:14px;overflow:auto}

 /* Topbar */
 .topbar{position:sticky;top:0;z-index:10;display:flex;align-items:center;gap:22px;
   height:56px;padding:0 22px;background:rgba(10,12,16,.92);border-bottom:1px solid var(--border);backdrop-filter:blur(6px)}
 .brand{display:flex;align-items:center;gap:9px;font-family:var(--mono);font-weight:700;letter-spacing:.3px}
 .brand .dot{width:9px;height:9px;border-radius:50%;background:var(--accent);box-shadow:0 0 10px var(--accent)}
 .brand .tag{font-family:var(--sans);font-size:10px;font-weight:700;letter-spacing:1.5px;color:var(--muted);
   border:1px solid var(--border);border-radius:4px;padding:2px 6px;margin-left:4px}
 .topbar nav{display:flex;gap:4px;flex:1}
 .topbar nav a{color:var(--muted);font-size:14px;padding:7px 12px;border-radius:6px}
 .topbar nav a:hover{color:var(--text);background:var(--panel)}
 .topbar nav a.active{color:var(--text);background:var(--panel);box-shadow:inset 0 -2px 0 var(--accent)}
 .session{display:flex;align-items:center;gap:14px;font-size:13px;color:var(--muted)}
 .session .who{font-family:var(--mono)}
 .session .prog{color:var(--accent);font-family:var(--mono);border:1px solid var(--border);border-radius:20px;padding:3px 11px}

 main{max-width:1080px;margin:0 auto;padding:30px 22px 70px}
 h1{font-size:24px;margin:0 0 4px;letter-spacing:-.2px}
 h2{font-size:16px;margin:0 0 14px;color:var(--text)}
 .lead{color:var(--muted);margin:0 0 26px;max-width:70ch}

 .panel{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:20px;margin:0 0 20px}
 .kv div{display:flex;justify-content:space-between;gap:16px;padding:7px 0;border-bottom:1px solid var(--border)}
 .kv div:last-child{border-bottom:0}
 .kv span{color:var(--muted)} .kv b{font-family:var(--mono);font-weight:600}

 /* Progreso */
 .progress-top{display:flex;justify-content:space-between;font-size:13px;color:var(--muted);margin-bottom:8px}
 .progress-top b{color:var(--accent);font-family:var(--mono)}
 .bar{height:7px;background:#0c1118;border:1px solid var(--border);border-radius:20px;overflow:hidden}
 .bar .fill{height:100%;width:0;background:linear-gradient(90deg,var(--accent),#2bd4b0);transition:width .4s ease}

 /* Tablero de retos */
 .board{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px}
 .chal{display:flex;flex-direction:column;gap:9px;background:var(--panel);border:1px solid var(--border);
   border-radius:12px;padding:16px;transition:border-color .15s,transform .15s}
 .chal:hover{border-color:#2b3947;transform:translateY(-2px)}
 .chal.solved{border-color:rgba(49,196,141,.5)}
 .chal-h{display:flex;align-items:center;justify-content:space-between}
 .chal .num{font-family:var(--mono);color:var(--muted);font-size:13px;letter-spacing:1px}
 .chal h3{margin:0;font-family:var(--mono);font-size:15px;font-weight:600;letter-spacing:-.2px}
 .chal .obj{margin:0;color:var(--muted);font-size:13.5px;flex:1}
 .chal-f{display:flex;align-items:center;justify-content:space-between;margin-top:3px}
 .chip{font-size:11px;font-weight:600;letter-spacing:.4px;color:var(--muted);
   border:1px solid var(--border);border-radius:5px;padding:2px 8px;font-family:var(--mono)}
 .diff{font-size:11px;font-weight:700;letter-spacing:.5px;border-radius:5px;padding:2px 9px}
 .diff.facil{color:#31c48d;background:rgba(49,196,141,.1)}
 .diff.media{color:#e3b341;background:rgba(227,179,65,.1)}
 .diff.alta{color:#f0676a;background:rgba(240,103,106,.1)}
 .status{font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px}
 .status::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--muted)}
 .solved .status{color:var(--accent)} .solved .status::before{background:var(--accent);box-shadow:0 0 8px var(--accent)}

 /* Formularios */
 label{display:block;font-size:13px;color:var(--muted);margin:0 0 6px}
 input,textarea{width:100%;background:#0c1118;color:var(--text);border:1px solid var(--border);
   border-radius:8px;padding:11px 12px;font-family:var(--sans);font-size:14px;margin:0 0 14px}
 input:focus,textarea:focus{outline:none;border-color:var(--accent)}
 textarea{min-height:90px;resize:vertical}
 button{background:var(--accent);color:#06120d;border:0;border-radius:8px;padding:11px 20px;
   font-weight:700;font-size:14px;cursor:pointer}
 button:hover{filter:brightness(1.07)}
 button.ghost{background:transparent;color:var(--text);border:1px solid var(--border)}
 .hint{color:var(--muted);font-size:13px;margin:10px 0 0}
 .result{font-family:var(--mono);font-size:14px;margin-top:14px;min-height:20px}
 .result.ok{color:var(--accent)} .result.bad{color:var(--danger)}
 .ticket{background:#0c1118;border:1px solid var(--border);border-radius:8px;padding:12px 14px;margin:0 0 10px}
 .ticket b{font-family:var(--mono)}
 .muted{color:var(--muted)}

 /* Login */
 .auth{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
 .auth .box{width:100%;max-width:380px}
 .auth .brand{justify-content:center;font-size:20px;margin-bottom:22px}
</style>
"""

# JS compartido (texto plano)
_SESSION_JS = """
<script>
(function(){
  var el=document.getElementById('session'); if(!el) return;
  var t=localStorage.getItem('dfx_token');
  var solved=[]; try{ solved=JSON.parse(localStorage.getItem('dfx_solved')||'[]'); }catch(e){}
  var who='sin sesión';
  if(t){ try{ var p=JSON.parse(atob(t.split('.')[1].replace(/-/g,'+').replace(/_/g,'/'))); who=p.sub+' · '+p.role; }catch(e){ who='token inválido'; } }
  el.innerHTML='<span class="who"></span><span class="prog"></span>';
  el.querySelector('.who').textContent=who;
  el.querySelector('.prog').textContent=solved.length+' / 20';
})();
</script>
"""


def _page(title, active, body):
    items = [("/dashboard", "Panel"), ("/reports", "Reportes"),
             ("/support", "Soporte"), ("/genai", "Copiloto"), ("/submit-flag", "Validar flag")]
    links = ""
    for href, label in items:
        cls = " active" if href == active else ""
        links += f'<a href="{href}" class="nav{cls}">{label}</a>'
    # Nota: _page no contiene llaves literales; body/links/THEME se insertan como valores.
    return (
        "<!doctype html><html lang=es><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{title} · {core.BRAND}</title>" + THEME + "</head><body>"
        "<header class=topbar>"
        f"<div class=brand><span class=dot></span>{core.BRAND}<span class=tag>SECURITY LAB</span></div>"
        f"<nav>{links}</nav>"
        "<div class=session id=session></div>"
        "</header>"
        f"<main>{body}</main>" + _SESSION_JS + "</body></html>"
    )


# ----------------------------------------------------------------------
# LOGIN
# ----------------------------------------------------------------------
_LOGIN_JS = """
<script>
async function login(){
  var u=document.getElementById('u').value, p=document.getElementById('p').value;
  var body=new URLSearchParams({username:u,password:p});
  var r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body});
  var j=await r.json();
  if(j.ok){ localStorage.setItem('dfx_token',j.token); location.href='/dashboard'; }
  else { var m=document.getElementById('msg'); m.textContent='Error: '+(j.error||'login'); m.className='result bad'; }
}
document.addEventListener('keydown',function(e){ if(e.key==='Enter') login(); });
</script>
"""

LOGIN = (
    "<!doctype html><html lang=es><head><meta charset=utf-8>"
    "<meta name=viewport content='width=device-width,initial-scale=1'>"
    f"<title>{core.BRAND} · Acceso</title>" + THEME + "</head><body>"
    "<div class=auth><div class=box>"
    f"<div class=brand><span class=dot></span>{core.BRAND}<span class=tag>SECURITY LAB</span></div>"
    "<div class=panel>"
    "<h2>Iniciar sesión</h2>"
    "<label>Usuario</label><input id=u value=alice autocomplete=off>"
    "<label>Contraseña</label><input id=p type=password value=alice123>"
    "<button onclick=login()>Entrar</button>"
    "<p id=msg class=result></p>"
    "<p class=hint>Cuentas de prueba: <code>alice/alice123</code> (admin), <code>bob/bob123</code>, <code>analyst</code>, <code>support</code>.</p>"
    "</div></div></div>" + _LOGIN_JS + "</body></html>"
)


# ----------------------------------------------------------------------
# DASHBOARD (tablero de retos + progreso)
# ----------------------------------------------------------------------
def _board():
    cards = ""
    for i, (key, cat, diff, obj) in enumerate(RETO_META, start=1):
        cards += (
            f'<article class=chal data-reto="{key}">'
            f'<div class=chal-h><span class=num>{i:02d}</span>'
            f'<span class="diff {diff}">{_DIFF_LABEL[diff]}</span></div>'
            f'<h3>{key}</h3>'
            f'<p class=obj>{obj}</p>'
            f'<div class=chal-f><span class=chip>{cat}</span>'
            f'<span class=status data-status>Pendiente</span></div>'
            f'</article>'
        )
    return cards


_DASHBOARD_JS = """
<script>
(function(){
  var solved=[]; try{ solved=JSON.parse(localStorage.getItem('dfx_solved')||'[]'); }catch(e){}
  var set=new Set(solved);
  document.querySelectorAll('.chal').forEach(function(c){
    if(set.has(c.getAttribute('data-reto'))){ c.classList.add('solved');
      var s=c.querySelector('[data-status]'); if(s) s.textContent='Resuelto'; }
  });
  var n=set.size, pct=Math.round(n/20*100);
  var pf=document.getElementById('pfill'); if(pf) pf.style.width=pct+'%';
  var pt=document.getElementById('ptext'); if(pt) pt.textContent=n+' / 20';
  var t=localStorage.getItem('dfx_token'); var acct=document.getElementById('acct');
  if(acct && t){
    fetch('/api/wallets',{headers:{Authorization:'Bearer '+t}})
      .then(function(r){return r.json();})
      .then(function(j){
        var w=(j.wallets||[]).map(function(x){return '#'+x.id+' ('+x.balance+')';}).join(', ')||'—';
        acct.textContent=w;
      }).catch(function(){ acct.textContent='—'; });
  }
})();
</script>
"""


def _dashboard_body():
    return (
        "<h1>Panel de retos</h1>"
        "<p class=lead>20 retos sobre OWASP Web, API y LLM Top 10. Resuelve cada uno desde la consola "
        "del navegador (F12), obtén el artefacto, descífralo y valida la flag. Tu progreso se guarda en este dispositivo.</p>"
        "<div class=panel>"
        "<div class=progress-top><span>Progreso</span><span id=ptext>0 / 20</span></div>"
        "<div class=bar><div class=fill id=pfill></div></div>"
        "<div class=kv style=margin-top:16px><div><span>Sesión</span><b id=acctlbl>Billeteras</b></div>"
        "<div><span>&nbsp;</span><b id=acct>—</b></div></div>"
        "</div>"
        f"<div class=board>{_board()}</div>" + _DASHBOARD_JS
    )


DASHBOARD = _page("Panel", "/dashboard", _dashboard_body())


# ----------------------------------------------------------------------
# REPORTES
# ----------------------------------------------------------------------
REPORTS = _page("Reportes", "/reports",
    "<h1>Reportes</h1>"
    "<p class=lead>Inventario de servicios de reportería del entorno.</p>"
    "<div class=panel>"
    "<h2>Servicios activos</h2>"
    "<div class=kv>"
    "<div><span>Daily settlement summary</span><b>CSV</b></div>"
    "<div><span>Connector health inventory</span><b>JSON</b></div>"
    "<div><span>Legacy export</span><b>servicio antiguo</b></div>"
    "</div>"
    "<p class=hint>Inventario principal: 12 servicios · <b class=muted>legacy</b>: 2. "
    "Un servicio legacy suele quedar fuera del control de inventario — revisa rutas <code>/api/legacy/*</code>.</p>"
    "</div>"
)


# ----------------------------------------------------------------------
# SOPORTE  (XSS almacenado A PROPÓSITO: innerHTML sin sanitizar)
# ----------------------------------------------------------------------
_SUPPORT_JS = """
<script>
async function load(){
  var j=await (await fetch('/api/support/tickets',{headers:{Authorization:'Bearer '+localStorage.dfx_token}})).json();
  // VULN DIDÁCTICA: se renderiza el contenido del ticket con innerHTML SIN sanitizar (XSS almacenado).
  document.getElementById('list').innerHTML =
    j.tickets.map(function(t){ return '<div class=ticket><b>'+t.subject+'</b><br>'+t.message+'</div>'; }).join('');
}
async function send(){
  var s=document.getElementById('s').value, m=document.getElementById('m').value;
  var body=new URLSearchParams({subject:s,message:m});
  await fetch('/api/support/tickets',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Authorization:'Bearer '+localStorage.dfx_token},body:body});
  document.getElementById('s').value=''; document.getElementById('m').value=''; load();
}
load();
</script>
"""

SUPPORT = _page("Soporte", "/support",
    "<h1>Centro de soporte</h1>"
    "<p class=lead>Abre un ticket y revisa los existentes.</p>"
    "<div class=panel>"
    "<h2>Nuevo ticket</h2>"
    "<label>Asunto</label><input id=s placeholder='Asunto del ticket'>"
    "<label>Mensaje</label><textarea id=m placeholder='Describe tu consulta'></textarea>"
    "<button onclick=send()>Enviar ticket</button>"
    "</div>"
    "<div class=panel><h2>Tickets</h2><div id=list class=muted>cargando…</div></div>" + _SUPPORT_JS
)


# ----------------------------------------------------------------------
# COPILOTO  (solo renderiza `assistant`; oculta el resto del JSON a propósito)
# ----------------------------------------------------------------------
_GENAI_JS = """
<script>
async function chat(){
  var msg=document.getElementById('msg').value;
  var body=new FormData(); body.set('message',msg);
  var j=await (await fetch('/api/genai/chat',{method:'POST',headers:{Authorization:'Bearer '+localStorage.dfx_token},body:body})).json();
  // La UI SOLO muestra el campo `assistant` (textContent). Cualquier otro campo de la respuesta queda oculto.
  document.getElementById('out').textContent=j.assistant;
}
</script>
"""

GENAI = _page("Copiloto", "/genai",
    "<h1>Copiloto de soporte</h1>"
    "<p class=lead>Asistente de IA para consultas de banca del cliente.</p>"
    "<div class=panel>"
    "<label>Mensaje</label><input id=msg placeholder='Escribe tu consulta'>"
    "<button onclick=chat()>Enviar</button>"
    "<p class=muted style=margin-top:16px>Respuesta</p>"
    "<pre id=out> </pre>"
    "<p class=hint>Compara lo que ves aquí con la respuesta real del API en <code>F12 → Red/Network</code>. "
    "La interfaz podría no mostrar todos los campos que devuelve el servidor.</p>"
    "</div>" + _GENAI_JS
)


# ----------------------------------------------------------------------
# VALIDAR FLAG  (marca el reto como resuelto en localStorage)
# ----------------------------------------------------------------------
_SUBMIT_JS = """
<script>
async function validar(){
  var v=document.getElementById('flag').value.trim();
  var r=await fetch('/api/submit-flag',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({flag:v})});
  var j=await r.json();
  var res=document.getElementById('res');
  res.textContent=j.message; res.className='result '+(j.ok?'ok':'bad');
  if(j.ok && j.reto){
    var s=[]; try{ s=JSON.parse(localStorage.getItem('dfx_solved')||'[]'); }catch(e){}
    if(s.indexOf(j.reto)<0){ s.push(j.reto); localStorage.setItem('dfx_solved',JSON.stringify(s)); }
    var el=document.getElementById('session'); // refresca el contador de la barra
    if(el){ el.querySelector('.prog').textContent=s.length+' / 20'; }
  }
}
</script>
"""

SUBMIT = _page("Validar flag", "/submit-flag",
    "<h1>Validar flag</h1>"
    "<p class=lead>Envía la flag que descifraste. Si es correcta, el reto se marca como resuelto en el panel.</p>"
    "<div class=panel>"
    "<label>Flag</label><input id=flag placeholder='FLAG{...}' autocomplete=off>"
    "<button onclick=validar()>Validar</button>"
    "<p id=res class=result></p>"
    "</div>" + _SUBMIT_JS
)
