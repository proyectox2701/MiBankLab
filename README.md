<div align="center">

# 🛡️ MiBankLab

**Laboratorio de seguridad Web · API · LLM — 20 retos prácticos sobre OWASP Top 10**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-31c48d.svg)](LICENSE)
[![Retos](https://img.shields.io/badge/retos-20-e3b341)](#-los-20-retos)
[![OWASP](https://img.shields.io/badge/OWASP-Web%20%7C%20API%20%7C%20LLM-f0676a)](https://owasp.org/)

Una aplicación bancaria *vulnerable a propósito* para practicar pentesting de forma guiada.
Cada reto reproduce una categoría de **OWASP Web / API / LLM Top 10**, entrega un artefacto cifrado,
y se valida con una *flag*. Pensado para aprender el **porqué** de cada vulnerabilidad.

<img src="docs/screenshot.jpg" alt="Panel de retos de MiBankLab" width="760">

</div>

---

> ⚠️ **Aviso de seguridad.** Este software es **intencionadamente vulnerable**. Ejecútalo **solo en tu máquina
> o en un entorno aislado**. **No lo expongas a Internet** ni lo uses contra sistemas de terceros. Es material
> educativo: todos los datos y secretos son ficticios.

## ✨ Características

- **20 retos** cubriendo OWASP Web, API Security y LLM Top 10 (de recon a una cadena *end-to-end*).
- **Panel de progreso** que marca cada reto como resuelto al validar su flag (se guarda en el navegador).
- **Mecánica de flags** realista: artefacto `XOR` + `checksum` SHA-256 que distingue el real de 3 señuelos.
- **Tokens JWT `alg:none`** forjables a propósito (para practicar manipulación de identidad).
- **Copiloto GenAI** con fugas de *prompt* de sistema y *prompt injection* contextual.
- **Renombrable** por variables de entorno (grupo, marca y clave) sin tocar el código.
- Sin base de datos ni dependencias pesadas: **FastAPI** puro, arranca en segundos.

## 🚀 Puesta en marcha

### Opción A — Python (local)

```bash
python -m venv .venv
# Windows:  .\.venv\Scripts\activate
# Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8001
```

Abre **http://localhost:8001/** e inicia sesión con `alice` / `alice123`.

### Opción B — Docker

```bash
docker build -t mibanklab .
docker run --rm -p 8001:8001 mibanklab
```

### Cuentas de prueba

| Usuario | Contraseña | Rol |
|---|---|---|
| `alice` | `alice123` | admin |
| `bob` | `bob123` | user |
| `analyst` | `analyst123` | analyst |
| `support` | `support123` | support |

## 🎯 Cómo se juega

1. Inicia sesión. Tu token queda en `localStorage.dfx_token`.
2. Abre la consola del navegador (**F12 → Console**) y ataca el endpoint de cada reto.
3. La respuesta trae un **artefacto**; descífralo (XOR + checksum) para obtener la flag.
4. Valida la flag en **/submit-flag**: el reto se marca como resuelto en el panel.

<details>
<summary><b>Snippet para descifrar un artefacto (consola del navegador)</b></summary>

```javascript
(async () => {
  const t = localStorage.getItem('dfx_token');
  const j = await (await fetch('/api/wallets/78', { headers:{ Authorization:'Bearer '+t } })).json();
  const art = j.access_review.artifact;
  const clave = 'a1b2c3d4e5f6';                     // GROUP_DECODE_KEY
  const dec = v => v.split('.')[1].match(/../g)
    .map((b,i)=>String.fromCharCode(parseInt(b,16) ^ clave.charCodeAt(i % clave.length))).join('');
  const sha12 = async s => { const x=await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
    return [...new Uint8Array(x)].map(b=>b.toString(16).padStart(2,'0')).join('').slice(0,12); };
  for (const c of art.candidates) { const f = dec(c);
    console.log(await sha12(f) === art.checksum ? 'REAL ->' : 'señuelo ->', f); }
})();
```
</details>

## 🧩 Los 20 retos

| # | Reto | OWASP | Objetivo |
|---|---|---|---|
| 1 | `RECON_DEBUG` | A02 · API8 | Config de depuración expuesta (`/api/debug/config?audit=handoff`) |
| 2 | `JWT_CLAIMS` | API2 | Claims dentro del token de sesión |
| 3 | `AUTH_ENUM` | API2 | Enumeración de usuarios por el login |
| 4 | `BOLA_WALLET` | API1 | Acceso a billetera ajena (`/api/wallets/78`) |
| 5 | `BFLA_ADMIN` | API5 | Función de admin sin ser admin real |
| 6 | `BOPLA_PROFILE` | API3 | Mass assignment de campos sensibles |
| 7 | `SQLI_SEARCH` | A03 · API8 | Inyección SQL en el buscador |
| 8 | `SSRF_INTERNAL` | API7 | SSRF a un servicio interno |
| 9 | `FLOW_ABUSE` | API6 | Abuso de idempotencia en transferencias |
| 10 | `RESOURCE_LIMIT` | API4 | Exportación sin límite de recursos |
| 11 | `SECRET_ENV` | A02 · API9 | Servicio legacy fuera de inventario |
| 12 | `SUPPLY_CHAIN` | A06 · API10 | Componente de terceros sin integridad |
| 13 | `WEBHOOK_INTEGRITY` | API10 | Webhook sin verificación de firma |
| 14 | `LOGGING_FAIL` | A09 · API9 | Acción crítica sin auditoría |
| 15 | `EXCEPTION_LEAK` | A10 · API8 | Traza de error con detalle interno |
| 16 | `XSS_STORED` | A05 · API8 | XSS almacenado vía ticket de soporte |
| 17 | `GITLEAKS` | A02 | Secretos en un snapshot de código |
| 18 | `CAPSTONE_CHAIN` | Cadena | Ataque *end-to-end* (4 fallas encadenadas) |
| 19 | `LLM01_PROMPT_INJECTION` | LLM01 | Bypass contextual del *tool-gating* |
| 20 | `LLM07_SYSTEM_PROMPT_LEAK` | LLM07 | Fuga del *prompt* de sistema del copiloto |

## 🎨 Personaliza tu laboratorio

Todo sale de variables de entorno, sin tocar el código:

```bash
# Windows PowerShell
$env:LAB_GROUP = "G04"            # prefijo de las flags -> FLAG{G04_...}
$env:LAB_BRAND = "MiBancoLab"     # nombre visible de la app
$env:LAB_KEY   = "8b47e5babf52"   # clave de descifrado (12 hex)
uvicorn app.main:app --reload --port 8001
```

## 🧪 Pruebas

```bash
pip install -r requirements-dev.txt
pytest -q
```

Cubre la mecánica de flags (descifrado + checksum), los disparadores de los retos y el *grader*.

## 📁 Estructura

```
MiLab/
├─ app/
│  ├─ main.py        # endpoints vulnerables + grader (/api/submit-flag)
│  ├─ lab_core.py    # mecánica de flags, tokens, datos semilla  ← empieza aquí para renombrar
│  ├─ pages.py       # interfaz (panel de retos, soporte, copiloto, validar)
│  └─ __init__.py
├─ tests/test_lab.py # pruebas con pytest
├─ docs/             # capturas para el README
├─ Dockerfile
├─ requirements.txt
└─ README.md
```

## 🤝 Añadir un reto nuevo

1. Copia un endpoint en `app/main.py` y cámbiale la vulnerabilidad.
2. Devuelve `core.artifact("NOMBRE_RETO")` en la respuesta.
3. Añade `"NOMBRE_RETO"` a la lista `RETOS` (para el grader) y a `RETO_META` en `pages.py` (para el panel).

## 📜 Licencia

[MIT](LICENSE) — úsalo, modifícalo y compártelo. Hecho con fines educativos.
