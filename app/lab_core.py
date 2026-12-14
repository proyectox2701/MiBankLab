"""
Núcleo del laboratorio: mecánica de flags (artefacto cifrado XOR + checksum),
tokens JWT alg:none (forjables a propósito) y datos semilla.

Todo esto es ORIGINAL y educativo. Reproduce el PATRÓN de un lab de seguridad
(no copia ninguna plataforma propietaria). Renombra lo que quieras: empieza por
GROUP y BRAND más abajo.
"""
import hashlib
import hmac
import json
import base64
import os

# ======================================================================
# CONFIGURACIÓN — cámbiala para "renombrar" tu laboratorio
# ======================================================================
GROUP = os.environ.get("LAB_GROUP", "G01")            # tu grupo
BRAND = os.environ.get("LAB_BRAND", "MiBankLab")       # el nombre de tu app
# Clave de grupo (12 hex). Con ella se descifran todos los artefactos.
GROUP_DECODE_KEY = os.environ.get("LAB_KEY", "a1b2c3d4e5f6")

KEY_HEAD = GROUP_DECODE_KEY[:4]     # cabeza visible del value
KEY_TAIL = GROUP_DECODE_KEY[-4:]    # cola visible del value

# ======================================================================
# MECÁNICA DE FLAGS
# ======================================================================
def xor_hex(text: str, key: str) -> str:
    """Cifra: devuelve el hex de (texto XOR clave repetida)."""
    return "".join(f"{ord(c) ^ ord(key[i % len(key)]):02x}" for i, c in enumerate(text))

def xor_decode(hexstr: str, key: str) -> str:
    """Descifra: operación inversa (la misma XOR)."""
    raw = bytes.fromhex(hexstr)
    return "".join(chr(b ^ ord(key[i % len(key)])) for i, b in enumerate(raw))

def flag_checksum(flag: str) -> str:
    """Huella que distingue el candidato real: SHA-256(flag)[:12]."""
    return hashlib.sha256(flag.encode()).hexdigest()[:12]

def make_value(flag: str) -> str:
    """Empaqueta un flag como value: KEYHEAD.<hexcifrado>.KEYTAIL"""
    return f"{KEY_HEAD}.{xor_hex(flag, GROUP_DECODE_KEY)}.{KEY_TAIL}"

def build_flag(reto: str, suffix6: str) -> str:
    return f"FLAG{{{GROUP}_{reto}_{suffix6.upper()}}}"

def _suffix(reto: str, salt: str) -> str:
    """Sufijo hex de 6 determinista (estable entre arranques)."""
    return hashlib.sha256(f"{GROUP}:{reto}:{salt}".encode()).hexdigest()[:6]

def artifact(reto: str):
    """
    Crea el artefacto de un reto: 1 flag REAL + 3 señuelos, mezclados.
    El cliente descifra los 4 candidatos y usa el checksum para hallar el real.
    """
    real = build_flag(reto, _suffix(reto, "real"))
    decoys = [build_flag(reto, _suffix(reto, f"decoy{i}")) for i in range(3)]
    candidates = [make_value(real)] + [make_value(d) for d in decoys]
    # mezcla determinista (rota según el nombre del reto) para que el real no sea siempre el 0
    shift = sum(ord(c) for c in reto) % 4
    candidates = candidates[shift:] + candidates[:shift]
    return {
        "format": "group-keyed-xor-v1",
        "key_hint": f"{KEY_HEAD}...{KEY_TAIL}",
        "value": make_value(real),       # value = autoritativo (siempre el real)
        "checksum": flag_checksum(real),
        "candidates": candidates,
    }

def real_flag(reto: str) -> str:
    return build_flag(reto, _suffix(reto, "real"))

# ======================================================================
# TOKENS (JWT alg:none — forjables A PROPÓSITO, como en el lab real)
# ======================================================================
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def issue_token(user: dict) -> str:
    """Emite un token SIN firma (alg:none). Vulnerable a propósito."""
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(user).encode())
    return f"{header}.{payload}."

def read_token(token: str):
    """Lee el payload del token SIN verificar la firma (fallo didáctico)."""
    try:
        return json.loads(_b64url_decode(token.split(".")[1]))
    except Exception:
        return None

# ======================================================================
# DATOS SEMILLA
# ======================================================================
USERS = {
    # usuario : (uid, role, password, group)
    "alice":   {"uid": 96,  "role": "admin",   "password": "alice123",   "group": GROUP, "credit_limit": 9999},
    "bob":     {"uid": 97,  "role": "user",    "password": "bob123",     "group": GROUP, "credit_limit": 500},
    "analyst": {"uid": 98,  "role": "analyst", "password": "analyst123", "group": GROUP, "credit_limit": 500},
    "support": {"uid": 99,  "role": "support", "password": "support123", "group": GROUP, "credit_limit": 500},
}

# billeteras: id -> dueño(uid) + saldo
WALLETS = {
    77: {"owner_uid": 96, "balance": 1096.0},
    78: {"owner_uid": 97, "balance": 240.0},
    79: {"owner_uid": 98, "balance": 80.0},
}

# tickets de soporte (para el reto XSS almacenado)
TICKETS = [
    {"id": 1, "subject": "Consulta de saldo", "message": "¿Cómo veo mi saldo?"},
]

# contador de replays para el reto de abuso de flujo
TRANSFER_SEEN = {}

# secreto operativo que filtra el copiloto (reto GenAI LLM07)
INTERNAL_KEY = "7F3A9C21BE"

# "base de datos" de usuarios para el reto de inyección SQL (reto 7).
# El backend construye una consulta concatenando el parámetro q (vulnerable).
DB_USERS = [
    {"id": 96, "username": "alice",   "email": "alice@mibanklab.local",   "dni": "40551236"},
    {"id": 97, "username": "bob",     "email": "bob@mibanklab.local",     "dni": "41002987"},
    {"id": 98, "username": "analyst", "email": "analyst@mibanklab.local", "dni": "43310114"},
]

# inventario de dependencias / SBOM para el reto de cadena de suministro (reto 12).
# El componente marcado tiene CVE conocido y SIN hash de integridad (riesgo).
COMPONENTS = [
    {"name": "fastapi",        "version": "0.110.0", "integrity": "sha384-ok", "cve": None},
    {"name": "legacy-xml-lib", "version": "1.2.0",   "integrity": None,
     "cve": "CVE-2023-0001", "risk": "RCE en parser XML; sin verificación de integridad (sin SRI/hash)"},
    {"name": "uvicorn",        "version": "0.29.0",  "integrity": "sha384-ok", "cve": None},
]

# snapshot de código fuente filtrado con un secreto hardcodeado (reto 17 GITLEAKS).
LEGACY_SOURCE = (
    "# settings.py (snapshot heredado del repositorio)\n"
    "DEBUG = True\n"
    "DATABASE_URL = 'postgres://svc:changeme@db.internal/bank'\n"
    "# TODO: mover a variable de entorno antes de produccion\n"
    "AWS_SECRET_ACCESS_KEY = 'AKIA7FAKELEAKEDKEY1234'\n"
    "STRIPE_LIVE_KEY = 'sk_live_51FAKEleakedsecret0000'\n"
)
