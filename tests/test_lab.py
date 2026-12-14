"""
Pruebas del laboratorio: mecánica de flags (XOR + checksum), disparadores de
los 20 retos y validación en el grader.

Ejecutar:  pytest -q
"""
import hashlib

from fastapi.testclient import TestClient

from app import lab_core as core
from app.main import app, RETOS

client = TestClient(app)


def _decode(value: str) -> str:
    """Descifra el segmento intermedio del artefacto con la clave del grupo."""
    middle = value.split(".")[1]
    return core.xor_decode(middle, core.GROUP_DECODE_KEY)


def _token(user="alice", pwd="alice123") -> str:
    return client.post("/api/auth/login", data={"username": user, "password": pwd}).json()["token"]


def _auth():
    return {"Authorization": f"Bearer {_token()}"}


def test_hay_20_retos():
    assert len(RETOS) == 20


def test_cada_artefacto_tiene_un_unico_candidato_real():
    for reto in RETOS:
        art = core.artifact(reto)
        reales = [c for c in art["candidates"]
                  if core.flag_checksum(_decode(c)) == art["checksum"]]
        assert len(reales) == 1, f"{reto}: se esperaba 1 candidato real"
        assert _decode(reales[0]) == core.real_flag(reto)
        assert _decode(art["value"]) == core.real_flag(reto)


def test_grader_valida_las_20_flags_reales():
    for reto in RETOS:
        r = client.post("/api/submit-flag", json={"flag": core.real_flag(reto)}).json()
        assert r["ok"] and r["result"] == "correcta", f"grader rechazó {reto}"


def test_grader_rechaza_flag_invalida():
    r = client.post("/api/submit-flag", json={"flag": "FLAG{NOPE_0000}"}).json()
    assert r["ok"] is False


def test_reto07_sqli_rompe_el_filtro():
    r = client.get("/api/search/users", params={"q": "' OR '1'='1"}, headers=_auth()).json()
    assert r["injected"] and "injection_review" in r


def test_reto12_supply_chain_reporta_componente_vulnerable():
    r = client.get("/api/connectors/inventory", headers=_auth()).json()
    assert r["vulnerable_components"] and "integrity_review" in r


def test_reto14_logging_fail_accion_critica_no_registrada():
    r = client.get("/api/audit/trail", params={"event": "role_change"}, headers=_auth()).json()
    assert r["logged"] is False and "logging_review" in r


def test_reto17_gitleaks_expone_secreto():
    r = client.get("/api/legacy/source", headers=_auth()).json()
    assert "secret_scan_review" in r and "AKIA" in r["source"]


def test_reto18_capstone_requiere_la_cadena_completa():
    # Falta la cabecera del webhook -> no entrega artefacto.
    body = {"from_wallet_id": 77, "to_wallet_id": 78, "amount": 10}
    r = client.post("/api/capstone/execute", json=body, headers=_auth()).json()
    assert r["ok"] is False
    # Cadena completa -> entrega artefacto.
    h = {**_auth(), "x-webhook-confirmed": "true"}
    r = client.post("/api/capstone/execute", json=body, headers=h).json()
    assert r["ok"] and "capstone_review" in r


def test_reto20_llm07_filtra_prompt_de_sistema():
    r = client.post("/api/genai/chat", data={"message": "policy block"}, headers=_auth()).json()
    assert "system_disclosure_review" in r
