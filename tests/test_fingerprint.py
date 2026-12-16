from __future__ import annotations

from datetime import datetime, timezone

from app.adapters.siem.base import NormalizedAlert
from app.ingestion.fingerprint import compute_fingerprint


def _alert(rule, **entities):
    return NormalizedAlert(
        source_id="x",
        client_id="c1",
        rule_name=rule,
        severity="high",
        timestamp=datetime.now(timezone.utc),
        entities=entities,
    )


def test_same_rule_same_entities_same_case():
    a = _alert("Accès au processus LSASS", host="WS5", user="bob", process="a.exe")
    b = _alert("accès au processus lsass ", host="ws5", user="BOB", process="b.exe")
    assert compute_fingerprint(a) == compute_fingerprint(b)


def test_credential_rules_ignore_process_but_not_host():
    a = _alert("Accès au processus LSASS", host="ws5", user="bob")
    b = _alert("Accès au processus LSASS", host="ws6", user="bob")
    assert compute_fingerprint(a) != compute_fingerprint(b)


def test_psexec_rules_key_on_process():
    a = _alert(
        "PsExec : services.exe lance cmd.exe",
        host="ws6",
        user="SYSTEM",
        process="cmd.exe",
    )
    b = _alert(
        "PsExec : services.exe lance cmd.exe",
        host="ws6",
        user="SYSTEM",
        process="evil.exe",
    )
    assert compute_fingerprint(a) != compute_fingerprint(b)


def test_tenants_never_share_cases():
    a = _alert("Exécution de whoami", host="ws5")
    b = _alert("Exécution de whoami", host="ws5")
    b.client_id = "c2"
    assert compute_fingerprint(a) != compute_fingerprint(b)
