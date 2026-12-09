import json
import os

import pytest

from enterprisewifiaudit import _wifi as wifi
from enterprisewifiaudit import _wificap as cap
from enterprisewifiaudit import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def frames(name="wifi_lab.pcap"):
    return [f for f in (cap.decode(*p) for p in cap.read_file(os.path.join(DATA, name))) if f]


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", LAB, "-q", "-o", str(out), "--format", "json"] + list(argv)) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def checks(report):
    return sorted({f["check"] for f in report["findings"]})


def test_lab_peap_login(tmp_path):
    r = run(tmp_path)
    row = r["results"][0]
    assert row["ssid"] == "CORP-EAP" and row["methods"] == "PEAP" and row["tls"] == "TLS 1.2"
    assert row["server_cert"] == "radius.lab.local" and row["result"] == "success"
    assert row["identity"] == "a***e@lab.local"
    assert checks(r) == ["eap-identity-cleartext", "eap-self-signed"]


def test_show_identity(tmp_path):
    r = run(tmp_path, "--show-secrets")
    assert r["results"][0]["identity"] == "alice@lab.local"


def test_mask_and_anonymous():
    assert cli.mask_identity("CORP\\jdoe", False) == "CORP\\j**e"
    assert cli.anonymous("anonymous@corp.local") and cli.anonymous("CORP\\anonymous") and not cli.anonymous("jdoe@corp.local")


def eap(code, ident, typ=None, data=b""):
    body = bytes([code, ident]) + (len(data) + 4 + (1 if typ else 0)).to_bytes(2, "big") + (bytes([typ]) if typ else b"") + data
    return b"\x01\x00" + len(body).to_bytes(2, "big") + body


def dataframe(to_ds, sta, ap, payload):
    from enterprisewifiaudit import _dot11 as d11
    fl = 0x01 if to_ds else 0x02
    a1, a2 = (ap, sta) if to_ds else (sta, ap)
    raw = bytes([0x08, fl]) + b"\x00\x00" + bytes.fromhex(a1.replace(":", "")) + bytes.fromhex(a2.replace(":", "")) + \
        bytes.fromhex(ap.replace(":", "")) + b"\x00\x00" + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + payload
    return d11.parse_frame(raw)


def test_weak_method_leap():
    sta, ap = "00:aa:bb:cc:dd:01", "00:11:22:33:44:55"
    fr = [dataframe(True, sta, ap, eap(2, 1, 1, b"CORP\\bob")), dataframe(False, sta, ap, eap(1, 2, 17, b"\x01\x00\x08" + b"x" * 8)),
          dataframe(False, sta, ap, eap(3, 2))]
    findings, rows = cli.analyse(fr, {}, False)
    assert rows[0]["methods"] == "LEAP" and rows[0]["result"] == "success"
    got = {f.check: f.severity for f in findings}
    assert got == {"eap-identity-cleartext": "medium", "eap-weak-method": "critical"}


def test_two_logins_two_sessions():
    sta, ap = "00:aa:bb:cc:dd:01", "00:11:22:33:44:55"
    fr = [dataframe(True, sta, ap, eap(2, 1, 1, b"anonymous")), dataframe(False, sta, ap, eap(4, 1)),
          dataframe(True, sta, ap, eap(2, 1, 1, b"anonymous")), dataframe(False, sta, ap, eap(4, 1))]
    assert len(cli.sessions(fr)) == 2


def test_default_certificate_rule():
    out = []
    cli.cert_findings("h", {"subject": "CN=Example Server Certificate", "issuer": "CN=Example Certificate Authority",
                            "self_signed": False, "expired": True, "key": "RSA", "bits": 1024, "signature": "sha1WithRSAEncryption",
                            "not_after": "2020-01-01"}, 2, lambda *a: out.append(a[0]))
    assert sorted(out) == ["eap-cert-expired", "eap-cert-weak-key", "eap-cert-weak-signature", "eap-default-certificate"]


def test_probe_needs_wpa_supplicant(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda x: None)
    with pytest.raises(SystemExit):
        cli.main(["--probe", "CORP", "--probe-interface", "wlan1", "-q"])
