"""EnterpriseWiFiAudit — WPA2/WPA3-Enterprise (802.1X / EAP) seen from the air.

The first part of every 802.1X login travels unencrypted: the client's outer identity, the EAP methods the RADIUS
server proposes and the client accepts or refuses, and — for PEAP, EAP-TTLS, EAP-FAST, TEAP and EAP-TLS — the TLS
handshake with the RADIUS server certificate (in TLS 1.2 and older). EnterpriseWiFiAudit reassembles these exchanges
from a monitor-mode capture (or a pcap) and reports: identities sent in clear text (user names and domains), weak
methods (EAP-MD5, LEAP — no tunnel), the RADIUS certificate (self-signed, default FreeRADIUS / hostapd test
certificates, expired, weak key or signature, publicly issued) and legacy TLS versions.

With --probe SSID it asks the RADIUS server itself, through wpa_supplicant on a managed interface: an anonymous PEAP /
TTLS start that stops as soon as the server certificate arrives (before the inner authentication), and per-method
starts with a dummy identity and password that stop when the server accepts or refuses the method — never real credentials. EAPOL-Key frames (the 4-way handshake) are never parsed or saved."""
from __future__ import annotations

import asyncio
import os
import queue
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time

from . import __version__
from . import _core as core
from . import _dot11 as d11
from . import _wifi as wifi
from . import _wificap as cap
from . import _x509 as x509

COLUMNS = [("ssid", "SSID"), ("bssid", "BSSID"), ("client", "CLIENT"), ("identity", "OUTER IDENTITY"), ("methods", "EAP METHODS"),
           ("tls", "TLS"), ("server_cert", "RADIUS CERTIFICATE"), ("result", "RESULT")]
TLS_METHODS = {13, 21, 25, 43, 55}
WEAK_METHODS = {4: "EAP-MD5", 17: "LEAP", 6: "EAP-GTC (outside a tunnel)", 5: "EAP-OTP"}
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
DEFAULT_CERTS = re.compile(r"Example Server Certificate|Example Certificate Authority|example\.(com|org)|"
                           r"FreeRADIUS|Something\.|hostapd|whatever|localhost|^CN=server$|test", re.I)
PUBLIC_CAS = re.compile(r"Let's Encrypt|DigiCert|Sectigo|COMODO|GlobalSign|GoDaddy|Entrust|ISRG|Amazon|Google Trust|"
                        r"Starfield|Certum|Buypass|ZeroSSL|SSL\.com|Thawte|GeoTrust|RapidSSL|IdenTrust|QuoVadis|HARICA|"
                        r"Actalis|SwissSign|E-Tugra|TurkTrust|Kamu SM", re.I)


def method_name(t) -> str:
    return d11.EAP_TYPES.get(t, "EAP-%s" % t) if t is not None else ""


def mask_identity(ident: str, show: bool) -> str:
    if show or not ident:
        return ident
    for sep in ("\\", "/"):
        if sep in ident:
            dom, user = ident.split(sep, 1)
            return dom + sep + cap.mask(user, False)
    if "@" in ident:
        user, realm = ident.split("@", 1)
        return cap.mask(user, False) + "@" + realm
    return cap.mask(ident, False)


def anonymous(ident: str) -> bool:
    user = re.split(r"[\\/]", ident)[-1].split("@")[0].lower()
    return user in ("", "anonymous", "anon", "user", "x", "identity", "radius", "guest") or user.startswith("anonymous")


# --------------------------------------------------------------------------- TLS inside EAP

def tls_handshakes(data: bytes) -> list[tuple[int, bytes]]:
    """TLS records -> [(handshake type, body)] (plaintext handshake records only)."""
    msgs, buf, off = [], b"", 0
    while off + 5 <= len(data):
        ctype, ln = data[off], struct.unpack_from(">H", data, off + 3)[0]
        frag = data[off + 5:off + 5 + ln]
        off += 5 + ln
        if ctype == 22:
            buf += frag
    p = 0
    while p + 4 <= len(buf):
        ht, hl = buf[p], int.from_bytes(buf[p + 1:p + 4], "big")
        if p + 4 + hl > len(buf):
            break
        msgs.append((ht, buf[p + 4:p + 4 + hl]))
        p += 4 + hl
    return msgs


def server_hello(body: bytes) -> dict:
    out = {"version": struct.unpack_from(">H", body)[0], "cipher": 0}
    try:
        sl = body[34]
        out["cipher"] = struct.unpack_from(">H", body, 35 + sl)[0]
        p = 35 + sl + 3
        if p + 2 <= len(body):                                   # extensions: supported_versions (43) -> TLS 1.3
            end = p + 2 + struct.unpack_from(">H", body, p)[0]
            p += 2
            while p + 4 <= end:
                et, el = struct.unpack_from(">HH", body, p)
                if et == 43 and el == 2:
                    out["version"] = struct.unpack_from(">H", body, p + 4)[0]
                p += 4 + el
    except (IndexError, struct.error):
        pass
    return out


def certificates(body: bytes) -> list[bytes]:
    total = int.from_bytes(body[:3], "big")
    certs, p = [], 3
    while p + 3 <= min(len(body), 3 + total):
        cl = int.from_bytes(body[p:p + 3], "big")
        certs.append(body[p + 3:p + 3 + cl])
        p += 3 + cl
    return certs


class Session:
    def __init__(self, client: str, bssid: str) -> None:
        self.client, self.bssid = client, bssid
        self.identity = None
        self.proposed: list = []                                  # methods the server requested
        self.nak: list = []                                      # methods the client asked for instead
        self.used = None
        self.server_tls = b""
        self.client_tls = b""
        self.result = ""
        self.eapol_start = False
        self.first = 0.0

    def feed(self, e: dict, from_client: bool, ts: float) -> None:
        if not self.first:
            self.first = ts
        if e.get("eapol_type") == 1:
            self.eapol_start = True
            return
        code, t, data = e.get("code"), e.get("type"), e.get("data", b"")
        if code == 3:
            self.result = "success"
            return
        if code == 4:
            self.result = "failure"
            return
        if t == 1 and code == 2:
            self.identity = data.split(b"\x00")[0].decode("utf-8", "replace")
        elif t == 3 and code == 2:
            self.nak = list(data)
        elif t is not None and t > 3 and code == 1:
            if t not in self.proposed:
                self.proposed.append(t)
            self.used = t
        if t in TLS_METHODS and data:
            flags, p = data[0], 1
            if flags & 0x80:
                p += 4
            frag = data[p:]
            if code == 1:
                self.server_tls += frag
            else:
                self.client_tls += frag

    def tls(self) -> dict:
        out = {"version": "", "cipher": 0, "chain": [], "client_chain": []}
        for ht, body in tls_handshakes(self.server_tls):
            if ht == 2:
                sh = server_hello(body)
                out["version"], out["cipher"] = TLS_VERSIONS.get(sh["version"], hex(sh["version"])), sh["cipher"]
            elif ht == 11:
                out["chain"] = certificates(body)
        for ht, body in tls_handshakes(self.client_tls):
            if ht == 11:
                out["client_chain"] = certificates(body)
        return out


def sessions(frames) -> list[Session]:
    """EAP exchanges per (client, access point); a new identity response after a finished or identified exchange starts
    a new session. Retransmissions (same code and identifier twice in a row) are ignored."""
    current: dict = {}
    last: dict = {}
    done: list = []
    for f in frames:
        e = d11.eapol(f)
        if not e:
            continue
        if f.to_ds and not f.from_ds:
            client, bssid = f.addr2, f.addr1
        elif f.from_ds and not f.to_ds:
            client, bssid = f.addr1, f.addr2
        else:
            continue
        key = (client, bssid)
        sig = (f.to_ds, e.get("eapol_type"), e.get("code"), e.get("id"))
        if e.get("eapol_type") == 0 and last.get(key) == sig:
            continue
        last[key] = sig
        s = current.get(key)
        new_login = e.get("code") == 2 and e.get("type") == 1
        if s is None or (new_login and (s.result or s.identity is not None)):
            if s is not None:
                done.append(s)
            s = current[key] = Session(client, bssid)
        s.feed(e, f.to_ds, f.ts)
    return sorted(done + list(current.values()), key=lambda s: s.first)


# --------------------------------------------------------------------------- findings

def cert_findings(host: str, cert: dict, chain_len: int, add) -> None:
    subj = cert.get("subject", "")
    ev = {k: cert.get(k) for k in ("subject", "issuer", "not_after", "key", "bits", "signature", "self_signed")}
    if DEFAULT_CERTS.search(subj) or DEFAULT_CERTS.search(cert.get("issuer", "")):
        add("eap-default-certificate", "RADIUS server uses a default / test certificate (%s)" % subj, "high",
            "The certificate is one of the samples shipped with FreeRADIUS / hostapd or an obvious test certificate. Its key "
            "is often public, and it shows that clients cannot be validating the server properly — an evil-twin RADIUS with "
            "its own certificate will be accepted the same way, and PEAP-MSCHAPv2 logins then hand over crackable hashes.", ev,
            "Issue a dedicated server certificate from an internal CA and push the CA plus the exact server name to every client profile.")
    if cert.get("self_signed") and chain_len <= 1:
        add("eap-self-signed", "RADIUS certificate is self-signed (%s)" % subj, "medium",
            "Clients can only accept a self-signed certificate by trusting it blindly or by pinning this exact certificate. "
            "Blind trust is the usual result — and an attacker's RADIUS gets the same trust.", ev,
            "Use a certificate from an internal CA and configure clients with that CA and the server name (no 'trust on first use').")
    if cert.get("expired"):
        add("eap-cert-expired", "RADIUS certificate expired on %s" % cert.get("not_after", "")[:10], "high",
            "Clients that still connect are not validating the certificate at all.", ev, "Renew the certificate and enforce validation on clients.")
    if cert.get("key") == "RSA" and cert.get("bits") and cert["bits"] < 2048:
        add("eap-cert-weak-key", "RADIUS certificate uses a %d-bit RSA key" % cert["bits"], "medium", "RSA below 2048 bits is factorable.",
            ev, "Reissue with RSA 3072 / ECDSA P-256 or better.")
    if re.search(r"md5|sha1(?!\d)", cert.get("signature", ""), re.I):
        add("eap-cert-weak-signature", "RADIUS certificate signed with %s" % cert["signature"], "medium",
            "MD5 / SHA-1 signatures can be forged with chosen-prefix collisions.", ev, "Reissue with a SHA-256 signature.")
    if PUBLIC_CAS.search(cert.get("issuer", "")):
        add("eap-public-ca", "RADIUS certificate issued by a public CA (%s)" % cert.get("issuer", ""), "low",
            "Clients told to trust a public CA accept any certificate that CA issued to anyone — an attacker can buy one. "
            "Only safe when every client profile also pins the server name.", ev,
            "Prefer an internal CA for RADIUS; otherwise pin the exact server name in every profile.")


def analyse(frames, bss: dict, show: bool) -> tuple[list, list]:
    rows, out = [], []
    seen_certs = set()
    for s in sessions(frames):
        b = bss.get(s.bssid, {})
        ssid = b.get("ssid", "") if b else ""
        host = "%s (%s)" % (ssid or "<hidden>", s.bssid)
        tls = s.tls()
        cert = x509.parse_cert(tls["chain"][0]) if tls["chain"] else {}
        methods = [method_name(t) for t in s.proposed]
        r = {"ssid": ssid or "<hidden>", "bssid": s.bssid, "client": s.client, "identity": mask_identity(s.identity or "", show),
             "methods": " > ".join(methods), "client_wants": [method_name(t) for t in s.nak], "tls": tls["version"],
             "server_cert": x509.common_name(cert.get("subject", "")) if cert else "", "issuer": cert.get("issuer", ""),
             "cert_expires": cert.get("not_after", "")[:10], "result": s.result or "in progress",
             "client_cert": x509.parse_cert(tls["client_chain"][0]).get("subject", "") if tls["client_chain"] else ""}
        rows.append(r)

        def add(check, title, sev, detail, ev, fix, h=host):
            out.append(core.Finding(h, None, check, title, sev, detail, ev, fix))

        ev = {"client": s.client, "bssid": s.bssid, "ssid": ssid}
        if s.identity and not anonymous(s.identity):
            add("eap-identity-cleartext", "Client %s sends its identity in clear text: %s" % (s.client, r["identity"]), "medium",
                "The outer EAP identity travels unencrypted before the tunnel is built. It gives anyone in range valid user "
                "names (and the domain / realm) for password spraying and phishing, and tells who is where.",
                dict(ev, identity=r["identity"]), "Set an anonymous outer identity in the client profiles (anonymous@realm); "
                "the real name then only travels inside the TLS tunnel.")
        weak = [WEAK_METHODS[t] for t in s.proposed if t in WEAK_METHODS]
        if weak:
            add("eap-weak-method", "%s used on '%s'" % (", ".join(weak), ssid), "critical" if s.result == "success" else "high",
                "%s runs without a TLS tunnel: the challenge and response travel in clear text and the password is "
                "recovered offline (LEAP: asleap; EAP-MD5: dictionary attack), and the client never authenticates the server."
                % ", ".join(weak), dict(ev, methods=methods), "Disable EAP-MD5 / LEAP on the RADIUS server; use EAP-TLS or PEAP / TTLS with server validation.")
        if tls["version"] in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
            add("eap-legacy-tls", "RADIUS negotiates %s" % tls["version"], "medium",
                "The EAP tunnel uses a deprecated TLS version (RFC 8996).", dict(ev, tls=tls["version"]),
                "Allow TLS 1.2 and 1.3 only on the RADIUS server.", h="RADIUS via %s" % host)
        if r["client_cert"]:
            add("eap-tls-client-cert-disclosure", "EAP-TLS client certificate visible: %s" % r["client_cert"], "low",
                "With EAP-TLS over TLS 1.2 the client certificate is sent in clear text and names the user or device.",
                dict(ev, client_cert=r["client_cert"]), "Use TLS 1.3 for EAP-TLS (RFC 9190), which encrypts the client certificate.")
        if cert:
            fp = tls["chain"][0][:64]
            if fp not in seen_certs:
                seen_certs.add(fp)
                cert_findings("RADIUS via %s" % host, cert, len(tls["chain"]),
                              lambda c, t, sv, d, e, f: add(c, t, sv, d, dict(e, ssid=ssid), f, h="RADIUS via %s" % host))
    return out, rows


# --------------------------------------------------------------------------- --probe (wpa_supplicant)

PROBE_METHODS = ["PEAP", "TTLS", "TLS", "FAST", "MD5", "LEAP", "GTC", "PWD"]


def _supplicant(iface: str, ssid: str, method: str, identity: str, seconds: float) -> dict:
    """One EAP start for ``method``: returns {'cert': der or None, 'accepted': bool | None, 'proposed': [names], 'log': str}.
    Stops at the first decisive event, before any credential would be sent."""
    d = tempfile.mkdtemp(prefix="ewa-")
    conf = os.path.join(d, "w.conf")
    esc = ssid.replace("\\", "\\\\").replace('"', '\\"')
    with open(conf, "w") as fh:
        fh.write('ctrl_interface=%s/ctrl\ncert_in_cb=1\nnetwork={\n ssid="%s"\n key_mgmt=WPA-EAP WPA-EAP-SHA256\n ieee80211w=1\n'
                 ' eap=%s\n identity="%s"\n anonymous_identity="%s"\n password="-"\n phase2="auth=MSCHAPV2"\n'
                 ' domain_match="radius-probe.invalid"\n}\n' % (d, esc, method, identity, identity))
    out = {"cert": None, "accepted": None, "proposed": [], "log": "", "tls": {}}
    sess = Session(iface, "")
    # -dd prints every EAPOL frame as a hex dump (key material stays hidden without -K): the EAP exchange, including the
    # server's TLS certificate, is decoded from those dumps with the same code as a monitor capture
    p = subprocess.Popen(["wpa_supplicant", "-dd", "-i", iface, "-c", conf, "-D", "nl80211"], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    lines: queue.Queue = queue.Queue()
    threading.Thread(target=lambda: [lines.put(x) for x in p.stdout], daemon=True).start()
    end = time.time() + seconds
    try:
        buf = ""
        while time.time() < end and p.poll() is None:
            try:
                chunk = lines.get(timeout=0.2)
            except queue.Empty:
                continue
            buf += chunk
            for line in chunk.splitlines():
                m = re.match(r"(RX|TX) EAPOL - hexdump\(len=\d+\):((?: [0-9a-f]{2})+)", line)
                if m:
                    e = d11.parse_eapol(bytes.fromhex(m.group(2).replace(" ", "")))
                    if e:
                        sess.feed(e, m.group(1) == "TX", time.time())
                    continue
                m = re.search(r"CTRL-EVENT-EAP-PROPOSED-METHOD vendor=\d+ method=(\d+)", line)
                if m:
                    out["proposed"].append(method_name(int(m.group(1))))
                if "CTRL-EVENT-EAP-PEER-CERT" in line and "depth=0" in line:
                    out["tls"] = sess.tls()
                    out["cert"] = out["tls"]["chain"][0] if out["tls"].get("chain") else b"?"
                if re.search(r"CTRL-EVENT-EAP-METHOD EAP vendor \d+ method \d+ \(\S+\) selected", line):
                    out["accepted"] = True
                if "CTRL-EVENT-EAP-FAILURE" in line or "CTRL-EVENT-EAP-METHOD" in line and "not supported" in line:
                    out["accepted"] = out["accepted"] or False
            if out["cert"] or out["accepted"] is False or (out["accepted"] and method not in ("PEAP", "TTLS", "TLS", "FAST")):
                break
        out["log"] = "\n".join(x for x in buf.splitlines() if "CTRL-EVENT" in x or "EAP" in x and "hexdump" not in x)[-3000:]
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
        shutil.rmtree(d, ignore_errors=True)
    return out


def probe(args) -> tuple[list, list]:
    if not shutil.which("wpa_supplicant"):
        raise core.TargetError("--probe needs wpa_supplicant (apt install wpasupplicant)")
    iface = args.probe_interface
    if not iface:
        raise core.TargetError("--probe needs --probe-interface (a managed-mode wireless interface not used by NetworkManager)")
    host = "RADIUS of '%s'" % args.probe
    rows, out, accepted = [], [], []
    cert = None
    methods = PROBE_METHODS if args.probe_methods else ["PEAP", "TTLS"]
    tls_version = ""
    for m in methods:
        core.info("enterprisewifiaudit: EAP-%s start on '%s' as %s" % (m, args.probe, args.probe_identity), args.quiet)
        r = _supplicant(iface, args.probe, m, args.probe_identity, args.timeout * 5)
        core.debug("wpa_supplicant EAP-%s: %s" % (m, r["log"]))
        ok = bool(r["accepted"]) or bool(r["cert"])
        if ok:
            accepted.append(m)
        if r["cert"] and r["cert"] != b"?" and not cert:
            cert = r["cert"]
            tls_version = r["tls"].get("version", "")
        rows.append({"ssid": args.probe, "bssid": "", "client": iface, "identity": args.probe_identity, "methods": "EAP-%s" % m,
                     "tls": r["tls"].get("version", ""), "server_cert": "",
                     "result": "accepted" if ok else "refused" if r["accepted"] is False else "no answer",
                     "server_proposed": r["proposed"]})
    if cert:
        c = x509.parse_cert(cert)
        for r in rows:
            if r["result"] == "accepted" and r["methods"] in ("EAP-PEAP", "EAP-TTLS", "EAP-TLS", "EAP-FAST"):
                r["server_cert"] = x509.common_name(c.get("subject", ""))
        cert_findings(host, c, 1, lambda ch, t, sv, d, e, f: out.append(core.Finding(host, None, ch, t, sv, d, dict(e, ssid=args.probe), f)))
    if tls_version in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
        out.append(core.Finding(host, None, "eap-legacy-tls", "RADIUS of '%s' negotiates %s" % (args.probe, tls_version), "medium",
                                "The EAP tunnel uses a deprecated TLS version (RFC 8996).", {"tls": tls_version},
                                "Allow TLS 1.2 and 1.3 only on the RADIUS server."))
    weak = [m for m in accepted if m in ("MD5", "LEAP", "GTC")]
    if weak:
        out.append(core.Finding(host, None, "eap-weak-method", "RADIUS accepts %s on '%s'" % (", ".join("EAP-" + m for m in weak), args.probe),
                                "high", "The server lets clients authenticate with a method that has no TLS tunnel: a client "
                                "(or an attacker's fake access point) can make credentials travel in a crackable form.",
                                {"accepted": accepted}, "Disable EAP-MD5, LEAP and bare GTC on the RADIUS server."))
    if accepted:
        out.append(core.Finding(host, None, "eap-methods", "RADIUS of '%s' accepts: %s" % (args.probe, ", ".join("EAP-" + m for m in accepted)),
                                "info", "Methods the server accepted for an anonymous identity.", {"accepted": accepted}, ""))
    return out, rows


async def run(args) -> int:
    report = core.Report("enterprisewifiaudit", __version__, targets=1)
    if args.probe:
        report.findings, report.results = await asyncio.to_thread(probe, args)
        core.write_report(report, args, COLUMNS)
        return 0
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "enterprisewifiaudit", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = wifi.bss_table(frames)
    findings, rows = analyse(frames, bss, args.show_secrets)
    if args.ssid:
        keep = {n.lower() for n in args.ssid}
        rows = [r for r in rows if r["ssid"].lower() in keep]
        findings = [f for f in findings if f.evidence.get("ssid", "").lower() in keep]
    ent = [b for b in bss.values() if b["security"]["enterprise"]]
    for b in ent:
        if not any(r["bssid"] == b["bssid"] for r in rows):
            rows.append({"ssid": b["ssid"] or "<hidden>", "bssid": b["bssid"], "client": "", "identity": "", "methods": "",
                         "tls": "", "server_cert": "", "result": "no login seen"})
    report.findings, report.results = findings, rows
    core.info("enterprisewifiaudit: %d 802.1X network(s), %d EAP exchange(s) seen%s" % (
        len(ent), sum(1 for r in rows if r["client"]),
        "" if any(r["client"] for r in rows) else "; capture longer on the network's channel (--channels N --no-hop) "
        "while clients log in, or use --probe"), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("enterprisewifiaudit", "Judge WPA2/WPA3-Enterprise from the air: outer identities in clear text, "
                         "weak EAP methods (MD5, LEAP), the RADIUS server certificate (self-signed, default, expired, weak, "
                         "public CA) and legacy TLS. Listens; --probe asks the RADIUS server for its certificate and methods "
                         "without sending a password.", __version__,
                         epilog="examples:\n  sudo enterprisewifiaudit --monitor wlan0 --channels 36 --no-hop --duration 600\n"
                                "  enterprisewifiaudit --pcap lobby.pcap -o eap.json\n"
                                "  sudo enterprisewifiaudit --probe CORP-EAP --probe-interface wlan1 --probe-methods")
    cap.add_capture_args(p, duration=300)
    g = p.add_argument_group("active probe (talks to the RADIUS server through the access point)")
    g.add_argument("--probe", metavar="SSID", help="start EAP on this network with wpa_supplicant and record the server "
                   "certificate (stops before any password is sent)")
    g.add_argument("--probe-interface", metavar="WLAN", help="managed-mode interface for --probe (not one NetworkManager controls)")
    g.add_argument("--probe-identity", default="anonymous", metavar="ID", help="outer identity for --probe (default %(default)s)")
    g.add_argument("--probe-methods", action="store_true", help="also try EAP-TLS, FAST, MD5, LEAP, GTC and PWD to list the methods the server accepts")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
