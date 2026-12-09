"""IEEE 802.11 decoding for passive wireless audits: radiotap, the MAC header, management frames and their information
elements (SSID, rates, DS, country, RSN / WPA, RSNX, WPS, HT / VHT / HE / EHT, mobility domain, RM, extended capabilities,
vendor elements), EAPOL / EAP in data frames, plus a BSS table that merges beacons and probe responses.

Only what an auditor needs to judge a network: nothing here parses EAPOL-Key frames or extracts key material."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

LINK_IEEE80211, LINK_PRISM, LINK_RADIOTAP, LINK_PPI = 105, 119, 127, 192

# --------------------------------------------------------------------------- suites

CIPHERS = {0: "group", 1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 6: "BIP-CMAC-128", 7: "no-group-traffic",
           8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256", 11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256", 7: "TDLS", 8: "SAE",
        9: "FT-SAE", 10: "AP-PeerKey", 11: "802.1X-SuiteB", 12: "802.1X-SuiteB-192", 13: "FT-802.1X-SHA384",
        14: "FILS-SHA256", 15: "FILS-SHA384", 16: "FT-FILS-SHA256", 17: "FT-FILS-SHA384", 18: "OWE", 19: "FT-PSK-SHA384",
        20: "PSK-SHA384", 22: "802.1X-SHA384", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY"}
ENTERPRISE_AKMS = {"802.1X", "FT-802.1X", "802.1X-SHA256", "802.1X-SuiteB", "802.1X-SuiteB-192", "FT-802.1X-SHA384",
                   "FILS-SHA256", "FILS-SHA384", "FT-FILS-SHA256", "FT-FILS-SHA384", "802.1X-SHA384"}
PSK_AKMS = {"PSK", "FT-PSK", "PSK-SHA256", "FT-PSK-SHA384", "PSK-SHA384"}
SAE_AKMS = {"SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"}

# vendor element OUIs that name the chipset / AP vendor (a hint: OEMs reuse chipsets)
VENDOR_IE = {b"\x00\x40\x96": "Cisco", b"\x00\x0b\x86": "Aruba", b"\x00\x13\x92": "Ruckus", b"\x00\x18\x0a": "Meraki",
             b"\x00\x10\x18": "Broadcom", b"\x00\x03\x7f": "Qualcomm Atheros", b"\x00\x0c\xe7": "MediaTek",
             b"\x00\xe0\x4c": "Realtek", b"\x00\x17\xf2": "Apple", b"\x00\x09\x0f": "Fortinet", b"\x00\x0c\x42": "MikroTik",
             b"\x00\x15\x6d": "Ubiquiti", b"\x8c\xfd\xf0": "Qualcomm"}

# --------------------------------------------------------------------------- helpers


def mac(b: bytes) -> str:
    return ":".join("%02x" % x for x in b)


def locally_administered(m: str) -> bool:
    try:
        return bool(int(m[:2], 16) & 0x02)
    except ValueError:
        return False


def freq_to_channel(f: int) -> int:
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if f == 5935:
        return 2
    if 5955 <= f <= 7115:
        return (f - 5950) // 5
    if 5000 <= f <= 5925:
        return (f - 5000) // 5
    return 0


def band_of(freq: int = 0, channel: int = 0) -> str:
    if freq:
        return "2.4" if freq < 2500 else "5" if freq < 5935 else "6"
    if channel:
        return "2.4" if channel <= 14 else "5"
    return ""


def channel_to_freq(ch: int, band: str = "") -> int:
    if band == "6":
        return 5935 if ch == 2 else 5950 + 5 * ch
    if band == "2.4" or (not band and ch <= 14):
        return 2484 if ch == 14 else 2407 + 5 * ch
    return 5000 + 5 * ch


# --------------------------------------------------------------------------- radiotap

# field: (alignment, size) for radiotap present bits 0..27 (bit 28 TLVs and later are not walked)
_RT = {0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1), 6: (1, 1), 7: (2, 2), 8: (2, 2), 9: (2, 2),
       10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1), 14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1), 18: (4, 8),
       19: (1, 3), 20: (4, 8), 21: (2, 12), 22: (8, 12), 23: (2, 12), 24: (2, 12), 25: (2, 6), 26: (1, 0), 27: (2, 4)}


@dataclass
class Radio:
    freq: int = 0
    signal: Optional[int] = None
    fcs: bool = False
    bad_fcs: bool = False


def radiotap(fr: bytes) -> tuple[Radio, bytes]:
    """-> (radio info, 802.11 frame without radiotap and FCS)."""
    if len(fr) < 8 or fr[0] != 0:
        raise ValueError("not radiotap")
    ln = struct.unpack_from("<H", fr, 2)[0]
    words, off = [], 4
    while True:
        w = struct.unpack_from("<I", fr, off)[0]
        words.append(w)
        off += 4
        if not w & 0x80000000:
            break
    r = Radio()
    first = words[0]
    pos = off
    for bit in range(28):
        if not first & (1 << bit):
            continue
        align, size = _RT[bit]
        pos += (align - pos % align) % align
        if pos + size > ln:
            break
        if bit == 1:
            flags = fr[pos]
            r.fcs, r.bad_fcs = bool(flags & 0x10), bool(flags & 0x40)
        elif bit == 3:
            r.freq = struct.unpack_from("<H", fr, pos)[0]
        elif bit == 5:
            r.signal = struct.unpack_from("<b", fr, pos)[0]
        elif bit == 18 and not r.freq:
            r.freq = struct.unpack_from("<H", fr, pos + 4)[0]
        pos += size
    body = fr[ln:]
    if r.fcs and len(body) >= 4:
        body = body[:-4]
    return r, body


def ppi(fr: bytes) -> tuple[Radio, bytes]:
    ln = struct.unpack_from("<H", fr, 2)[0]
    r = Radio()
    off = 8
    while off + 4 <= ln:
        t, fl = struct.unpack_from("<HH", fr, off)
        if t == 2 and fl >= 20:                                     # 802.11-Common
            r.freq = struct.unpack_from("<H", fr, off + 4 + 10)[0]
            r.signal = struct.unpack_from("<b", fr, off + 4 + 18)[0]
        off += 4 + fl
    return r, fr[ln:]


def unwrap(fr: bytes, linktype: int) -> tuple[Radio, bytes]:
    if linktype == LINK_RADIOTAP:
        return radiotap(fr)
    if linktype == LINK_PPI:
        return ppi(fr)
    if linktype == LINK_PRISM and len(fr) >= 144:
        return Radio(), fr[144:]
    return Radio(), fr


# --------------------------------------------------------------------------- MAC header

MGMT, CTRL, DATA = 0, 1, 2
ASSOC_REQ, ASSOC_RESP, REASSOC_REQ, PROBE_REQ, PROBE_RESP, BEACON, DISASSOC, AUTH, DEAUTH, ACTION = 0, 1, 2, 4, 5, 8, 10, 11, 12, 13


@dataclass
class Frame:
    type: int
    subtype: int
    flags: int
    addr1: str
    addr2: str = ""
    addr3: str = ""
    body: bytes = b""
    radio: Radio = field(default_factory=Radio)
    ts: float = 0.0

    @property
    def protected(self) -> bool:
        return bool(self.flags & 0x40)

    @property
    def to_ds(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def from_ds(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def bssid(self) -> str:
        if self.type == MGMT:
            return self.addr3
        if self.to_ds and not self.from_ds:
            return self.addr1
        if self.from_ds and not self.to_ds:
            return self.addr2
        return self.addr3


def parse_frame(wlan: bytes, radio: Optional[Radio] = None, ts: float = 0.0) -> Optional[Frame]:
    if len(wlan) < 10:
        return None
    fc, flags = wlan[0], wlan[1]
    ftype, sub = (fc >> 2) & 3, fc >> 4
    if fc & 3:                                                       # protocol version must be 0
        return None
    f = Frame(ftype, sub, flags, mac(wlan[4:10]), radio=radio or Radio(), ts=ts)
    if ftype == CTRL:
        return f
    if len(wlan) < 24:
        return None
    f.addr2, f.addr3 = mac(wlan[10:16]), mac(wlan[16:22])
    hdr = 24
    if ftype == DATA:
        if f.to_ds and f.from_ds:
            hdr += 6
        if sub & 0x08:                                               # QoS data
            hdr += 2
        if flags & 0x80 and sub & 0x08:                              # +HTC
            hdr += 4
    elif flags & 0x80:                                               # management +HTC (order bit)
        hdr += 4
    f.body = wlan[hdr:]
    return f


# --------------------------------------------------------------------------- information elements

def elements(b: bytes) -> list[tuple[int, bytes]]:
    out, off = [], 0
    while off + 2 <= len(b):
        eid, ln = b[off], b[off + 1]
        if off + 2 + ln > len(b):
            break
        out.append((eid, b[off + 2:off + 2 + ln]))
        off += 2 + ln
    return out


def _suites(b: bytes, off: int, names: dict, oui: bytes) -> tuple[list, int]:
    n = struct.unpack_from("<H", b, off)[0]
    off += 2
    out = []
    for _ in range(n):
        o, t = b[off:off + 3], b[off + 3]
        out.append(names.get(t, "%d" % t) if o == oui else "%s-%d" % (o.hex(), t))
        off += 4
    return out, off


def parse_rsn(b: bytes, oui: bytes = b"\x00\x0f\xac") -> dict:
    """RSN element (or the WPA1 vendor element body after its 4-byte OUI / type, with oui 00:50:f2)."""
    out = {"version": struct.unpack_from("<H", b)[0], "group": "", "pairwise": [], "akm": [], "mfpr": False, "mfpc": False,
           "group_mgmt": "", "pmkid_count": 0, "caps": 0}
    off = 2
    try:
        if off + 4 <= len(b):
            g = b[off:off + 4]
            out["group"] = CIPHERS.get(g[3], "%d" % g[3]) if g[:3] == oui else "%s-%d" % (g[:3].hex(), g[3])
            off += 4
        if off + 2 <= len(b):
            out["pairwise"], off = _suites(b, off, CIPHERS, oui)
        if off + 2 <= len(b):
            out["akm"], off = _suites(b, off, AKMS, oui)
        if off + 2 <= len(b):
            caps = struct.unpack_from("<H", b, off)[0]
            out["caps"] = caps
            out["mfpr"], out["mfpc"] = bool(caps & 0x40), bool(caps & 0x80)
            off += 2
        if off + 2 <= len(b):
            out["pmkid_count"] = struct.unpack_from("<H", b, off)[0]
            off += 2 + 16 * out["pmkid_count"]
        if off + 4 <= len(b):
            g = b[off:off + 4]
            out["group_mgmt"] = CIPHERS.get(g[3], "%d" % g[3]) if g[:3] == oui else g.hex()
    except (struct.error, IndexError):
        pass
    if not out["pairwise"] and out["group"]:
        out["pairwise"] = [out["group"]]
    if not out["akm"]:
        out["akm"] = ["802.1X"]
    return out


WPS_ATTRS = {0x104A: "version", 0x1044: "state", 0x1057: "locked", 0x1041: "selected_registrar", 0x1012: "password_id",
             0x1053: "sr_methods", 0x1008: "methods", 0x103B: "response_type", 0x1047: "uuid", 0x1021: "manufacturer",
             0x1023: "model", 0x1024: "model_number", 0x1042: "serial", 0x1054: "device_type", 0x1011: "device_name",
             0x103C: "rf_bands", 0x1049: "vendor_ext"}
WPS_METHODS = [(0x0001, "USB"), (0x0002, "Ethernet"), (0x0004, "Label"), (0x0008, "Display"), (0x0010, "External NFC"),
               (0x0020, "Internal NFC"), (0x0040, "NFC Interface"), (0x0080, "Push Button"), (0x0100, "Keypad"),
               (0x0280, "Virtual Push Button"), (0x0480, "Physical Push Button"), (0x2008, "Virtual Display PIN"),
               (0x4008, "Physical Display PIN")]


def parse_wps(b: bytes) -> dict:
    out: dict = {}
    off = 0
    while off + 4 <= len(b):
        t, ln = struct.unpack_from(">HH", b, off)
        v = b[off + 4:off + 4 + ln]
        off += 4 + ln
        name = WPS_ATTRS.get(t)
        if not name:
            continue
        if name in ("manufacturer", "model", "model_number", "serial", "device_name"):
            out[name] = v.decode("utf-8", "replace").strip("\x00 ")
        elif name == "version" and v:
            out["version"] = "%d.%d" % (v[0] >> 4, v[0] & 0x0F)
        elif name in ("state", "locked", "selected_registrar", "response_type", "rf_bands") and v:
            out[name] = v[0]
        elif name in ("methods", "sr_methods", "password_id") and len(v) >= 2:
            out[name] = struct.unpack(">H", v[:2])[0]
        elif name == "uuid":
            out["uuid"] = v.hex()
        elif name == "device_type" and len(v) >= 8:
            out["device_type"] = "%d-%s-%d" % (struct.unpack(">H", v[:2])[0], v[2:6].hex(), struct.unpack(">H", v[6:8])[0])
        elif name == "vendor_ext" and v[:3] == b"\x00\x37\x2a":     # WFA vendor extension: subelement 0 = Version2
            p = 3
            while p + 2 <= len(v):
                sid, sl = v[p], v[p + 1]
                if sid == 0 and sl >= 1:
                    out["version2"] = "%d.%d" % (v[p + 2] >> 4, v[p + 2] & 0x0F)
                p += 2 + sl
    if "version2" in out:
        out["version"] = out["version2"]
    return out


def wps_methods(m: int) -> list[str]:
    """Config Methods bitmap -> names; the WPS 2.0 virtual / physical variants include their base bit."""
    names = [n for bit, n in WPS_METHODS if m & bit == bit]
    for base, sub in (("Display", ("Virtual Display PIN", "Physical Display PIN")), ("Push Button", ("Virtual Push Button", "Physical Push Button"))):
        if any(x in names for x in sub) and base in names:
            names.remove(base)
    return names


PIN_METHODS = {"Label", "Display", "Keypad", "Virtual Display PIN", "Physical Display PIN"}


ACCESS_NETWORK = {0: "private", 1: "private with guest access", 2: "chargeable public", 3: "free public", 4: "personal device",
                  5: "emergency services only", 14: "test", 15: "wildcard"}


def parse_ies(b: bytes) -> dict:
    """Everything a BSS announces, from a beacon / probe response / association request body."""
    ie: dict = {"ssid": None, "rates": [], "channel": 0, "country": "", "rsn": None, "wpa": None, "rsnx": 0, "wps": None,
                "ht": False, "vht": False, "he": False, "eht": False, "width": 20, "ft": False, "rm": False, "btm": False,
                "interworking": False, "hs20": False, "passpoint": None, "access_network": None, "roaming_oi": [], "owe_transition": None, "p2p": False, "vendors": [], "wmm": False,
                "bss_load": None, "mesh": False, "multi_link": False, "six_ghz": False}
    for eid, v in elements(b):
        if eid == 0 and ie["ssid"] is None:
            ie["ssid"] = v
        elif eid in (1, 50):
            ie["rates"] += [(x & 0x7F) / 2 for x in v]
        elif eid == 3 and v:
            ie["channel"] = v[0]
        elif eid == 7 and len(v) >= 2:
            ie["country"] = v[:2].decode("ascii", "replace")
        elif eid == 11 and len(v) >= 5:
            ie["bss_load"] = {"stations": struct.unpack_from("<H", v)[0], "utilization": round(v[2] * 100 / 255)}
        elif eid == 45:
            ie["ht"] = True
            if len(v) >= 2 and struct.unpack_from("<H", v)[0] & 0x02:
                ie["width"] = max(ie["width"], 40)
        elif eid == 48 and len(v) >= 2:
            ie["rsn"] = parse_rsn(v)
        elif eid == 54:
            ie["ft"] = True
        elif eid == 61 and len(v) >= 2:
            if not ie["channel"]:
                ie["channel"] = v[0]
            if v[1] & 0x04:
                ie["width"] = max(ie["width"], 40)
        elif eid == 70:
            ie["rm"] = True
        elif eid == 107:
            ie["interworking"] = True
            if v:
                ie["access_network"] = {"type": ACCESS_NETWORK.get(v[0] & 0x0F, "type %d" % (v[0] & 0x0F)), "internet": bool(v[0] & 0x10)}
        elif eid == 111 and len(v) >= 2:
            n1, n2 = v[1] & 0x0F, v[1] >> 4
            ois, p = [], 2
            for n in (n1, n2):
                if n and p + n <= len(v):
                    ois.append(v[p:p + n].hex())
                    p += n
            ie["roaming_oi"] = ois
        elif eid == 113 or eid == 114:
            ie["mesh"] = True
        elif eid == 127 and len(v) >= 3:
            ie["btm"] = bool(v[2] & 0x08)                             # bit 19: BSS transition (802.11v)
        elif eid == 191:
            ie["vht"] = True
        elif eid == 192 and v:
            if v[0] == 1:
                ie["width"] = max(ie["width"], 160 if len(v) >= 3 and v[2] and abs(v[2] - v[1]) == 8 else 80)
            elif v[0] in (2, 3):
                ie["width"] = max(ie["width"], 160)
        elif eid == 244 and v:
            ie["rsnx"] = v[0] | (v[1] << 8 if len(v) > 1 else 0)
        elif eid == 255 and v:
            ext = v[0]
            if ext == 35:
                ie["he"] = True
            elif ext == 36 and len(v) >= 7:
                ie["he"] = True
                params = v[1] | (v[2] << 8) | (v[3] << 16)
                if params & 0x020000 and len(v) >= 7:                 # 6 GHz operation information present
                    ie["six_ghz"] = True
            elif ext == 59:
                ie["six_ghz"] = True
            elif ext in (106, 108):
                ie["eht"] = True
                if ext == 106 and len(v) >= 2 and v[1] & 0x01 and len(v) >= 7:
                    ie["width"] = max(ie["width"], {0: 20, 1: 40, 2: 80, 3: 160, 4: 320}.get(v[6] & 0x07, 20))
            elif ext == 107:
                ie["multi_link"] = True
        elif eid == 221 and len(v) >= 4:
            oui, t = v[:3], v[3]
            if oui == b"\x00\x50\xf2" and t == 1 and len(v) >= 6:
                ie["wpa"] = parse_rsn(v[4:], b"\x00\x50\xf2")
            elif oui == b"\x00\x50\xf2" and t == 2:
                ie["wmm"] = True
            elif oui == b"\x00\x50\xf2" and t == 4:
                ie["wps"] = parse_wps(v[4:])
            elif oui == b"\x50\x6f\x9a" and t == 28:
                p = 4
                if len(v) >= p + 7:
                    sl = v[p + 6]
                    ie["owe_transition"] = {"bssid": mac(v[p:p + 6]), "ssid": v[p + 7:p + 7 + sl].decode("utf-8", "replace")}
            elif oui == b"\x50\x6f\x9a" and t == 9:
                ie["p2p"] = True
            elif oui == b"\x50\x6f\x9a" and t == 16:
                ie["hs20"] = True
                conf = v[4] if len(v) >= 5 else 0
                ie["passpoint"] = {"release": (conf >> 4) + 1, "dgaf_disabled": bool(conf & 0x01)}
            elif oui in VENDOR_IE and VENDOR_IE[oui] not in ie["vendors"]:
                ie["vendors"].append(VENDOR_IE[oui])
    return ie


def generation(ie: dict, band: str) -> str:
    if ie.get("eht"):
        return "Wi-Fi 7 (802.11be)"
    if ie.get("he"):
        return "Wi-Fi 6E (802.11ax)" if band == "6" else "Wi-Fi 6 (802.11ax)"
    if ie.get("vht"):
        return "Wi-Fi 5 (802.11ac)"
    if ie.get("ht"):
        return "Wi-Fi 4 (802.11n)"
    rates = ie.get("rates") or []
    if band == "5":
        return "802.11a"
    if rates and max(rates) <= 11:
        return "802.11b"
    return "802.11g" if rates else ""


# --------------------------------------------------------------------------- security summary

def security(ie: dict, privacy: bool) -> dict:
    """{'label': 'WPA2-PSK', 'family': ..., 'akm': [...], 'pairwise': [...], 'group': ..., 'pmf': 'required' | 'optional' |
    'off', 'wpa1': bool, 'wep': bool, 'open': bool, 'h2e': bool, 'transition': bool, 'owe': bool}"""
    rsn, wpa = ie.get("rsn"), ie.get("wpa")
    s = {"label": "", "akm": [], "pairwise": [], "group": "", "pmf": "off", "wpa1": bool(wpa), "wpa2": bool(rsn), "wep": False,
         "open": False, "h2e": bool(ie.get("rsnx", 0) & 0x20), "sae_pk": bool(ie.get("rsnx", 0) & 0x40), "transition": False,
         "owe": False, "enterprise": False, "psk": False, "sae": False}
    if not rsn and not wpa:
        if privacy:
            s.update(label="WEP", wep=True)
        else:
            s.update(label="Open", open=True)
        return s
    akm = list(dict.fromkeys((rsn or {}).get("akm", []) + (wpa or {}).get("akm", [])))
    pairwise = list(dict.fromkeys((rsn or {}).get("pairwise", []) + (wpa or {}).get("pairwise", [])))
    group = (rsn or wpa).get("group", "")
    s.update(akm=akm, pairwise=pairwise, group=group)
    if rsn:
        s["pmf"] = "required" if rsn["mfpr"] else "optional" if rsn["mfpc"] else "off"
    s["enterprise"] = bool(set(akm) & ENTERPRISE_AKMS)
    s["psk"] = bool(set(akm) & PSK_AKMS)
    s["sae"] = bool(set(akm) & SAE_AKMS)
    s["owe"] = "OWE" in akm
    s["transition"] = s["psk"] and s["sae"]
    if s["owe"]:
        fam = "OWE"
    elif s["sae"] and not s["psk"]:
        fam = "WPA3-SAE" if not s["enterprise"] else "WPA3-SAE + Enterprise"
    elif s["transition"]:
        fam = "WPA2/WPA3-transition"
    elif s["enterprise"]:
        fam = ("WPA3-Enterprise-192" if "802.1X-SuiteB-192" in akm else
               "WPA2/WPA3-Enterprise" if rsn and s["pmf"] == "required" else "WPA2-Enterprise") if rsn else "WPA-Enterprise"
    elif s["psk"]:
        fam = "WPA2-PSK" if rsn else "WPA-PSK"
    else:
        fam = "RSN(%s)" % ",".join(akm)
    if wpa and rsn and not s["owe"]:
        fam = "WPA/" + fam
    elif wpa and not rsn:
        fam = fam.replace("WPA2", "WPA")
    s["label"] = fam
    return s


# --------------------------------------------------------------------------- EAPOL / EAP in data frames

EAP_TYPES = {1: "Identity", 2: "Notification", 3: "NAK", 4: "MD5-Challenge", 5: "OTP", 6: "GTC", 13: "EAP-TLS", 17: "LEAP",
             18: "EAP-SIM", 21: "EAP-TTLS", 23: "EAP-AKA", 25: "PEAP", 26: "MSCHAPv2", 43: "EAP-FAST", 47: "EAP-PSK",
             50: "EAP-AKA'", 52: "EAP-PWD", 53: "EAP-EKE", 55: "TEAP"}


def eapol(f: Frame) -> Optional[dict]:
    """EAP packet carried in an unprotected data frame: {'code', 'id', 'type', 'data'}; EAPOL-Key and other EAPOL types
    -> None (key frames are deliberately ignored)."""
    if f.type != DATA or f.protected or len(f.body) < 12:
        return None
    b = f.body
    if b[:8] != b"\xaa\xaa\x03\x00\x00\x00\x88\x8e":
        return None
    return parse_eapol(b[8:])


def parse_eapol(b: bytes) -> Optional[dict]:
    """EAPOL header onwards (version, type, length, body) -> the same dict as eapol(); key frames -> None."""
    if len(b) < 4:
        return None
    ptype, ln = b[1], struct.unpack_from(">H", b, 2)[0]
    if ptype != 0:                                                   # 0 = EAP packet; 1 start, 2 logoff, 3 key
        return {"eapol_type": ptype} if ptype in (1, 2) else None
    p = b[4:4 + ln]
    if len(p) < 4:
        return None
    code, ident, plen = p[0], p[1], struct.unpack_from(">H", p, 2)[0]
    out = {"eapol_type": 0, "code": code, "id": ident, "type": None, "data": b""}
    if code in (1, 2) and len(p) >= 5:
        out["type"] = p[4]
        out["data"] = p[5:plen]
    return out
