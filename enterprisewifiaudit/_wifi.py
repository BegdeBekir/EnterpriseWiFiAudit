"""Merges decoded 802.11 frames into what the wireless tools reason about: a BSS table (every access point with its
SSID, channel, band, generation, security, WPS, roaming features, vendor hints and clients) and a client table (probed
network names, associations, MAC randomisation)."""
from __future__ import annotations

from . import _dot11 as d11


def ssid_text(raw) -> tuple[str, bool]:
    """-> (printable name, hidden). Hidden = empty or all-NUL SSID element."""
    if raw is None:
        return "", True
    if not raw or raw.strip(b"\x00") == b"":
        return "", True
    try:
        return raw.decode("utf-8"), False
    except UnicodeDecodeError:
        return raw.decode("latin-1"), False


def _merge_ie(old: dict, new: dict) -> dict:
    if not old:
        return new
    for k, v in new.items():
        if k == "ssid":
            if v and (old.get("ssid") is None or not old["ssid"].strip(b"\x00")):
                old["ssid"] = v
        elif k == "vendors":
            old["vendors"] = list(dict.fromkeys(old.get("vendors", []) + v))
        elif k == "wps" and v:
            old["wps"] = dict(old.get("wps") or {}, **v)
        elif k == "rates":
            old["rates"] = sorted(set(old.get("rates", []) + v))
        elif v and not old.get(k):
            old[k] = v
        elif isinstance(v, bool) and v:
            old[k] = True
        elif k == "width":
            old[k] = max(old.get(k, 20), v)
    return old


def bss_table(frames) -> dict:
    """{bssid: record} from beacons and probe responses (and data / association frames for the client lists)."""
    bss: dict = {}
    for f in frames:
        if f.type == d11.MGMT and f.subtype in (d11.BEACON, d11.PROBE_RESP) and len(f.body) >= 12:
            cap = int.from_bytes(f.body[10:12], "little")
            ie = d11.parse_ies(f.body[12:])
            b = bss.setdefault(f.addr3, {"bssid": f.addr3, "ie": {}, "beacons": 0, "probe_responses": 0, "signals": [],
                                          "clients": set(), "freq": 0, "cap": 0, "first": f.ts, "last": f.ts,
                                          "ssid_seen": set(), "probed_names": set()})
            b["ie"] = _merge_ie(b["ie"], ie)
            b["cap"] |= cap
            if f.subtype == d11.BEACON:
                b["beacons"] += 1
                if ssid_text(ie.get("ssid"))[1]:
                    b["hidden_beacon"] = True
            else:
                b["probe_responses"] += 1
                name, hidden = ssid_text(ie.get("ssid"))
                if not hidden:
                    b["probed_names"].add(name)
            name, hidden = ssid_text(ie.get("ssid"))
            if not hidden:
                b["ssid_seen"].add(name)
            if f.radio.signal is not None:
                b["signals"].append(f.radio.signal)
            if f.radio.freq and not b["freq"]:
                b["freq"] = f.radio.freq
            b["first"], b["last"] = min(b["first"], f.ts), max(b["last"], f.ts)
    for f in frames:
        if f.type == d11.DATA and not (f.to_ds and f.from_ds):
            b = bss.get(f.bssid)
            if b:
                sta = f.addr2 if f.to_ds else f.addr1
                if sta and not sta.startswith("ff:ff") and not int(sta[:2], 16) & 1:
                    b["clients"].add(sta)
        elif f.type == d11.MGMT and f.subtype in (d11.ASSOC_REQ, d11.REASSOC_REQ, d11.AUTH):
            b = bss.get(f.addr3)
            if b and f.addr2 != f.addr3:
                b["clients"].add(f.addr2)
    for b in bss.values():
        finish(b)
    return bss


def finish(b: dict) -> None:
    ie = b["ie"]
    name, hidden = ssid_text(ie.get("ssid"))
    if hidden and b["ssid_seen"]:
        name = sorted(b["ssid_seen"])[0]
    b["ssid"], b["hidden"] = name, hidden or bool(b.pop("hidden_beacon", False))
    # the encrypted half of an OWE transition pair is hidden by design (its name is in the open half's beacon)
    b["by_design_hidden"] = b["hidden"] and bool(ie.get("owe_transition")) and bool(ie.get("rsn"))
    ch = ie.get("channel") or d11.freq_to_channel(b["freq"])
    b["channel"] = ch
    band = d11.band_of(b["freq"], ch)
    if ie.get("six_ghz") and not b["freq"]:
        band = "6"
    b["band"] = band
    b["generation"] = d11.generation(ie, band)
    b["width"] = ie.get("width", 20)
    privacy = bool(b["cap"] & 0x0010)
    b["ibss"] = bool(b["cap"] & 0x0002) and not b["cap"] & 0x0001
    b["security"] = d11.security(ie, privacy)
    b["wps"] = ie.get("wps")
    b["signal"] = max(b["signals"]) if b["signals"] else None
    vendors = list(ie.get("vendors", []))
    if b["wps"] and b["wps"].get("manufacturer"):
        vendors.insert(0, b["wps"]["manufacturer"])
    b["vendor"] = ", ".join(dict.fromkeys(vendors))
    b["random_bssid"] = d11.locally_administered(b["bssid"])
    b["roaming"] = [x for x, k in (("802.11r", "ft"), ("802.11k", "rm"), ("802.11v", "btm")) if ie.get(k)]
    b["clients"] = sorted(b["clients"])
    b["ssid_seen"] = sorted(b["ssid_seen"])
    b["probed_names"] = sorted(b["probed_names"])


def client_table(frames, bss: dict) -> dict:
    """{client mac: {'probes': set of SSIDs, 'wildcard': n, 'associated': set of BSSIDs, 'random': bool, 'signal'}}."""
    cl: dict = {}

    def get(m: str) -> dict:
        return cl.setdefault(m, {"mac": m, "probes": set(), "wildcard": 0, "associated": set(), "random": d11.locally_administered(m),
                                 "signal": None, "frames": 0})
    for f in frames:
        if f.type == d11.MGMT and f.subtype == d11.PROBE_REQ:
            c = get(f.addr2)
            c["frames"] += 1
            name, hidden = ssid_text(d11.parse_ies(f.body).get("ssid"))
            if hidden:
                c["wildcard"] += 1
            else:
                c["probes"].add(name)
            if f.radio.signal is not None:
                c["signal"] = max(c["signal"] if c["signal"] is not None else -999, f.radio.signal)
        elif f.type == d11.MGMT and f.subtype in (d11.ASSOC_REQ, d11.REASSOC_REQ) and f.addr3 in bss:
            get(f.addr2)["associated"].add(f.addr3)
        elif f.type == d11.DATA and not (f.to_ds and f.from_ds) and f.bssid in bss:
            sta = f.addr2 if f.to_ds else f.addr1
            if sta and not int(sta[:2], 16) & 1:
                get(sta)["associated"].add(f.bssid)
    for c in cl.values():
        c["probes"] = sorted(c["probes"])
        c["associated"] = sorted(c["associated"])
    return cl


def label(b: dict) -> str:
    return "%s (%s)" % (b["ssid"] or "<hidden>", b["bssid"])


def selected(b: dict, names: list) -> bool:
    return not names or b["ssid"] in names or any(n.lower() == (b["ssid"] or "").lower() for n in names)
