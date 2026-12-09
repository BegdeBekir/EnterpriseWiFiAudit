"""Shared tests of the 802.11 decoding (_dot11), the BSS / client tables (_wifi) and capture helpers (_wificap)."""
import os
import struct

import pytest

from enterprisewifiaudit import _dot11 as d11
from enterprisewifiaudit import _wifi as wifi
from enterprisewifiaudit import _wificap as cap

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def lab_frames():
    return [f for f in (cap.decode(*p) for p in cap.read_file(LAB)) if f]


def lab_bss():
    return {b["ssid"] + "/" + b["security"]["label"]: b for b in wifi.bss_table(lab_frames()).values()}


# -- radiotap / MAC header -----------------------------------------------------------------------------------------

def rt(fields: bytes, present: int) -> bytes:
    return struct.pack("<BBHI", 0, 0, 8 + len(fields), present) + fields


def test_radiotap_channel_signal_and_fcs():
    hdr = rt(struct.pack("<BB", 0x10, 0) + struct.pack("<HH", 5180, 0x0140) + struct.pack("<b", -52), (1 << 1) | (1 << 3) | (1 << 5))
    wlan = b"\x80\x00" + b"\x00\x00" + b"\xff" * 6 + b"\x02" * 6 + b"\x02" * 6 + b"\x00\x00" + b"body"
    radio, body = d11.radiotap(hdr + wlan + b"FCS!")
    assert (radio.freq, radio.signal, radio.fcs) == (5180, -52, True)
    assert body == wlan
    f = d11.parse_frame(body, radio)
    assert (f.type, f.subtype, f.addr2, f.bssid) == (d11.MGMT, d11.BEACON, "02:02:02:02:02:02", "02:02:02:02:02:02")


def test_radiotap_tsft_alignment():
    # TSFT (8, aligned to 8) then flags, rate, channel
    hdr = rt(struct.pack("<QBBHH", 123, 0, 2, 2437, 0x00a0), (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3))
    radio, body = d11.radiotap(hdr + b"\x80\x00")
    assert radio.freq == 2437 and body == b"\x80\x00"


def test_frequency_channel_band():
    assert d11.freq_to_channel(2412) == 1 and d11.freq_to_channel(2484) == 14
    assert d11.freq_to_channel(5180) == 36 and d11.freq_to_channel(5955) == 1 and d11.freq_to_channel(6115) == 33
    assert d11.band_of(5955) == "6" and d11.band_of(5180) == "5" and d11.band_of(2437) == "2.4"
    assert d11.channel_to_freq(37, "6") == 6135 and d11.channel_to_freq(6) == 2437 and d11.channel_to_freq(149) == 5745


def test_data_frame_bssid_and_qos_header():
    # QoS data, to-DS: addr1 = BSSID, addr2 = station
    hdr = bytes([0x88, 0x01]) + b"\x00\x00" + b"\xaa" * 6 + b"\xbb" * 6 + b"\xcc" * 6 + b"\x00\x00" + b"\x00\x00"
    f = d11.parse_frame(hdr + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + b"\x01\x01\x00\x00")
    assert f.bssid == "aa:aa:aa:aa:aa:aa" and f.addr2 == "bb:bb:bb:bb:bb:bb"
    assert d11.eapol(f) == {"eapol_type": 1}                     # EAPOL-Start


def test_eapol_key_frames_are_ignored():
    hdr = bytes([0x08, 0x02]) + b"\x00\x00" + b"\xaa" * 6 + b"\xbb" * 6 + b"\xbb" * 6 + b"\x00\x00"
    f = d11.parse_frame(hdr + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + b"\x02\x03\x00\x5f" + b"\x00" * 95)
    assert d11.eapol(f) is None
    assert not cap.keep_for_file(f)


def test_eap_identity_and_method():
    e = d11.parse_eapol(b"\x01\x00\x00\x0e" + b"\x02\x05\x00\x0e\x01" + b"anonymous")
    assert e["code"] == 2 and e["type"] == 1 and e["data"] == b"anonymous"
    e = d11.parse_eapol(b"\x02\x00\x00\x06" + b"\x01\x06\x00\x06\x19\x21")
    assert e["code"] == 1 and e["type"] == 25


# -- information elements -------------------------------------------------------------------------------------------

def rsn(pairwise=(4,), akm=(2,), caps=0, group=4):
    b = struct.pack("<H", 1) + b"\x00\x0f\xac" + bytes([group]) + struct.pack("<H", len(pairwise))
    b += b"".join(b"\x00\x0f\xac" + bytes([p]) for p in pairwise)
    b += struct.pack("<H", len(akm)) + b"".join(b"\x00\x0f\xac" + bytes([a]) for a in akm)
    return b + struct.pack("<H", caps)


def test_rsn_suites_and_pmf():
    r = d11.parse_rsn(rsn(pairwise=(4, 2), akm=(2, 8), caps=0x80))
    assert r["pairwise"] == ["CCMP-128", "TKIP"] and r["akm"] == ["PSK", "SAE"] and r["mfpc"] and not r["mfpr"]
    s = d11.security({"rsn": r, "wpa": None, "rsnx": 0}, True)
    assert s["label"] == "WPA2/WPA3-transition" and s["pmf"] == "optional" and s["transition"]


def test_security_labels():
    def label(akm, caps=0xC0, privacy=True, rsnx=0, wpa=None):
        ie = {"rsn": d11.parse_rsn(rsn(akm=akm, caps=caps)) if akm else None, "wpa": wpa, "rsnx": rsnx}
        return d11.security(ie, privacy)
    assert label((8,), rsnx=0x20)["label"] == "WPA3-SAE" and label((8,), rsnx=0x20)["h2e"]
    assert label((18,))["label"] == "OWE"
    assert label((1,), caps=0)["label"] == "WPA2-Enterprise"
    assert label((5,), caps=0xC0)["label"] == "WPA2/WPA3-Enterprise"
    assert label((12,))["label"] == "WPA3-Enterprise-192"
    assert label(None)["label"] == "WEP" and label(None, privacy=False)["label"] == "Open"
    wpa1 = d11.parse_rsn(struct.pack("<H", 1) + b"\x00\x50\xf2\x02" + struct.pack("<H", 1) + b"\x00\x50\xf2\x02" +
                         struct.pack("<H", 1) + b"\x00\x50\xf2\x02", b"\x00\x50\xf2")
    assert wpa1["pairwise"] == ["TKIP"] and wpa1["akm"] == ["PSK"]
    assert d11.security({"rsn": None, "wpa": wpa1, "rsnx": 0}, True)["label"] == "WPA-PSK"


def test_generations_and_width():
    def ies(*parts):
        return d11.parse_ies(b"".join(bytes([e, len(v)]) + v for e, v in parts))
    ht = (45, b"\x02\x00" + b"\x00" * 24)
    vht_op_80 = (192, b"\x01\x2a\x00\x00\x00")
    he = (255, b"\x23" + b"\x00" * 20)
    eht_op = (255, bytes([106, 0x01, 0, 0, 0, 0, 0x03, 0x2a, 0x32]))
    assert d11.generation(ies(ht), "2.4") == "Wi-Fi 4 (802.11n)"
    i = ies(ht, (191, b"\x00" * 12), vht_op_80)
    assert d11.generation(i, "5") == "Wi-Fi 5 (802.11ac)" and i["width"] == 80
    assert d11.generation(ies(ht, he), "6") == "Wi-Fi 6E (802.11ax)"
    i = ies(ht, he, eht_op)
    assert d11.generation(i, "6") == "Wi-Fi 7 (802.11be)" and i["width"] == 160
    assert d11.generation(ies((1, b"\x82\x84\x8b\x96")), "2.4") == "802.11b"


def test_wps_element():
    attrs = b"".join(struct.pack(">HH", t, len(v)) + v for t, v in [
        (0x104A, b"\x10"), (0x1044, b"\x02"), (0x1008, struct.pack(">H", 0x2788)), (0x1021, b"HP"), (0x1023, b"OfficeJet"),
        (0x1042, b"CN123"), (0x1049, b"\x00\x37\x2a\x00\x01\x20")])
    w = d11.parse_wps(attrs)
    assert w["version"] == "2.0" and w["state"] == 2 and w["manufacturer"] == "HP" and w["serial"] == "CN123"
    m = d11.wps_methods(w["methods"])
    assert "Keypad" in m and "Virtual Display PIN" in m and "Physical Push Button" in m and "Display" not in m


# -- the recorded hwsim lab ----------------------------------------------------------------------------------------

def test_lab_capture_has_every_security_mode():
    labels = {b["ssid"]: b["security"]["label"] for b in wifi.bss_table(lab_frames()).values() if b["ssid"] != "CORP-WIFI"}
    assert labels["OLD-WEP"] == "WEP" and labels["GUEST"] == "Open" and labels["LEGACY-TKIP"] == "WPA/WPA2-PSK"
    assert labels["CORP-TRANS"] == "WPA2/WPA3-transition" and labels["CORP-EAP"] == "WPA2-Enterprise"
    assert labels["GUEST-OWE-HIDDEN"] == "OWE" and labels["CORP-5G"] == "WPA3-SAE" and labels["PRINTER-SETUP"] == "WPA2-PSK"


def test_lab_5ghz_wifi6():
    b = next(b for b in wifi.bss_table(lab_frames()).values() if b["ssid"] == "CORP-5G")
    assert (b["band"], b["channel"], b["width"], b["generation"]) == ("5", 36, 40, "Wi-Fi 6 (802.11ax)")
    assert b["security"]["h2e"] and b["security"]["pmf"] == "required" and set(b["roaming"]) >= {"802.11k", "802.11v"}


def test_lab_hidden_network_name_recovered():
    b = next(b for b in wifi.bss_table(lab_frames()).values() if b["ssid"] == "HIDDEN-OPS")
    assert b["hidden"] and not b["by_design_hidden"]


def test_lab_clients():
    frames = lab_frames()
    bss = wifi.bss_table(frames)
    cl = wifi.client_table(frames, bss)
    prober = next(c for c in cl.values() if "HomeNet-4821" in c["probes"])
    assert set(prober["probes"]) == {"HIDDEN-OPS", "HomeNet-4821", "Starbucks WiFi"} and prober["associated"]


# -- capture plumbing -----------------------------------------------------------------------------------------------

def test_plan_channels():
    assert cap.plan_channels("1,6,36,6g37") == [("2.4", 1), ("2.4", 6), ("5", 36), ("6", 37)]
    plan = cap.plan_channels("", "2.4,5,6")
    assert ("2.4", 13) in plan and ("5", 165) in plan and ("6", 5) in plan and ("6", 37) in plan and ("6", 1) not in plan


def test_write_keeps_management_and_eap_only(tmp_path):
    packets = list(cap.read_file(LAB))
    out = tmp_path / "x.pcap"
    n = cap.write_file(str(out), packets)
    assert n == len(packets) and len(list(cap.read_file(str(out)))) == n


def test_mask():
    assert cap.mask("HomeNet-4821", False) == "Ho********21" and cap.mask("HomeNet-4821", True) == "HomeNet-4821"
    assert cap.mask("ab", False) == "ab"


def test_live_capture_errors_cleanly(monkeypatch):
    if not hasattr(__import__("socket"), "AF_PACKET"):
        with pytest.raises(cap.CaptureError):
            cap.capture("wlan0mon", 1)
    else:
        monkeypatch.setattr(cap, "iface_type", lambda i: 1)
        with pytest.raises(cap.CaptureError, match="not in monitor mode"):
            cap.capture("eth0", 1)
