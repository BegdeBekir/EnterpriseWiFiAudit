"""Passive Wi-Fi capture for the wireless tools: a monitor-mode interface read over AF_PACKET (radiotap frames) while a
thread hops channels with `iw`, or a pcap / pcapng file (radiotap, PPI, Prism or bare 802.11). Frames come back
decoded as _dot11.Frame. Nothing is transmitted: the hopper only retunes the local adapter.

Written capture files keep management frames and EAP (identity / method negotiation) only — never EAPOL-Key frames, so
a saved capture holds no handshake material."""
from __future__ import annotations

import os
import select
import shutil
import socket
import struct
import subprocess
import threading
import time
from typing import Iterator, Optional

from . import _dot11 as d11

ETH_P_ALL = 0x0003
ARPHRD_IEEE80211_RADIOTAP = 803
CH_24 = list(range(1, 14))
CH_5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177]
CH_6 = list(range(1, 234, 4))                                       # 6 GHz 20 MHz channels (PSC channels are 5, 21, 37, ...)
PSC_6 = list(range(5, 234, 16))


class CaptureError(OSError):
    pass


# --------------------------------------------------------------------------- files

def read_file(path: str) -> Iterator[tuple[float, int, bytes]]:
    """(timestamp, linktype, frame) for every packet of a pcap / pcapng file, whatever its link type."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("%s: too short for a capture file" % path)
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        e = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        link = struct.unpack_from(e + "I", data, 20)[0] & 0xFFFF
        off = 24
        while off + 16 <= len(data):
            sec, frac, incl, _ = struct.unpack_from(e + "IIII", data, off)
            off += 16
            yield sec + frac / (1e9 if nano else 1e6), link, data[off:off + incl]
            off += incl
    elif magic == b"\x0a\x0d\x0d\x0a":
        e, links, off = "<", [], 0
        while off + 12 <= len(data):
            btype = struct.unpack_from(e + "I", data, off)[0]
            if btype == 0x0A0D0D0A:
                e = "<" if data[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                links = []
            blen = struct.unpack_from(e + "I", data, off + 4)[0]
            if blen < 12 or off + blen > len(data):
                break
            body = data[off + 8:off + blen - 4]
            if btype == 1:
                links.append(struct.unpack_from(e + "H", body)[0])
            elif btype == 6 and len(body) >= 20:
                iface, hi, lo, cap, _ = struct.unpack_from(e + "IIIII", body)
                yield ((hi << 32) | lo) / 1e6, links[iface] if iface < len(links) else d11.LINK_RADIOTAP, body[20:20 + cap]
            elif btype == 3 and len(body) >= 4:
                yield 0.0, links[0] if links else d11.LINK_RADIOTAP, body[4:]
            off += blen
    else:
        raise ValueError("%s: not a pcap / pcapng file" % path)


def write_file(path: str, packets) -> int:
    """(timestamp, linktype, frame) -> classic pcap with the link type of the first packet (radiotap by default)."""
    packets = list(packets)
    link = packets[0][1] if packets else d11.LINK_RADIOTAP
    n = 0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link))
        for ts, lt, fr in packets:
            if lt != link:
                continue
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(fr), len(fr)) + fr)
            n += 1
    return n


def decode(ts: float, linktype: int, raw: bytes) -> Optional[d11.Frame]:
    try:
        radio, wlan = d11.unwrap(raw, linktype)
        if radio.bad_fcs:
            return None
        return d11.parse_frame(wlan, radio, ts)
    except (ValueError, struct.error, IndexError):
        return None


def keep_for_file(f: d11.Frame) -> bool:
    """Management frames and EAP packets; EAPOL-Key (handshakes) and all other data frames are dropped."""
    if f.type == d11.MGMT:
        return True
    if f.type == d11.DATA:
        e = d11.eapol(f)
        return bool(e) and e.get("eapol_type") in (0, 1, 2)
    return False


# --------------------------------------------------------------------------- live

def iface_type(iface: str) -> int:
    try:
        with open("/sys/class/net/%s/type" % iface) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


def monitor_interfaces() -> list[str]:
    try:
        return sorted(n for n in os.listdir("/sys/class/net") if iface_type(n) == ARPHRD_IEEE80211_RADIOTAP)
    except OSError:
        return []


def plan_channels(spec: str = "", bands: str = "2.4,5") -> list[tuple[str, int]]:
    """'1,6,11,36' or '' (every channel of the bands) -> [(band, channel)]. 6 GHz uses the 15 PSC channels unless the
    channels are named."""
    want = {b.strip() for b in bands.split(",") if b.strip()}
    if spec:
        out = []
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            if part.lower().startswith("6g"):
                out.append(("6", int(part[2:])))
            else:
                ch = int(part)
                out.append(("2.4" if ch <= 14 else "5", ch))
        return out
    out = []
    if "2.4" in want:
        out += [("2.4", c) for c in CH_24]
    if "5" in want:
        out += [("5", c) for c in CH_5]
    if "6" in want:
        out += [("6", c) for c in PSC_6]
    return out


class Hopper(threading.Thread):
    """Retunes the adapter round-robin; channels the driver refuses are dropped after the first failure."""

    def __init__(self, iface: str, channels: list, dwell: float) -> None:
        super().__init__(daemon=True)
        self.iface, self.channels, self.dwell = iface, list(channels), dwell
        self.stop_ev = threading.Event()
        self.current: tuple = ()
        self.refused: list = []

    def tune(self, band: str, ch: int) -> bool:
        cmd = ["iw", "dev", self.iface, "set", "freq", str(d11.channel_to_freq(ch, band))]
        try:
            return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def run(self) -> None:
        while not self.stop_ev.is_set() and self.channels:
            for band, ch in list(self.channels):
                if self.stop_ev.is_set():
                    return
                if not self.tune(band, ch):
                    self.channels.remove((band, ch))
                    self.refused.append((band, ch))
                    continue
                self.current = (band, ch)
                self.stop_ev.wait(self.dwell)

    def stop(self) -> None:
        self.stop_ev.set()


def capture(iface: str, seconds: float, channels: Optional[list] = None, dwell: float = 0.4, max_frames: int = 500000,
            quiet: bool = True) -> list[tuple[float, int, bytes]]:
    """Listens on a monitor-mode interface for ``seconds`` -> [(ts, LINK_RADIOTAP, frame)]. With ``channels`` the
    adapter hops; with None it stays where it is."""
    if not hasattr(socket, "AF_PACKET"):
        raise CaptureError("live capture needs Linux; capture with airodump-ng / tcpdump / Wireshark in monitor mode and use --pcap")
    if not iface:
        mons = monitor_interfaces()
        if not mons:
            raise CaptureError("no monitor-mode interface found: 'iw dev wlan0 set type monitor' (or airmon-ng start wlan0), then -i")
        iface = mons[0]
    if iface_type(iface) != ARPHRD_IEEE80211_RADIOTAP:
        raise CaptureError("%s is not in monitor mode (link type %d): 'ip link set %s down; iw dev %s set type monitor; ip link "
                           "set %s up'" % (iface, iface_type(iface), iface, iface, iface))
    if channels and not shutil.which("iw"):
        raise CaptureError("channel hopping needs the 'iw' tool; install it or use --no-hop")
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    except PermissionError as e:
        raise CaptureError("monitor capture needs root or CAP_NET_RAW + CAP_NET_ADMIN (%s)" % e) from e
    hop = Hopper(iface, channels, dwell) if channels else None
    out = []
    try:
        s.bind((iface, 0))
        if hop:
            hop.start()
        end = time.time() + seconds
        while len(out) < max_frames:
            left = end - time.time()
            if left <= 0:
                break
            r, _, _ = select.select([s], [], [], min(left, 1.0))
            if r:
                fr = s.recv(65535)
                out.append((time.time(), d11.LINK_RADIOTAP, fr))
    except OSError as e:
        raise CaptureError("%s: %s" % (iface, e)) from e
    finally:
        if hop:
            hop.stop()
        s.close()
    return out


class MonitorVif:
    """``--monitor wlan0``: adds a monitor interface next to the managed one (``iw dev wlan0 interface add wlan0mon type
    monitor``), brings it up and deletes it afterwards; the adapter's own connection is left alone when the driver allows
    both at once."""

    def __init__(self, phy_iface: str) -> None:
        self.base, self.name = phy_iface, (phy_iface + "mon")[:15]
        self.created = False

    def __enter__(self) -> str:
        if not shutil.which("iw") or not shutil.which("ip"):
            raise CaptureError("--monitor needs the 'iw' and 'ip' tools")
        if iface_type(self.name) == ARPHRD_IEEE80211_RADIOTAP:
            return self.name
        r = subprocess.run(["iw", "dev", self.base, "interface", "add", self.name, "type", "monitor"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
        if r.returncode != 0:
            raise CaptureError("cannot add a monitor interface to %s: %s — the adapter or driver may not support monitor "
                               "mode; try 'airmon-ng start %s' and -i" % (self.base, r.stdout.strip(), self.base))
        self.created = True
        subprocess.run(["ip", "link", "set", self.name, "up"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        return self.name

    def __exit__(self, *exc) -> None:
        if self.created:
            subprocess.run(["iw", "dev", self.name, "del"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


# --------------------------------------------------------------------------- shared CLI plumbing

def add_capture_args(p, duration: int = 60) -> None:
    g = p.add_argument_group("capture")
    g.add_argument("-i", "--interface", default="", help="monitor-mode interface (Linux; default: the first one in monitor mode)")
    g.add_argument("--monitor", metavar="WLAN", help="create a temporary monitor interface on this wireless adapter "
                   "(e.g. wlan0 -> wlan0mon), listen on it and remove it afterwards")
    g.add_argument("--duration", type=int, default=duration, metavar="SECONDS", help="how long to listen (default %(default)s)")
    g.add_argument("--bands", default="2.4,5", help="bands to hop: 2.4, 5, 6 (default %(default)s)")
    g.add_argument("--channels", default="", help="only these channels, e.g. 1,6,11,36,44 (6 GHz: 6g37)")
    g.add_argument("--dwell", type=float, default=0.4, metavar="S", help="seconds per channel while hopping (default %(default)s)")
    g.add_argument("--no-hop", action="store_true", help="stay on the adapter's current channel")
    g.add_argument("--pcap", help="read a pcap / pcapng file (radiotap, PPI, Prism or bare 802.11) instead of listening")
    g.add_argument("--write", metavar="FILE", help="also save management frames and EAP (never EAPOL-Key) to a pcap file")
    g.add_argument("--ssid", action="append", default=[], metavar="NAME", help="limit the report to these network names (repeatable)")
    g.add_argument("--show-secrets", action="store_true", help="print identities and serial numbers unmasked")


def gather(args, tool: str, core) -> tuple[list, str]:
    """-> ([Frame], where) from --pcap or a live capture, honouring --write."""
    if args.pcap:
        packets, where = list(read_file(args.pcap)), args.pcap
    else:
        chans = None if args.no_hop else plan_channels(args.channels, args.bands)
        if getattr(args, "monitor", None):
            with MonitorVif(args.monitor) as mon:
                core.info("%s: listening on %s for %ds%s (nothing is sent)" % (
                    tool, mon, args.duration, "" if chans is None else ", hopping %d channel(s)" % len(chans)), args.quiet)
                packets, where = capture(mon, args.duration, chans, args.dwell), mon
        else:
            core.info("%s: listening on %s for %ds%s (nothing is sent)" % (
                tool, args.interface or "the monitor interface", args.duration,
                "" if chans is None else ", hopping %d channel(s)" % len(chans)), args.quiet)
            packets, where = capture(args.interface, args.duration, chans, args.dwell), args.interface or "monitor"
    frames = []
    kept = []
    for ts, lt, raw in packets:
        f = decode(ts, lt, raw)
        if f is None:
            continue
        frames.append(f)
        if args.write and keep_for_file(f):
            kept.append((ts, lt, raw))
    if args.write:
        n = write_file(args.write, kept)
        core.info("%s: %d frame(s) written to %s (management + EAP only)" % (tool, n, args.write), args.quiet)
    return frames, where


def mask(s: str, show: bool) -> str:
    if show or not s or len(s) <= 2:
        return s
    keep = 2 if len(s) > 6 else 1
    return s[:keep] + "*" * (len(s) - 2 * keep) + s[-keep:]
