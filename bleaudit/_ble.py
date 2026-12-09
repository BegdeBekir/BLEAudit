"""Bluetooth Low Energy advertising, read passively: pcap / pcapng files (link-layer captures from a sniffer, HCI logs)
and a passive scan on a Linux HCI adapter. Only advertisements are decoded; nothing connects to a device.

Link types: 251 BLUETOOTH_LE_LL, 256 BLUETOOTH_LE_LL_WITH_PHDR (Ubertooth / nRF Sniffer), 201 BLUETOOTH_HCI_H4_WITH_PHDR
and 187 BLUETOOTH_HCI_H4 (btmon / hcidump), 254 BLUETOOTH_LINUX_MONITOR (btmon -w)."""
from __future__ import annotations

import os
import select
import socket
import struct
import time
import uuid
from dataclasses import dataclass, field
from typing import Iterator, Optional

LL, LL_PHDR, H4_PHDR, H4, MONITOR = 251, 256, 201, 187, 254
ADV_AA = 0x8E89BED6
PDU = {0: "ADV_IND", 1: "ADV_DIRECT_IND", 2: "ADV_NONCONN_IND", 3: "SCAN_REQ", 4: "SCAN_RSP", 5: "CONNECT_IND", 6: "ADV_SCAN_IND",
       7: "ADV_EXT_IND"}
CONNECTABLE = {"ADV_IND", "ADV_DIRECT_IND"}
HCI_EVENT_TYPE = {0: "ADV_IND", 1: "ADV_DIRECT_IND", 2: "ADV_SCAN_IND", 3: "ADV_NONCONN_IND", 4: "SCAN_RSP"}
COMPANY = {0x0006: "Microsoft", 0x004C: "Apple", 0x0075: "Samsung", 0x00E0: "Google", 0x0059: "Nordic Semiconductor",
           0x000D: "Texas Instruments", 0x0131: "Cypress", 0x02E5: "Espressif", 0x0171: "Amazon", 0x0087: "Garmin", 0x0499: "Ruuvi",
           0x0157: "Anhui Huami", 0x038F: "Xiaomi", 0x0002: "Intel", 0x000F: "Broadcom", 0x001D: "Qualcomm", 0x0310: "SGL Italia",
           0x0822: "adidas", 0x0001: "Nokia", 0x00D2: "Dialog", 0x067C: "Tile", 0x0969: "Woan (SwitchBot)",
           0x0003: "IBM", 0x0046: "MediaTek", 0x0590: "Govee", 0x0118: "Radius Networks", 0x0154: "Pebble",
           0x01DA: "Logitech", 0x0047: "Bose", 0x009E: "Bose", 0x012D: "Sony", 0x0105: "Polar", 0x00C4: "LG", 0x0180: "Gigaset"}
SERVICES = {0x1800: "Generic Access", 0x180A: "Device Information", 0x180D: "Heart Rate", 0x180F: "Battery", 0x1812: "HID",
            0x1808: "Glucose", 0x1810: "Blood Pressure", 0x1809: "Health Thermometer", 0x181F: "Continuous Glucose Monitoring",
            0x1826: "Fitness Machine", 0x183B: "Binary Sensor", 0xFEAA: "Eddystone", 0xFE9F: "Google", 0xFD6F: "Exposure Notification",
            0xFE2C: "Google Fast Pair", 0xFEED: "Tile", 0xFEEC: "Tile", 0xFD5A: "Samsung SmartTag", 0xFD44: "Apple", 0xFE59: "Nordic DFU",
            0x1827: "Mesh Provisioning", 0x1828: "Mesh Proxy", 0xFE95: "Xiaomi", 0xFD84: "Tile"}


@dataclass
class Adv:
    ts: float
    addr: str
    addr_type: str            # public / random
    pdu: str
    rssi: Optional[int] = None
    data: bytes = b""


@dataclass
class Device:
    addr: str
    addr_type: str
    kind: str = ""                         # public / static / resolvable / non-resolvable
    names: set = field(default_factory=set)
    companies: set = field(default_factory=set)
    services: set = field(default_factory=set)
    beacons: list = field(default_factory=list)
    tags: set = field(default_factory=set)
    connectable: bool = False
    rssi: Optional[int] = None
    packets: int = 0
    first: float = 0.0
    last: float = 0.0
    tx_power: Optional[int] = None
    appearance: int = 0


def mac(b: bytes) -> str:
    return ":".join("%02x" % x for x in reversed(b))


def addr_kind(addr: str, addr_type: str) -> str:
    if addr_type == "public":
        return "public"
    top = int(addr[:2], 16) >> 6
    return {3: "static", 1: "resolvable", 0: "non-resolvable"}.get(top, "random")


# ------------------------------------------------------------------ capture files

def read_file(path: str) -> Iterator[tuple[float, int, bytes]]:
    """(timestamp, linktype, packet) for every packet of a pcap / pcapng file."""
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
                yield ((hi << 32) | lo) / 1e6, links[iface] if iface < len(links) else 0, body[20:20 + cap]
            off += blen
    else:
        raise ValueError("%s: not a pcap / pcapng file" % path)


def write_file(path: str, packets) -> int:
    """(timestamp, H4 packet) -> pcap with link type 201 (H4 with direction header)."""
    n = 0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, H4_PHDR))
        for ts, pkt in packets:
            rec = struct.pack(">I", 1) + pkt
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(rec), len(rec)) + rec)
            n += 1
    return n


# ------------------------------------------------------------------ decoding

def decode_ll(ts: float, b: bytes, rssi: Optional[int] = None) -> list:
    """Link-layer packet (access address onwards) -> [Adv]."""
    if len(b) < 6:
        return []
    aa = struct.unpack_from("<I", b)[0]
    if aa != ADV_AA:
        return []
    h0, ln = b[4], b[5]
    pdu = PDU.get(h0 & 0x0F, "")
    p = b[6:6 + ln]
    if pdu in ("ADV_IND", "ADV_NONCONN_IND", "ADV_SCAN_IND", "SCAN_RSP", "ADV_DIRECT_IND") and len(p) >= 6:
        tx = "random" if h0 & 0x40 else "public"
        return [Adv(ts, mac(p[:6]), tx, pdu, rssi, p[6:] if pdu != "ADV_DIRECT_IND" else b"")]
    return []


def decode_hci_event(ts: float, ev: bytes) -> list:
    """HCI event (event code onwards) -> [Adv] for LE advertising reports (legacy and extended)."""
    if len(ev) < 4 or ev[0] != 0x3E:
        return []
    sub, p = ev[2], ev[3:]
    out = []
    if sub == 0x02 and p:
        n, off = p[0], 1
        for _ in range(n):
            if off + 9 > len(p):
                break
            et, at = p[off], p[off + 1]
            addr = mac(p[off + 2:off + 8])
            dl = p[off + 8]
            data = p[off + 9:off + 9 + dl]
            rssi = struct.unpack("b", p[off + 9 + dl:off + 10 + dl])[0] if off + 10 + dl <= len(p) else None
            out.append(Adv(ts, addr, "random" if at & 1 else "public", HCI_EVENT_TYPE.get(et, "ADV"), rssi, data))
            off += 10 + dl
    elif sub == 0x0D and p:
        n, off = p[0], 1
        for _ in range(n):
            if off + 24 > len(p):
                break
            et = struct.unpack_from("<H", p, off)[0]
            at = p[off + 2]
            addr = mac(p[off + 3:off + 9])
            rssi = struct.unpack("b", p[off + 13:off + 14])[0]
            dl = p[off + 23]
            data = p[off + 24:off + 24 + dl]
            pdu = "ADV_IND" if et & 0x01 else "SCAN_RSP" if et & 0x08 else "ADV_NONCONN_IND"
            out.append(Adv(ts, addr, "random" if at & 1 else "public", pdu, rssi if rssi != 127 else None, data))
            off += 24 + dl
    return out


def decode(ts: float, link: int, raw: bytes) -> list:
    if link == LL:
        return decode_ll(ts, raw)
    if link == LL_PHDR and len(raw) >= 10:
        flags = struct.unpack_from("<H", raw, 8)[0]
        rssi = struct.unpack("b", raw[1:2])[0] if flags & 0x0002 else None
        return decode_ll(ts, raw[10:], rssi)
    if link == H4_PHDR and len(raw) >= 5 and raw[4] == 0x04:
        return decode_hci_event(ts, raw[5:])
    if link == H4 and raw[:1] == b"\x04":
        return decode_hci_event(ts, raw[1:])
    if link == MONITOR and len(raw) >= 6 and struct.unpack_from("<H", raw, 2)[0] == 3:   # opcode 3 = event packet
        return decode_hci_event(ts, raw[6:])
    return []


def ad_structures(data: bytes) -> list:
    out, off = [], 0
    while off < len(data):
        ln = data[off]
        if ln == 0 or off + 1 + ln > len(data):
            break
        out.append((data[off + 1], data[off + 2:off + 1 + ln]))
        off += 1 + ln
    return out


def apply_ad(d: Device, data: bytes) -> None:
    for t, v in ad_structures(data):
        if t in (0x08, 0x09) and v:
            d.names.add(v.decode("utf-8", "replace").strip("\x00").strip())
        elif t in (0x02, 0x03):
            for i in range(0, len(v) - 1, 2):
                u = struct.unpack_from("<H", v, i)[0]
                d.services.add(SERVICES.get(u, "0x%04x" % u))
                if u == 0xFE59:
                    d.tags.add("DFU mode")
        elif t in (0x06, 0x07):
            for i in range(0, len(v) - 15, 16):
                d.services.add(str(uuid.UUID(bytes=bytes(reversed(v[i:i + 16])))))
        elif t == 0x0A and v:
            d.tx_power = struct.unpack("b", v[:1])[0]
        elif t == 0x19 and len(v) >= 2:
            d.appearance = struct.unpack_from("<H", v)[0]
        elif t == 0x16 and len(v) >= 2:
            u = struct.unpack_from("<H", v)[0]
            d.services.add(SERVICES.get(u, "0x%04x" % u))
            if u == 0xFEAA and len(v) >= 3:
                eddystone(d, v[2:])
            elif u in (0xFEED, 0xFEEC, 0xFD84):
                d.tags.add("Tile tracker")
            elif u == 0xFD5A:
                d.tags.add("Samsung SmartTag")
            elif u == 0xFE59:
                d.tags.add("DFU mode")
        elif t == 0xFF and len(v) >= 2:
            cid = struct.unpack_from("<H", v)[0]
            d.companies.add(COMPANY.get(cid, "company 0x%04x" % cid))
            m = v[2:]
            if cid == 0x004C and len(m) >= 2:
                if m[0] == 0x02 and m[1] == 0x15 and len(m) >= 22:
                    u = str(uuid.UUID(bytes=m[2:18]))
                    major, minor = struct.unpack_from(">HH", m, 18)
                    beacon = "iBeacon %s %d/%d" % (u, major, minor)
                    if beacon not in d.beacons:
                        d.beacons.append(beacon)
                    d.tags.add("iBeacon")
                elif m[0] == 0x12:
                    d.tags.add("Apple Find My (AirTag / lost device)")
                elif m[0] == 0x07:
                    d.tags.add("Apple proximity pairing (AirPods)")
                elif m[0] in (0x10, 0x0F, 0x0C):
                    d.tags.add("Apple nearby / continuity")
            elif cid == 0x0006 and m[:1] == b"\x03":
                d.tags.add("Microsoft Swift Pair")


def eddystone(d: Device, v: bytes) -> None:
    ft = v[0]
    if ft == 0x00 and len(v) >= 18:
        b = "Eddystone-UID %s/%s" % (v[2:12].hex(), v[12:18].hex())
    elif ft == 0x10 and len(v) >= 3:
        schemes = {0: "http://www.", 1: "https://www.", 2: "http://", 3: "https://"}
        ends = {0: ".com/", 1: ".org/", 2: ".edu/", 3: ".net/", 4: ".info/", 5: ".biz/", 6: ".gov/", 7: ".com", 8: ".org",
                9: ".edu", 10: ".net", 11: ".info", 12: ".biz", 13: ".gov"}
        url = schemes.get(v[2], "") + "".join(ends.get(c, chr(c)) if c < 14 or c > 126 else chr(c) for c in v[3:])
        b = "Eddystone-URL %s" % url
    elif ft == 0x20:
        b = "Eddystone-TLM"
    elif ft == 0x30:
        b = "Eddystone-EID"
    else:
        return
    d.tags.add(b.split(" ")[0])
    if b not in d.beacons:
        d.beacons.append(b)


def inventory(advs) -> dict:
    devs: dict = {}
    for a in advs:
        d = devs.get(a.addr)
        if d is None:
            d = devs[a.addr] = Device(a.addr, a.addr_type, addr_kind(a.addr, a.addr_type), first=a.ts, last=a.ts)
        d.packets += 1
        d.first, d.last = min(d.first, a.ts), max(d.last, a.ts)
        if a.pdu in CONNECTABLE:
            d.connectable = True
        if a.rssi is not None:
            d.rssi = a.rssi if d.rssi is None else max(d.rssi, a.rssi)
        apply_ad(d, a.data)
    return devs


# ------------------------------------------------------------------ live passive scan (Linux)

def hci_command(ocf: int, params: bytes, ogf: int = 0x08) -> bytes:
    return struct.pack("<BHB", 0x01, (ogf << 10) | ocf, len(params)) + params


SCAN_PARAMS = hci_command(0x000B, struct.pack("<BHHBB", 0x00, 0x0060, 0x0030, 0x00, 0x00))   # passive scan
SCAN_ON = hci_command(0x000C, b"\x01\x00")
SCAN_OFF = hci_command(0x000C, b"\x00\x00")


def scan(dev: int, seconds: float, max_packets: int = 200000) -> list:
    """Passive LE scan on hciN: the adapter only listens (no scan requests are sent). -> [(ts, H4 packet)]."""
    if not hasattr(socket, "AF_BLUETOOTH"):
        raise OSError("live scanning needs Linux with Bluetooth sockets; use --pcap with a capture instead")
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
    try:
        s.bind((dev,))
        s.setsockopt(0, 2, struct.pack("<IIIH", 1 << 4, 0xFFFFFFFF, 0xFFFFFFFF, 0))      # SOL_HCI, HCI_FILTER: events only
        s.send(SCAN_OFF)
        s.send(SCAN_PARAMS)
        s.send(SCAN_ON)
        out, end = [], time.time() + seconds
        while time.time() < end and len(out) < max_packets:
            r, _, _ = select.select([s], [], [], 0.5)
            if r:
                pkt = s.recv(1024)
                if pkt[:1] == b"\x04" and len(pkt) > 3 and pkt[1] == 0x3E:
                    out.append((time.time(), pkt))
        return out
    finally:
        try:
            s.send(SCAN_OFF)
        except OSError:
            pass
        s.close()


def hci_index(name: str) -> int:
    name = name or "hci0"
    if not name.startswith("hci") or not name[3:].isdigit():
        raise ValueError("adapter must be hciN, not %r" % name)
    if not os.path.exists("/sys/class/bluetooth/%s" % name) and os.path.isdir("/sys/class/bluetooth"):
        raise OSError("no Bluetooth adapter %s" % name)
    return int(name[3:])
