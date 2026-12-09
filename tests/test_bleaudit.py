import json
import struct
import uuid

import pytest

from bleaudit import _ble as ble
from bleaudit import cli


def addr(s):
    return bytes(reversed(bytes(int(x, 16) for x in s.split(":"))))


def ad(t, v):
    return bytes([len(v) + 1, t]) + v


def name(n):
    return ad(0x09, n.encode())


def ll(a, data, pdu=0, random=False):
    """Link-layer advertising packet (access address onwards)."""
    p = addr(a) + data
    return struct.pack("<I", ble.ADV_AA) + bytes([pdu | (0x40 if random else 0), len(p)]) + p + b"\x00\x00\x00"


def hci_report(a, data, et=0, random=False, rssi=-60):
    rep = bytes([et, 1 if random else 0]) + addr(a) + bytes([len(data)]) + data + struct.pack("b", rssi)
    return bytes([0x3E, 2 + len(rep), 0x02, 1]) + rep


def pcap(path, link, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
        for i, p in enumerate(packets):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(p), len(p)) + p)


IBEACON = ad(0xFF, b"\x4c\x00\x02\x15" + uuid.UUID("f7826da6-4fa2-4e98-8024-bc5b71e0893e").bytes + b"\x00\x01\x00\x02\xc5")
EDDY_URL = ad(0x03, b"\xaa\xfe") + ad(0x16, b"\xaa\xfe\x10\xee\x03example\x07")
AIRTAG = ad(0xFF, b"\x4c\x00\x12\x19" + bytes(25))
TILE = ad(0x16, b"\xed\xfe" + bytes(8))


def devices():
    pk = [
        ll("00:15:83:aa:bb:01", ad(0x01, b"\x06") + name("HC-08")),                                   # public, connectable
        ll("c3:11:22:33:44:55", name("DfuTarg") + ad(0x03, b"\x59\xfe"), random=True),
        ll("54:00:00:00:00:02", name("Front Door Lock"), random=True),
        ll("4a:00:00:00:00:03", IBEACON, pdu=2, random=True),
        ll("5b:00:00:00:00:04", EDDY_URL, pdu=2, random=True),
        ll("6c:00:00:00:00:05", AIRTAG, pdu=2, random=True),
        ll("7d:00:00:00:00:06", TILE, pdu=2, random=True),
        ll("00:1a:7d:00:00:07", name("Logi K380") + ad(0x03, b"\x12\x18") + ad(0x19, b"\xc1\x03")),
        ll("61:00:00:00:00:08", name("Glucose Meter") + ad(0x03, b"\x08\x18"), random=True),
        ll("00:1a:7d:00:00:07", ad(0xFF, b"\x06\x00\x03\x00")),                                       # second packet, same device
    ]
    return ble.inventory([a for i, p in enumerate(pk) for a in ble.decode(float(i), ble.LL, p)])


def test_inventory_decoding():
    d = devices()
    assert d["00:15:83:aa:bb:01"].kind == "public" and d["00:15:83:aa:bb:01"].connectable
    assert d["c3:11:22:33:44:55"].kind == "static" and "DFU mode" in d["c3:11:22:33:44:55"].tags
    assert d["4a:00:00:00:00:03"].kind == "resolvable" and not d["4a:00:00:00:00:03"].connectable
    assert d["4a:00:00:00:00:03"].beacons == ["iBeacon f7826da6-4fa2-4e98-8024-bc5b71e0893e 1/2"]
    assert d["5b:00:00:00:00:04"].beacons == ["Eddystone-URL https://example.com"]
    assert "Apple Find My (AirTag / lost device)" in d["6c:00:00:00:00:05"].tags
    assert d["00:1a:7d:00:00:07"].packets == 2 and "Microsoft" in d["00:1a:7d:00:00:07"].companies
    assert "HID" in d["00:1a:7d:00:00:07"].services


def test_findings():
    f = {}
    for x in cli.judge(devices()):
        f.setdefault(x.check, []).append(x)
    assert f["ble-default-module"][0].host == "00:15:83:aa:bb:01" and f["ble-default-module"][0].severity == "medium"
    assert f["ble-dfu-mode"][0].severity == "high"
    sens = {x.host: x for x in f["ble-sensitive-device"]}
    assert "access control" in sens["54:00:00:00:00:02"].title.lower() and sens["54:00:00:00:00:02"].severity == "medium"
    assert "medical" in sens["61:00:00:00:00:08"].title.lower()
    fixed = f["ble-fixed-address"][0].evidence["devices"]
    assert any("HC-08" in x for x in fixed) and any("DfuTarg" in x for x in fixed) and not any("Front Door" in x for x in fixed)
    assert len(f["ble-trackers"][0].evidence["trackers"]) == 2
    assert f["ble-eddystone-url"][0].evidence["urls"] == ["5b:00:00:00:00:04 https://example.com"]
    assert "Logi K380" in f["ble-hid"][0].detail


def test_hci_legacy_and_extended_reports():
    a = ble.decode_hci_event(1.0, hci_report("00:11:22:33:44:55", name("HMSoft"), et=0, rssi=-42))
    assert a[0].addr == "00:11:22:33:44:55" and a[0].pdu == "ADV_IND" and a[0].rssi == -42 and a[0].addr_type == "public"
    data = name("ESP32_dev")
    rep = struct.pack("<HB", 0x0013, 1) + addr("c0:00:00:00:00:09") + bytes([1, 0, 0xFF, 0x7F]) + struct.pack("b", -55) + bytes([0, 0, 0]) + bytes(6) + bytes([len(data)]) + data
    ext = bytes([0x3E, 2 + len(rep), 0x0D, 1]) + rep
    e = ble.decode_hci_event(2.0, ext)
    assert e[0].addr == "c0:00:00:00:00:09" and e[0].rssi == -55 and e[0].pdu == "ADV_IND" and e[0].addr_type == "random"
    assert ble.decode_hci_event(0, b"\x0e\x04\x01\x0b\x20\x00") == []


def test_linktypes(tmp_path):
    rep = hci_report("00:11:22:33:44:55", name("HC-05"))
    for link, pkt in ((ble.H4_PHDR, struct.pack(">I", 1) + b"\x04" + rep), (ble.H4, b"\x04" + rep),
                      (ble.MONITOR, struct.pack("<HHH", 0, 3, len(rep)) + rep),
                      (ble.LL_PHDR, bytes([37, 0xC4, 0, 0, 0, 0, 0, 0]) + struct.pack("<H", 0x0002) + ll("00:11:22:33:44:55", name("HC-05"))),
                      (ble.LL, ll("00:11:22:33:44:55", name("HC-05")))):
        out = ble.decode(0, link, pkt)
        assert [a.addr for a in out] == ["00:11:22:33:44:55"], link
    assert ble.decode(0, ble.LL_PHDR, bytes([37, 0xC4, 0, 0, 0, 0, 0, 0]) + struct.pack("<H", 2) + ll("00:11:22:33:44:55", b""))[0].rssi == -60


def test_scan_commands():
    assert ble.SCAN_PARAMS[:4] == b"\x01\x0b\x20\x07" and ble.SCAN_PARAMS[4] == 0      # LE Set Scan Parameters, passive
    assert ble.SCAN_ON == b"\x01\x0c\x20\x02\x01\x00" and ble.SCAN_OFF == b"\x01\x0c\x20\x02\x00\x00"
    with pytest.raises(ValueError):
        ble.hci_index("wlan0")


def test_end_to_end_pcap_and_write(tmp_path):
    p = tmp_path / "ble.pcap"
    pcap(str(p), ble.LL, [ll("00:15:83:aa:bb:01", name("HC-08")), ll("4a:00:00:00:00:03", IBEACON, pdu=2, random=True)])
    out = tmp_path / "b.json"
    assert cli.main(["--pcap", str(p), "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    assert {x["address"] for x in r["results"]} == {"00:15:83:aa:bb:01", "4a:00:00:00:00:03"}
    assert any(f["check"] == "ble-default-module" for f in r["findings"])
    w = tmp_path / "w.pcap"
    assert ble.write_file(str(w), [(1.0, b"\x04" + hci_report("00:11:22:33:44:55", name("x")))]) == 1
    assert [a.addr for _, lt, raw in ble.read_file(str(w)) for a in ble.decode(0, lt, raw)] == ["00:11:22:33:44:55"]


def test_min_rssi(tmp_path):
    p = tmp_path / "ble.pcap"
    pcap(str(p), ble.H4, [b"\x04" + hci_report("00:11:22:33:44:01", name("near"), rssi=-40),
                          b"\x04" + hci_report("00:11:22:33:44:02", name("far"), rssi=-95)])
    out = tmp_path / "b.json"
    assert cli.main(["--pcap", str(p), "--min-rssi", "-80", "-o", str(out), "-q"]) == 0
    assert [x["address"] for x in json.loads(out.read_text())["results"]] == ["00:11:22:33:44:01"]


def test_bad_file(tmp_path):
    (tmp_path / "x.pcap").write_bytes(b"nope" * 10)
    with pytest.raises(SystemExit):
        cli.main(["--pcap", str(tmp_path / "x.pcap"), "-q"])
