"""BLEAudit — passive inventory of the Bluetooth Low Energy devices around you.

Buildings are full of BLE: badge readers and smart locks, beacons, sensors and gateways, medical devices, keyboards,
trackers. BLEAudit listens to their advertisements — with a passive scan on a Linux adapter (no scan requests are sent,
nothing connects) or from a capture file (nRF Sniffer / Ubertooth link-layer pcap, btmon / hcidump HCI logs) — and
lists every device with its address type, names, manufacturer, services and beacon payloads. It reports:

* development modules with factory names (HC-05/08, HM-10, JDY, AT-09 ...) — usually no pairing security at all;
* devices in DFU / bootloader mode (Nordic DFU) — firmware can be replaced over the air;
* security-relevant devices by name or service (locks, access control, cameras, alarms, medical sensors, PLCs);
* devices that keep a fixed (public / static) address while announcing a name — trackable across visits;
* trackers (AirTag / Find My, Tile, SmartTag) and Eddystone-URL beacons (the URL is shown — it may be a phishing link);
* BLE keyboards and other HID devices (pairing must be checked by hand).

Nothing is transmitted to the devices; the tool cannot read GATT data or pair."""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone

from . import __version__
from . import _ble as ble
from . import _core as core

COLUMNS = [("address", "ADDRESS"), ("type", "TYPE"), ("name", "NAME"), ("vendor", "VENDOR"), ("tags", "WHAT"), ("conn", "CONN"),
           ("rssi", "RSSI"), ("packets", "PKTS")]
DEFAULT_NAMES = re.compile(r"^(HC-0[5-9]|HC-1\d|HM-?1[0-9]|HMSoft|BT0[4-9]|JDY-\d+|AT-09|MLT-BT05|CC41-A|BLE-?SPP|ESP32\S*|ESP_\S*|"
                           r"Nordic_\S*|BlueNRG|SimpleBLE\S*|SimpleBLEPeripheral|DSD TECH|Adafruit Bluefruit\S*|Bluefruit\S*|"
                           r"ZeroBeacon|nRF\S*|RN4870\S*|RN4871\S*|BM7\d\S*|Arduino\S*|BT-?SPP)$", re.I)
DFU_NAMES = re.compile(r"(DfuTarg|\bDFU\b|bootloader|\bOTA\b|AdaDFU)", re.I)
SENSITIVE = [
    ("access control", re.compile(r"(lock|door|gate|access|badge|reader|keypad|nuki|august|yale|igloo|salto|hid ?mobile|kisi|openpath)", re.I)),
    ("medical", re.compile(r"(insulin|glucose|cgm|dexcom|libre|omnipod|pump|pulse ?ox|oximeter|blood ?pressure|ecg|holter|thermometer|inhaler)", re.I)),
    ("security / building", re.compile(r"(alarm|camera|\bcam\b|siren|motion|smoke|hvac|thermostat|plc|scada|modbus|gateway|controller|meter)", re.I)),
    ("payment / POS", re.compile(r"(\bpos\b|payment|card ?reader|square|sumup|izettle|zettle)", re.I)),
]
SENSITIVE_SERVICES = {"Glucose": "medical", "Continuous Glucose Monitoring": "medical", "Blood Pressure": "medical",
                      "Health Thermometer": "medical", "Heart Rate": "medical", "Binary Sensor": "security / building"}


def classify(d: ble.Device) -> dict:
    names = sorted(n for n in d.names if n)
    cats = set()
    for n in names:
        for cat, rx in SENSITIVE:
            if rx.search(n):
                cats.add(cat)
    for s in d.services:
        if s in SENSITIVE_SERVICES:
            cats.add(SENSITIVE_SERVICES[s])
    return {"names": names, "default": [n for n in names if DEFAULT_NAMES.match(n)], "dfu": bool([n for n in names if DFU_NAMES.search(n)])
            or "DFU mode" in d.tags, "sensitive": sorted(cats), "hid": "HID" in d.services or 0x03C0 <= d.appearance <= 0x03CF}


def judge(devs: dict) -> list:
    out = []
    fixed_named = []
    trackers, urls, hids = [], [], []
    for d in sorted(devs.values(), key=lambda d: d.addr):
        c = classify(d)
        name = ", ".join(c["names"]) or "(no name)"
        ev = {"address": d.addr, "address_type": d.kind, "names": c["names"], "services": sorted(d.services), "vendor": sorted(d.companies),
              "connectable": d.connectable, "rssi": d.rssi}
        if c["default"]:
            out.append(core.Finding(d.addr, None, "ble-default-module", "BLE module with a factory name: %s" % ", ".join(c["default"]),
                                    "medium", "%s advertises the default name of a serial / development module%s. Such modules usually "
                                    "accept connections without pairing and pass whatever is written straight to the device behind "
                                    "them (a lock, a controller, a sensor)." % (d.addr, " and is connectable" if d.connectable else ""),
                                    ev, "Identify the device; set a PIN / pairing (LE Secure Connections) and a neutral name, or "
                                        "disable the module when not needed."))
        if c["dfu"]:
            out.append(core.Finding(d.addr, None, "ble-dfu-mode", "Device in firmware-update (DFU) mode: %s" % name, "high",
                                    "%s advertises a DFU / bootloader identity: while it stays in this mode anyone in range may "
                                    "upload firmware unless the bootloader checks signatures." % d.addr, ev,
                                    "Find the device and bring it back to application mode; require signed firmware updates."))
        if c["sensitive"]:
            out.append(core.Finding(d.addr, None, "ble-sensitive-device", "%s device over BLE: %s" % ("/".join(c["sensitive"]).capitalize(), name),
                                    "low" if not d.connectable else "medium",
                                    "%s (%s) looks like a %s device and %s. Its BLE interface is part of the attack surface "
                                    "(pairing mode, GATT access control, firmware)." % (
                                        d.addr, d.kind, "/".join(c["sensitive"]), "accepts connections" if d.connectable else "only broadcasts"),
                                    ev, "Review the device's BLE security in a dedicated test: pairing method, bonding, GATT "
                                        "permissions, firmware version."))
        if d.kind in ("public", "static") and c["names"]:
            fixed_named.append("%s %s (%s)" % (d.addr, name, d.kind))
        if any(t in d.tags for t in ("Apple Find My (AirTag / lost device)", "Tile tracker", "Samsung SmartTag")):
            trackers.append("%s %s" % (d.addr, "/".join(t for t in d.tags if "Tile" in t or "Find My" in t or "SmartTag" in t)))
        urls += ["%s %s" % (d.addr, b.split(" ", 1)[1]) for b in d.beacons if b.startswith("Eddystone-URL")]
        if c["hid"]:
            hids.append("%s %s" % (d.addr, name))
    if fixed_named:
        out.append(core.Finding("ble", None, "ble-fixed-address", "%d named device(s) use a fixed Bluetooth address" % len(fixed_named), "low",
                                "These devices advertise a name from a public or static address that never changes, so they (and "
                                "their owners) can be recognised and tracked from a distance: %s." % "; ".join(fixed_named[:15]),
                                {"devices": fixed_named}, "Enable LE privacy (resolvable private addresses) in the firmware / settings."))
    if trackers:
        out.append(core.Finding("ble", None, "ble-trackers", "%d tracking tag(s) in range" % len(trackers), "info",
                                "Item trackers advertise here: %s. Normal for lost-item tags — but an unknown tag that stays near "
                                "a person or a room can be used to follow them." % "; ".join(trackers[:15]), {"trackers": trackers},
                                "Compare against known assets; investigate tags that appear repeatedly without an owner."))
    if urls:
        out.append(core.Finding("ble", None, "ble-eddystone-url", "Eddystone-URL beacon(s) broadcasting links", "info",
                                "Phones near these beacons may be offered the links: %s. A planted beacon can point people to a "
                                "phishing page." % "; ".join(urls[:10]), {"urls": urls}, "Check that each URL is yours."))
    if hids:
        out.append(core.Finding("ble", None, "ble-hid", "%d Bluetooth keyboard / HID device(s) advertising" % len(hids), "info",
                                "%s. Advertising HID devices are waiting to pair; check (out of band) that they use LE Secure "
                                "Connections with passkey and are not left pairable." % "; ".join(hids[:10]), {"devices": hids},
                                "Use wired or dongle-based input devices for sensitive workstations."))
    return out


def rows(devs: dict) -> list:
    out = []
    for d in sorted(devs.values(), key=lambda d: (-(d.rssi if d.rssi is not None else -999), d.addr)):
        out.append({"address": d.addr, "type": d.kind, "name": ", ".join(sorted(n for n in d.names if n))[:40],
                    "vendor": ", ".join(sorted(d.companies))[:30], "tags": ", ".join(sorted(d.tags) + sorted(s for s in d.services
                                                                                                         if not s.startswith("0x") and "-" not in s))[:60],
                    "conn": "yes" if d.connectable else "", "rssi": d.rssi if d.rssi is not None else "", "packets": d.packets,
                    "beacons": d.beacons, "services": sorted(d.services),
                    "first_seen": datetime.fromtimestamp(d.first, timezone.utc).isoformat(timespec="seconds") if d.first else ""})
    return out


def gather(args) -> tuple[list, str]:
    if args.pcap:
        advs = []
        for ts, link, raw in ble.read_file(args.pcap):
            advs += ble.decode(ts, link, raw)
        return advs, args.pcap
    dev = ble.hci_index(args.adapter)
    core.info("bleaudit: passive scan on hci%d for %ds (no scan requests, no connections)" % (dev, args.duration), args.quiet)
    pkts = ble.scan(dev, args.duration)
    if args.write:
        n = ble.write_file(args.write, pkts)
        core.info("bleaudit: %d advertising report(s) written to %s" % (n, args.write), args.quiet)
    advs = []
    for ts, pkt in pkts:
        advs += ble.decode_hci_event(ts, pkt[1:])
    return advs, "hci%d" % dev


async def run(args) -> int:
    try:
        advs, where = await asyncio.to_thread(gather, args)
    except PermissionError:
        raise core.TargetError("raw HCI access needs root (or CAP_NET_RAW + CAP_NET_ADMIN)")
    except (OSError, ValueError) as e:
        raise core.TargetError(str(e))
    devs = ble.inventory(advs)
    if args.min_rssi is not None:
        devs = {k: d for k, d in devs.items() if d.rssi is None or d.rssi >= args.min_rssi}
    report = core.Report("bleaudit", __version__, targets=len(devs))
    report.results = rows(devs)
    report.findings = judge(devs)
    if not devs:
        core.info("bleaudit: no BLE advertisement in %s" % where, args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("bleaudit", "Passive Bluetooth Low Energy inventory from advertisements (live passive scan on Linux, or a "
                         "pcap from nRF Sniffer / Ubertooth / btmon): factory-named modules, DFU mode, locks / medical / building "
                         "devices, trackable fixed addresses, trackers, Eddystone URLs, HID devices. Nothing connects.", __version__,
                         epilog="examples:\n  sudo bleaudit --adapter hci0 --duration 60 -o ble.json\n"
                                "  bleaudit --pcap nrf-sniffer.pcapng --min-rssi -80 -o ble.md\n"
                                "  btmon -w ble.btsnoop   (then convert / open in Wireshark and save as pcap)")
    g = p.add_argument_group("capture")
    g.add_argument("--adapter", default="hci0", help="Linux HCI adapter for the live passive scan (default %(default)s)")
    g.add_argument("--duration", type=int, default=30, metavar="SECONDS", help="how long to listen (default %(default)s)")
    g.add_argument("--pcap", help="read a pcap / pcapng (link types 251, 256, 201, 187, 254) instead of scanning")
    g.add_argument("--write", metavar="FILE", help="save the advertising reports of a live scan to a pcap")
    g.add_argument("--min-rssi", type=int, metavar="DBM", help="ignore devices weaker than this (e.g. -80: only nearby ones)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
