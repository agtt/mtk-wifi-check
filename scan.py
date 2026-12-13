#!/usr/bin/env python3
"""Passive check for access points that advertise a MediaTek/Ralink Wi-Fi driver.

Reads beacons and probe responses from a capture file, or records them with tcpdump,
and lists every network with the markers relevant to the SAEnguine findings.
It never transmits a frame. Standard library only.
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

MTK_OUIS = {bytes.fromhex("000c43"): "Ralink", bytes.fromhex("000ce7"): "MediaTek"}
WPS_OUI_TYPE = bytes.fromhex("0050f204")
AKM_NAMES = {1: "802.1X", 2: "PSK", 4: "FT-PSK", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE", 18: "OWE", 24: "SAE-EXT"}
LINKTYPE_80211 = 105
LINKTYPE_RADIOTAP = 127
CHANNELS_24 = list(range(1, 14))
CHANNELS_5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161, 165]


def read_pcap(path):
    """Yield (linktype, packet bytes) from a classic pcap file."""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            raise ValueError("not a pcap file: too short")
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError("pcapng is not supported; convert with: tcpdump -r in.pcapng -w out.pcap")
        else:
            raise ValueError("not a pcap file: unknown magic")
        linktype = struct.unpack(endian + "I", head[20:24])[0] & 0x0FFFFFFF
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            caplen = struct.unpack(endian + "I", rec[8:12])[0]
            data = f.read(caplen)
            if len(data) < caplen:
                return
            yield linktype, data


def strip_radiotap(pkt):
    """Return the 802.11 frame without its radiotap header, or None for a damaged frame."""
    if len(pkt) < 8:
        return None
    length = struct.unpack("<H", pkt[2:4])[0]
    if length > len(pkt):
        return None
    present = struct.unpack("<I", pkt[4:8])[0]
    offset = 8
    word = present
    while word & 0x80000000:  # more "present" words follow
        if offset + 4 > length:
            return None
        word = struct.unpack("<I", pkt[offset:offset + 4])[0]
        offset += 4
    has_fcs = False
    if present & 0x1:  # TSFT, 8 bytes, aligned to 8
        offset = (offset + 7) & ~7
        offset += 8
    if present & 0x2 and offset < length:  # Flags
        flags = pkt[offset]
        if flags & 0x40:  # failed the frame check
            return None
        has_fcs = bool(flags & 0x10)
    frame = pkt[length:]
    return frame[:-4] if has_fcs and len(frame) > 4 else frame


def parse_rsn(body):
    """Return (akm names, pmf state) from an RSN element body."""
    try:
        pos = 2 + 4
        pairwise = struct.unpack("<H", body[pos:pos + 2])[0]
        pos += 2 + 4 * pairwise
        count = struct.unpack("<H", body[pos:pos + 2])[0]
        pos += 2
        akms = []
        for _ in range(count):
            suite = body[pos:pos + 4]
            pos += 4
            if len(suite) == 4 and suite[:3] == bytes.fromhex("000fac"):
                akms.append(AKM_NAMES.get(suite[3], "AKM-%d" % suite[3]))
        caps = struct.unpack("<H", body[pos:pos + 2])[0] if len(body) >= pos + 2 else 0
    except struct.error:
        return [], ""
    pmf = "required" if caps & 0x40 else "optional" if caps & 0x80 else "off"
    return akms, pmf


def parse_beacon(frame):
    """Return a network record from a beacon or probe response, or None."""
    if len(frame) < 36 or frame[0] not in (0x80, 0x50):
        return None
    net = dict(bssid=frame[16:22].hex(":"), ssid="", channel=None, akms=[], pmf="", privacy=False, wps=False, mtk="")
    net["privacy"] = bool(struct.unpack("<H", frame[34:36])[0] & 0x10)
    pos = 36
    while pos + 2 <= len(frame):
        tag, size = frame[pos], frame[pos + 1]
        body = frame[pos + 2:pos + 2 + size]
        if len(body) < size:
            break
        pos += 2 + size
        if tag == 0:
            net["ssid"] = body.decode("utf-8", "replace")
        elif tag == 3 and size == 1:
            net["channel"] = body[0]
        elif tag == 61 and size >= 1 and net["channel"] is None:
            net["channel"] = body[0]
        elif tag == 48:
            net["akms"], net["pmf"] = parse_rsn(body)
        elif tag == 221 and body[:4] == WPS_OUI_TYPE:
            net["wps"] = True
        elif tag == 221 and body[:3] in MTK_OUIS:
            net["mtk"] = MTK_OUIS[body[:3]]
    return net


def networks_from_pcap(path):
    nets = {}
    for linktype, pkt in read_pcap(path):
        if linktype == LINKTYPE_RADIOTAP:
            frame = strip_radiotap(pkt)
        elif linktype == LINKTYPE_80211:
            frame = pkt
        else:
            raise ValueError("capture has no 802.11 headers (link type %d); record it in monitor mode" % linktype)
        net = parse_beacon(frame) if frame else None
        if not net:
            continue
        old = nets.get(net["bssid"])
        if old:  # keep markers seen in any frame; a probe response can carry more than a beacon
            net["wps"] = net["wps"] or old["wps"]
            net["mtk"] = net["mtk"] or old["mtk"]
            net["ssid"] = net["ssid"] or old["ssid"]
        nets[net["bssid"]] = net
    return list(nets.values())


def capture(iface, seconds, hop):
    """Record beacons and probe responses with tcpdump and return the capture path."""
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        sys.exit("tcpdump not found")
    fd, path = tempfile.mkstemp(prefix="mtk_wifi_check_", suffix=".pcap")
    os.close(fd)
    cmd = [tcpdump, "-i", iface, "-w", path, "-U", "type mgt subtype beacon or type mgt subtype probe-resp"]
    if sys.platform == "darwin":
        cmd.insert(1, "-I")  # ask the driver for monitor mode; on Linux the interface must already be in it
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE)
    try:
        if hop:
            iw = shutil.which("iw")
            if not iw:
                sys.exit("--hop needs iw (Linux only)")
            channels = CHANNELS_24 + CHANNELS_5
            dwell = max(seconds / len(channels), 0.25)
            for channel in channels:
                subprocess.run([iw, "dev", iface, "set", "channel", str(channel)], stderr=subprocess.DEVNULL)
                time.sleep(dwell)
        else:
            time.sleep(seconds)
    finally:
        proc.terminate()
        err = proc.communicate()[1].decode("utf-8", "replace")
    if proc.returncode not in (0, -15) and os.path.getsize(path) <= 24:
        os.unlink(path)
        sys.exit("tcpdump failed: " + err.strip())
    return path


def security(net):
    if net["akms"]:
        return "/".join(net["akms"])
    return "WEP/unknown" if net["privacy"] else "open"


def print_table(nets):
    rows = [("SSID", "BSSID", "CH", "SECURITY", "PMF", "WPS", "DRIVER MARK", "RESULT")]
    for net in sorted(nets, key=lambda n: (not n["mtk"], n["ssid"].lower())):
        rows.append((net["ssid"] or "<hidden>", net["bssid"], str(net["channel"] or "?"), security(net), net["pmf"] or "-",
                     "yes" if net["wps"] else "-", net["mtk"] or "-", "candidate" if net["mtk"] else "no mark"))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    marked = sum(1 for net in nets if net["mtk"])
    print("\n%d network(s), %d with a MediaTek/Ralink driver mark." % (len(nets), marked))
    print("A mark means the vendor driver family is in use; it does not prove the access point is vulnerable.")
    print("No mark does not prove it is safe. See docs/mitigation.md.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", metavar="FILE", help="read an existing monitor-mode capture")
    source.add_argument("--iface", metavar="NAME", help="record with tcpdump on this interface (needs root)")
    parser.add_argument("--seconds", type=float, default=20, help="recording time for --iface (default 20)")
    parser.add_argument("--hop", action="store_true", help="Linux: step through 2.4 and 5 GHz channels with iw")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args()

    path = args.pcap or capture(args.iface, args.seconds, args.hop)
    try:
        nets = networks_from_pcap(path)
    except (OSError, ValueError) as error:
        sys.exit(str(error))
    finally:
        if not args.pcap:
            os.unlink(path)
    if args.json:
        json.dump(nets, sys.stdout, indent=2, ensure_ascii=False)
        print()
    else:
        print_table(nets)


if __name__ == "__main__":
    main()
