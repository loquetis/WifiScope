"""In-app packet viewer for WifiScope 1.2.0. Pure-Python pcap/pcapng reader and a Wireshark-style decoder.

No Wireshark or Npcap dependency. Truncated or damaged files are accepted up to the last complete
packet, with a warning. Summaries are built once on open; the UI pages or virtualizes the list.
"""
import ipaddress
import os
import re
import struct
import threading
import time
import uuid

LT_ETHERNET, LT_RAW, LT_80211, LT_LINUX_SLL, LT_RADIOTAP = 1, 101, 105, 113, 127
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
MAX_PACKETS = 2_000_000
MAX_FILE = 512 * 1024 * 1024
PAGE_MAX = 500
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 255: "ANY"}
_ICMP = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request", 11: "Time exceeded"}
_ICMP6 = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo request", 129: "Echo reply", 133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation", 136: "Neighbor advertisement"}
_HTTP_START = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"HTTP/1.")
_TCP_FLAGS = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"))
_MGMT = {0: "Association request", 1: "Association response", 2: "Reassociation request", 3: "Reassociation response", 4: "Probe request", 5: "Probe response", 8: "Beacon", 9: "ATIM", 10: "Disassociation", 11: "Authentication", 12: "Deauthentication", 13: "Action"}
_CTRL = {8: "Block Ack Request", 9: "Block Ack", 10: "PS-Poll", 11: "RTS", 12: "CTS", 13: "ACK", 14: "CF-End", 15: "CF-End + CF-Ack"}
_DATA = {0: "Data", 1: "Data + CF-Ack", 2: "Data + CF-Poll", 4: "Null", 5: "CF-Ack", 8: "QoS Data", 9: "QoS Data + CF-Ack", 12: "QoS Null"}


class ViewerError(Exception):
    """A problem the user can read and act on."""


# ---------------------------------------------------------------------------------------------- bytes helpers
def mac(b):
    return ":".join("%02x" % x for x in b[:6]) if len(b) >= 6 else ""


def ipv4(b):
    return "%d.%d.%d.%d" % tuple(b[:4]) if len(b) >= 4 else ""


def ipv6(b):
    try:
        return str(ipaddress.IPv6Address(bytes(b[:16])))
    except Exception:  # noqa: BLE001
        return ""


def u16(b, o=0):
    return (b[o] << 8) | b[o + 1] if len(b) >= o + 2 else 0


def u32(b, o=0):
    return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3] if len(b) >= o + 4 else 0


def hexdump(data, start=0):
    """Classic hex + ASCII dump, 16 bytes per line."""
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        left = " ".join("%02x" % x for x in chunk[:8])
        right = " ".join("%02x" % x for x in chunk[8:])
        hexs = left + ("  " if right else "") + right
        hexs = hexs + " " * (48 - len(hexs))
        asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        lines.append("%04x  %s  %s" % (start + i, hexs, asc))
    return "\n".join(lines) if lines else ""


def _node(name, detail="", kids=None):
    n = {"name": name, "detail": detail}
    if kids:
        n["kids"] = kids
    return n


# ---------------------------------------------------------------------------------------------- writers (tests and screenshots)
def _blk(typ, body, endian="<"):
    n = 12 + len(body)
    pad = b"\x00" * (-n % 4)
    n += len(pad)
    return struct.pack(endian + "II", typ, n) + body + pad + struct.pack(endian + "I", n)


def _opt(code, value, endian="<"):
    raw = value if isinstance(value, bytes) else value.encode("utf-8")
    return struct.pack(endian + "HH", code, len(raw)) + raw + b"\x00" * (-len(raw) % 4)


def write_pcapng(path, packets, linktype=LT_ETHERNET, name="demo", endian="<", tsresol=6):
    """packets: iterable of (timestamp_seconds, bytes) or just bytes (timestamps 0, 1, 2…). Little-endian by default."""
    shb = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1) + _opt(4, "WifiScope 1.2.0", endian) + struct.pack(endian + "HH", 0, 0)
    idb = struct.pack(endian + "HHI", linktype, 0, 0) + _opt(2, name, endian) + _opt(9, bytes([tsresol & 0xFF]), endian) + struct.pack(endian + "HH", 0, 0)
    chunks = [_blk(0x0A0D0D0A, shb, endian), _blk(1, idb, endian)]
    scale = 10 ** tsresol
    for i, p in enumerate(packets):
        if isinstance(p, tuple):
            ts, data = p
        else:
            ts, data = float(i), p
        data = bytes(data)
        ticks = int(round(ts * scale))
        body = struct.pack(endian + "IIIII", 0, (ticks >> 32) & 0xFFFFFFFF, ticks & 0xFFFFFFFF, len(data), len(data)) + data
        chunks.append(_blk(6, body, endian))
    with open(path, "wb") as f:
        f.write(b"".join(chunks))
    return path


def write_pcap(path, packets, linktype=LT_ETHERNET, endian="<", nano=False):
    """Classic pcap. packets: iterable of (timestamp_seconds, bytes) or just bytes."""
    magic = {("<", False): b"\xd4\xc3\xb2\xa1", ("<", True): b"\x4d\x3c\xb2\xa1",
             (">", False): b"\xa1\xb2\xc3\xd4", (">", True): b"\xa1\xb2\x3c\x4d"}[(endian, nano)]
    scale = 1_000_000_000 if nano else 1_000_000
    out = [magic + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 262144, linktype)]
    for i, p in enumerate(packets):
        if isinstance(p, tuple):
            ts, data = p
        else:
            ts, data = float(i), p
        data = bytes(data)
        sec = int(ts)
        frac = int(round((ts - sec) * scale))
        if frac >= scale:
            sec += 1
            frac = 0
        out.append(struct.pack(endian + "IIII", sec, frac, len(data), len(data)) + data)
    with open(path, "wb") as f:
        f.write(b"".join(out))
    return path


# ---------------------------------------------------------------------------------------------- file readers
def _iter_pcapng_packets(path):
    """Yields (ts_seconds, linktype, iface_name, data, caplen, origlen, file_offset_of_data, warning_or_stop).

    Stops at the first damaged or truncated block. The last yielded item may be a sentinel warning via the
    StopIteration / a trailing exception is not used; instead the function returns a warning string.
    """
    warning = ""
    ifaces = {}  # id -> (linktype, name, scale)
    next_id = 0
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        peek = f.read(12)
        if len(peek) < 12 or peek[:4] != PCAPNG_MAGIC:
            raise ViewerError("This is not a pcapng file.")
        if peek[8:12] == b"\x4d\x3c\x2b\x1a":
            endian = "<"
        elif peek[8:12] == b"\x1a\x2b\x3c\x4d":
            endian = ">"
        else:
            raise ViewerError("This pcapng file has an unknown byte order.")
        _typ, blen = struct.unpack_from(endian + "II", peek, 0)
        if blen < 28 or blen % 4:
            raise ViewerError("This pcapng file header is damaged.")
        rest = f.read(blen - 12)
        if len(rest) < blen - 12:
            raise ViewerError("This file is truncated: the file header is incomplete.")
        shb = peek + rest
        if struct.unpack_from(endian + "I", shb, blen - 4)[0] != blen:
            raise ViewerError("This pcapng file header is damaged.")
        offset = blen
        while offset + 8 <= size:
            f.seek(offset)
            hdr = f.read(8)
            if len(hdr) < 8:
                warning = "The file looks truncated after the last complete packet."
                break
            typ, blen = struct.unpack_from(endian + "II", hdr, 0)
            if blen < 12 or blen % 4 or offset + blen > size:
                warning = "The file looks truncated or damaged after the last complete packet."
                break
            body = f.read(blen - 8)
            if len(body) != blen - 8 or struct.unpack_from(endian + "I", body, len(body) - 4)[0] != blen:
                warning = "The file looks truncated or damaged after the last complete packet."
                break
            payload = body[:-4]  # minus trailing length
            if typ == 1 and len(payload) >= 8:
                lt, _rsv, _snap = struct.unpack_from(endian + "HHI", payload, 0)
                opts = _pcapng_opts(payload[8:], endian)
                scale = _ts_scale(opts.get(9, b"\x06"))
                ifaces[next_id] = (lt, opts.get(2, b"").decode("utf-8", "replace"), scale)
                next_id += 1
            elif typ == 6 and len(payload) >= 20:
                iface, hi, lo, caplen, origlen = struct.unpack_from(endian + "IIIII", payload, 0)
                data = payload[20:20 + caplen]
                data_off = offset + 8 + 20  # typ,len already in hdr (8); 20 bytes of EPB fields
                # payload starts at offset+8; first 20 bytes of payload are the fields
                lt, name, scale = ifaces.get(iface, (LT_ETHERNET, "", 1_000_000))
                ts = ((hi << 32) | lo) / float(scale) if scale else 0.0
                yield ts, lt, name, data, caplen, origlen, data_off
            elif typ == 3 and len(payload) >= 4:
                origlen = struct.unpack_from(endian + "I", payload, 0)[0]
                caplen = min(origlen, len(payload) - 4)
                data = payload[4:4 + caplen]
                data_off = offset + 8 + 4
                lt, name, scale = ifaces.get(0, (LT_ETHERNET, "", 1_000_000))
                yield 0.0, lt, name, data, caplen, origlen, data_off
            offset += blen
        if offset < size and not warning:
            # leftover bytes that did not form a block
            if size - offset >= 8:
                warning = "The file looks truncated or damaged after the last complete packet."
    return warning


def _pcapng_opts(raw, endian):
    opts, p = {}, 0
    while p + 4 <= len(raw):
        code, ln = struct.unpack_from(endian + "HH", raw, p)
        p += 4
        if code == 0:
            break
        val = raw[p:p + ln]
        p += ((ln + 3) // 4) * 4
        opts[code] = val
    return opts


def _ts_scale(raw):
    if not raw:
        return 1_000_000
    v = raw[0]
    if v & 0x80:
        return float(2 ** (v & 0x7F))
    return float(10 ** v)


def _iter_pcap_packets(path):
    warning = ""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24 or head[:4] not in PCAP_MAGICS:
            raise ViewerError("This is not a pcap or pcapng file.")
        endian, scale = PCAP_MAGICS[head[:4]]
        _vmaj, _vmin, _zone, _sig, _snap, linktype = struct.unpack_from(endian + "HHIIII", head, 4)
        offset = 24
        size = os.path.getsize(path)
        while offset + 16 <= size:
            f.seek(offset)
            hdr = f.read(16)
            if len(hdr) < 16:
                warning = "The file looks truncated after the last complete packet."
                break
            sec, frac, caplen, origlen = struct.unpack_from(endian + "IIII", hdr, 0)
            if caplen > 0x100000 or offset + 16 + caplen > size:
                warning = "The file looks truncated or damaged after the last complete packet."
                break
            data = f.read(caplen)
            if len(data) < caplen:
                warning = "The file looks truncated after the last complete packet."
                break
            ts = sec + (frac / float(scale) if scale else 0.0)
            yield ts, linktype, "", data, caplen, origlen, offset + 16
            offset += 16 + caplen
        if offset < size and not warning:
            warning = "The file looks truncated or damaged after the last complete packet."
    return warning


def _consume_iter(it):
    """Run a generator that returns a warning string, collecting yielded packets."""
    items = []
    try:
        while True:
            items.append(next(it))
    except StopIteration as e:
        return items, (e.value or "")


def index_file(path):
    """Walk a pcap or pcapng and return {packets: [summary, ...], meta...}. Packet bytes are not kept."""
    path = os.path.abspath(path)
    size = os.path.getsize(path)
    if size > MAX_FILE:
        raise ViewerError("This file is larger than 512 MB, which the built-in viewer will not open. Open it in Wireshark instead.")
    if size < 24:
        raise ViewerError("This file is too small to be a packet capture.")
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic == PCAPNG_MAGIC:
        raw, warning = _consume_iter(_iter_pcapng_packets(path))
    elif magic in PCAP_MAGICS:
        raw, warning = _consume_iter(_iter_pcap_packets(path))
    else:
        raise ViewerError("This is not a pcap or pcapng file.")
    if not raw and warning:
        raise ViewerError(warning)
    t0 = next((r[0] for r in raw if r[0]), 0.0)
    packets = []
    ifaces = []
    seen = {}
    for i, (ts, lt, name, data, caplen, origlen, off) in enumerate(raw):
        if i >= MAX_PACKETS:
            warning = (warning + " " if warning else "") + "Only the first %s packets were indexed." % MAX_PACKETS
            break
        s = summarize(data, lt, ts, t0, i + 1, caplen, origlen, name)
        s["off"] = off
        s["caplen"] = caplen
        s["linktype"] = lt
        packets.append(s)
        key = (name, lt)
        if key not in seen:
            seen[key] = {"name": name or ("interface %s" % (len(ifaces) + 1)), "linktype": lt, "packets": 0}
            ifaces.append(seen[key])
        seen[key]["packets"] += 1
    return {
        "path": path,
        "name": os.path.basename(path),
        "size": size,
        "packets": packets,
        "count": len(packets),
        "bytes": sum(p["len"] for p in packets),
        "interfaces": ifaces,
        "warning": warning.strip(),
        "t0": t0,
    }


# ---------------------------------------------------------------------------------------------- decode
def summarize(data, linktype, ts, t0, n, caplen, origlen, iface=""):
    rec = {
        "n": n,
        "ts": ts,
        "t": "%.6f" % max(0.0, (ts - t0) if t0 else ts),
        "src": "",
        "dst": "",
        "proto": "Data",
        "len": origlen or caplen or len(data),
        "info": "",
        "if": iface,
    }
    layers = []  # names, most specific last
    try:
        _decode_frame(data, linktype, rec, layers, tree=None)
    except Exception:  # noqa: BLE001
        if not rec["info"]:
            rec["info"] = "Could not fully decode this packet"
    rec["layers"] = layers
    if not rec["proto"] and layers:
        rec["proto"] = layers[-1]
    rec["hay"] = " ".join([rec["src"], rec["dst"], rec["proto"], rec["info"], " ".join(layers), rec["t"], str(rec["n"])]).lower()
    return rec


def decode_tree(data, linktype, rec, iface=""):
    """Full detail tree + hex dump for one packet."""
    kids = []
    frame = [
        _node("Encapsulation", _lt_name(linktype)),
        _node("Arrival time", _abs_time(rec.get("ts") or 0)),
        _node("Time since first packet", rec.get("t") or "0.000000") + " s" if False else _node("Time since first packet", (rec.get("t") or "0.000000") + " s"),
        _node("Captured length", "%s bytes" % (rec.get("caplen") or len(data))),
        _node("Original length", "%s bytes" % rec.get("len", len(data))),
    ]
    if iface:
        frame.append(_node("Interface", iface))
    kids.append(_node("Frame %s" % rec.get("n", ""), "%s bytes" % rec.get("len", len(data)), frame))
    try:
        _decode_frame(data, linktype, rec, [], kids)
    except Exception as e:  # noqa: BLE001
        kids.append(_node("Decode error", str(e)))
    return kids, hexdump(data)


def _lt_name(lt):
    return {1: "Ethernet", 101: "Raw IP", 105: "802.11", 113: "Linux cooked", 127: "Radiotap + 802.11"}.get(lt, "link type %s" % lt)


def _abs_time(ts):
    if not ts or ts < 1e9:
        return "%.6f s" % ts
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) + (".%06d" % int(round((ts - int(ts)) * 1_000_000)))
    except (OverflowError, OSError, ValueError):
        return "%.6f" % ts


def _decode_frame(data, linktype, rec, layers, tree):
    if linktype == LT_RADIOTAP:
        if len(data) < 4:
            rec["proto"] = "Radiotap"
            rec["info"] = "Truncated radiotap header"
            return
        hlen = data[2] | (data[3] << 8)
        if tree is not None:
            tree.append(_node("Radiotap Header", "%s bytes" % hlen))
        _decode_frame(data[hlen:], LT_80211, rec, layers, tree)
        return
    if linktype == LT_LINUX_SLL:
        if len(data) < 16:
            rec["proto"] = "SLL"
            rec["info"] = "Truncated Linux cooked header"
            return
        rec["src"] = rec["src"] or mac(data[6:12])
        et = u16(data, 14)
        if tree is not None:
            tree.append(_node("Linux cooked capture", "type 0x%04x" % et, [_node("Source", rec["src"])]))
        _decode_ethertype(data[16:], et, rec, layers, tree)
        return
    if linktype == LT_80211:
        _decode_dot11(data, rec, layers, tree)
        return
    if linktype == LT_RAW:
        _decode_ip(data, rec, layers, tree)
        return
    # Ethernet and anything else that looks like it
    _decode_ethernet(data, rec, layers, tree)


def _decode_ethernet(data, rec, layers, tree):
    if len(data) < 14:
        rec["proto"] = "Ethernet"
        rec["info"] = "Truncated Ethernet header"
        layers.append("Ethernet")
        return
    dst, src, et = mac(data[0:6]), mac(data[6:12]), u16(data, 12)
    rec["src"] = rec["src"] or src
    rec["dst"] = rec["dst"] or dst
    off = 14
    vlan = None
    if et == 0x8100 and len(data) >= 18:
        vlan = u16(data, 14)
        et = u16(data, 16)
        off = 18
    layers.append("Ethernet")
    rec["proto"] = "Ethernet"
    rec["info"] = "%s → %s" % (src, dst)
    if tree is not None:
        kids = [_node("Destination", dst), _node("Source", src), _node("Type", "0x%04x" % et)]
        if vlan is not None:
            kids.append(_node("VLAN", str(vlan & 0x0FFF)))
        tree.append(_node("Ethernet II", "%s → %s" % (src, dst), kids))
    if et < 0x0600:
        # IEEE 802.3 + LLC
        _decode_llc(data[off:], rec, layers, tree)
        return
    _decode_ethertype(data[off:], et, rec, layers, tree)


def _decode_ethertype(payload, et, rec, layers, tree):
    if et == 0x0800:
        _decode_ipv4(payload, rec, layers, tree)
    elif et == 0x86DD:
        _decode_ipv6(payload, rec, layers, tree)
    elif et == 0x0806:
        _decode_arp(payload, rec, layers, tree)
    else:
        rec["proto"] = "Ethernet"
        rec["info"] = "Ethertype 0x%04x" % et


def _decode_llc(data, rec, layers, tree):
    if len(data) >= 8 and data[:6] == b"\xaa\xaa\x03\x00\x00\x00":
        et = u16(data, 6)
        if tree is not None:
            tree.append(_node("Logical-Link Control", "SNAP, type 0x%04x" % et))
        _decode_ethertype(data[8:], et, rec, layers, tree)
        return
    rec["proto"] = rec["proto"] or "LLC"
    rec["info"] = rec["info"] or "LLC"


def _decode_dot11(data, rec, layers, tree):
    layers.append("802.11")
    if len(data) < 10:
        rec["proto"] = "802.11"
        rec["info"] = "Truncated 802.11 header"
        return
    fc = data[0] | (data[1] << 8)
    typ, subtype = (data[0] >> 2) & 0x3, (data[0] >> 4) & 0xF
    to_ds, from_ds = data[1] & 0x1, (data[1] >> 1) & 0x1
    protected, order = (data[1] >> 6) & 0x1, (data[1] >> 7) & 0x1
    rec["proto"] = "802.11"
    kind = {0: "Management", 1: "Control", 2: "Data"}.get(typ, "Type %s" % typ)
    name = ({0: _MGMT, 1: _CTRL, 2: _DATA}.get(typ) or {}).get(subtype, "subtype %s" % subtype)
    rec["info"] = ("%s, %s" % (kind, name)).strip(", ")
    # addresses
    hdr = 24
    addr1 = mac(data[4:10]) if len(data) >= 10 else ""
    addr2 = mac(data[10:16]) if len(data) >= 16 else ""
    addr3 = mac(data[16:22]) if len(data) >= 22 else ""
    addr4 = ""
    if typ == 1:  # control frames are shorter
        hdr = 10 if subtype in (12, 13) else 16  # CTS/ACK have only addr1
    elif typ == 2 or typ == 0:
        if to_ds and from_ds:
            if len(data) >= 30:
                addr4 = mac(data[24:30])
            hdr = 30
        if typ == 2 and subtype in (8, 9, 10, 11, 12, 13, 14, 15):
            hdr += 2  # QoS
        if typ == 2 and order and subtype >= 8:
            hdr += 4  # HT control
    # address meaning
    if typ == 1:
        rec["dst"] = addr1
        rec["src"] = addr2
    elif to_ds and from_ds:
        rec["dst"], rec["src"] = addr3, addr4 or addr2
    elif to_ds:
        rec["dst"], rec["src"] = addr3, addr2
    elif from_ds:
        rec["dst"], rec["src"] = addr1, addr3
    else:
        rec["dst"], rec["src"] = addr1, addr2
    if tree is not None:
        kids = [
            _node("Type/Subtype", "%s, %s" % (kind, name)),
            _node("To DS / From DS", "%s / %s" % (to_ds, from_ds)),
            _node("Protected", "yes" if protected else "no"),
            _node("Receiver / Address 1", addr1),
        ]
        if addr2:
            kids.append(_node("Transmitter / Address 2", addr2))
        if addr3:
            kids.append(_node("Address 3", addr3))
        if addr4:
            kids.append(_node("Address 4", addr4))
        tree.append(_node("IEEE 802.11 %s" % name, "%s → %s" % (rec["src"], rec["dst"]), kids))
    if typ != 2 or protected:
        return
    body = data[hdr:]
    _decode_llc(body, rec, layers, tree)


def _decode_arp(data, rec, layers, tree):
    layers.append("ARP")
    rec["proto"] = "ARP"
    if len(data) < 8:
        rec["info"] = "Truncated ARP"
        return
    oper = u16(data, 6)
    sha, spa = mac(data[8:14]) if len(data) >= 14 else "", ipv4(data[14:18]) if len(data) >= 18 else ""
    tha, tpa = mac(data[18:24]) if len(data) >= 24 else "", ipv4(data[24:28]) if len(data) >= 28 else ""
    rec["src"], rec["dst"] = spa or rec["src"], tpa or rec["dst"]
    if oper == 1:
        rec["info"] = "Who has %s? Tell %s" % (tpa, spa)
    elif oper == 2:
        rec["info"] = "%s is at %s" % (spa, sha)
    else:
        rec["info"] = "opcode %s" % oper
    if tree is not None:
        tree.append(_node("Address Resolution Protocol", rec["info"], [
            _node("Opcode", "request" if oper == 1 else "reply" if oper == 2 else str(oper)),
            _node("Sender MAC", sha), _node("Sender IP", spa),
            _node("Target MAC", tha), _node("Target IP", tpa),
        ]))


def _decode_ip(data, rec, layers, tree):
    if not data:
        rec["proto"] = "IP"
        rec["info"] = "Empty"
        return
    ver = data[0] >> 4
    if ver == 4:
        _decode_ipv4(data, rec, layers, tree)
    elif ver == 6:
        _decode_ipv6(data, rec, layers, tree)
    else:
        rec["proto"] = "IP"
        rec["info"] = "Unknown IP version %s" % ver


def _decode_ipv4(data, rec, layers, tree):
    layers.append("IPv4")
    if len(data) < 20:
        rec["proto"] = "IPv4"
        rec["info"] = "Truncated IPv4 header"
        return
    ihl = (data[0] & 0xF) * 4
    total, ident, ttl, proto = u16(data, 2), u16(data, 4), data[8], data[9]
    src, dst = ipv4(data[12:16]), ipv4(data[16:20])
    rec["src"], rec["dst"] = src, dst
    rec["proto"] = "IPv4"
    rec["info"] = "%s → %s" % (src, dst)
    rec["_ip_src"], rec["_ip_dst"] = src, dst
    if tree is not None:
        tree.append(_node("Internet Protocol Version 4", "%s → %s" % (src, dst), [
            _node("Source", src), _node("Destination", dst),
            _node("Protocol", str(proto)), _node("TTL", str(ttl)),
            _node("Total length", "%s bytes" % total), _node("Identification", "0x%04x" % ident),
        ]))
    payload = data[ihl:] if ihl >= 20 else data[20:]
    _decode_l4(proto, payload, rec, layers, tree, ip6=False)


def _decode_ipv6(data, rec, layers, tree):
    layers.append("IPv6")
    if len(data) < 40:
        rec["proto"] = "IPv6"
        rec["info"] = "Truncated IPv6 header"
        return
    payload_len, nxt, hop = u16(data, 4), data[6], data[7]
    src, dst = ipv6(data[8:24]), ipv6(data[24:40])
    rec["src"], rec["dst"] = src, dst
    rec["proto"] = "IPv6"
    rec["info"] = "%s → %s" % (src, dst)
    rec["_ip_src"], rec["_ip_dst"] = src, dst
    if tree is not None:
        tree.append(_node("Internet Protocol Version 6", "%s → %s" % (src, dst), [
            _node("Source", src), _node("Destination", dst),
            _node("Next header", str(nxt)), _node("Hop limit", str(hop)),
            _node("Payload length", "%s bytes" % payload_len),
        ]))
    off, guard = 40, 0
    proto = nxt
    while proto in (0, 43, 44, 51, 60) and guard < 8 and off < len(data):
        if off + 2 > len(data):
            break
        nxt2 = data[off]
        extlen = (data[off + 1] + 1) * 8 if proto != 44 else 8
        if proto == 51:
            extlen = (data[off + 1] + 2) * 4
        off += extlen
        proto = nxt2
        guard += 1
    _decode_l4(proto, data[off:], rec, layers, tree, ip6=True)


def _decode_l4(proto, payload, rec, layers, tree, ip6=False):
    if proto == 6:
        _decode_tcp(payload, rec, layers, tree)
    elif proto == 17:
        _decode_udp(payload, rec, layers, tree)
    elif proto == 1 and not ip6:
        _decode_icmp(payload, rec, layers, tree)
    elif proto == 58 or (proto == 1 and ip6):
        _decode_icmp6(payload, rec, layers, tree)
    else:
        rec["proto"] = {2: "IGMP"}.get(proto, rec["proto"])
        rec["info"] = rec["info"] or ("Protocol %s, %s bytes" % (proto, len(payload)))


def _flag_names(bits):
    return [n for m, n in _TCP_FLAGS if bits & m]


def _decode_tcp(data, rec, layers, tree):
    layers.append("TCP")
    rec["proto"] = "TCP"
    if len(data) < 20:
        rec["info"] = "Truncated TCP header"
        return
    sport, dport = u16(data, 0), u16(data, 2)
    seq, ack = u32(data, 4), u32(data, 8)
    offset = (data[12] >> 4) * 4
    flags = data[13]
    win = u16(data, 14)
    names = _flag_names(flags)
    rec["_sport"], rec["_dport"] = sport, dport
    rec["info"] = "%s → %s [%s] Seq=%s Win=%s" % (sport, dport, ", ".join(names) or "none", seq, win)
    if flags & 0x10:
        rec["info"] += " Ack=%s" % ack
    if tree is not None:
        tree.append(_node("Transmission Control Protocol", "%s → %s" % (sport, dport), [
            _node("Source port", str(sport)), _node("Destination port", str(dport)),
            _node("Sequence number", str(seq)), _node("Acknowledgment number", str(ack)),
            _node("Flags", "0x%02x (%s)" % (flags, ", ".join(names) or "none")),
            _node("Window", str(win)),
        ]))
    payload = data[offset:] if offset >= 20 else data[20:]
    _decode_payload(payload, sport, dport, rec, layers, tree, udp=False)


def _decode_udp(data, rec, layers, tree):
    layers.append("UDP")
    rec["proto"] = "UDP"
    if len(data) < 8:
        rec["info"] = "Truncated UDP header"
        return
    sport, dport, length = u16(data, 0), u16(data, 2), u16(data, 4)
    rec["_sport"], rec["_dport"] = sport, dport
    rec["info"] = "%s → %s Len=%s" % (sport, dport, length)
    if tree is not None:
        tree.append(_node("User Datagram Protocol", "%s → %s" % (sport, dport), [
            _node("Source port", str(sport)), _node("Destination port", str(dport)),
            _node("Length", str(length)),
        ]))
    _decode_payload(data[8:], sport, dport, rec, layers, tree, udp=True)


def _decode_icmp(data, rec, layers, tree):
    layers.append("ICMP")
    rec["proto"] = "ICMP"
    typ = data[0] if data else 0
    code = data[1] if len(data) > 1 else 0
    rec["info"] = _ICMP.get(typ, "Type %s" % typ)
    if typ in (0, 8) and len(data) >= 8:
        rec["info"] += ", id=%s seq=%s" % (u16(data, 4), u16(data, 6))
    elif typ == 3:
        rec["info"] += " (code %s)" % code
    if tree is not None:
        tree.append(_node("Internet Control Message Protocol", rec["info"], [_node("Type", str(typ)), _node("Code", str(code))]))


def _decode_icmp6(data, rec, layers, tree):
    layers.append("ICMP")
    rec["proto"] = "ICMPv6"
    typ = data[0] if data else 0
    rec["info"] = _ICMP6.get(typ, "Type %s" % typ)
    if tree is not None:
        tree.append(_node("ICMPv6", rec["info"], [_node("Type", str(typ)), _node("Code", str(data[1] if len(data) > 1 else 0))]))


def _decode_payload(payload, sport, dport, rec, layers, tree, udp):
    ports = {sport, dport}
    if 53 in ports or 5353 in ports:
        if _try_dns(payload, rec, layers, tree, mdns=5353 in ports, udp=udp):
            return
    if not udp and _try_http(payload, rec, layers, tree):
        return
    if not udp and _try_tls(payload, rec, layers, tree):
        return
    if udp and (67 in ports or 68 in ports):
        if _try_dhcp(payload, rec, layers, tree):
            return
    # Port-based hint only when there is a payload that was not recognised as HTTP or TLS.
    # A bare SYN/ACK to 443 stays TCP (like Wireshark); Application Data-less empty segments stay TCP too.
    if payload and not udp and rec["proto"] == "TCP":
        if 443 in ports:
            rec["proto"] = "TLS"
            layers.append("TLS")
            rec["info"] += "  [TLS]"
        elif 80 in ports:
            rec["proto"] = "HTTP"
            layers.append("HTTP")


def _try_http(payload, rec, layers, tree):
    if not payload:
        return False
    if not any(payload.startswith(s) for s in _HTTP_START):
        return False
    layers.append("HTTP")
    rec["proto"] = "HTTP"
    line = payload.split(b"\r\n", 1)[0].decode("ascii", "replace")[:160]
    host = ""
    for raw in payload[:800].split(b"\r\n"):
        if raw.lower().startswith(b"host:"):
            host = raw[5:].strip().decode("ascii", "replace")
            break
    rec["info"] = line + ("  (Host: %s)" % host if host else "")
    if tree is not None:
        kids = [_node("Request line" if not line.startswith("HTTP/") else "Status line", line)]
        if host:
            kids.append(_node("Host", host))
        tree.append(_node("Hypertext Transfer Protocol", line, kids))
    return True


def _try_tls(payload, rec, layers, tree):
    if len(payload) < 5 or payload[0] not in (0x14, 0x15, 0x16, 0x17):
        return False
    ver = u16(payload, 1)
    ln = u16(payload, 3)
    if ver < 0x0300 or ver > 0x0304 or ln > 16000:
        return False
    layers.append("TLS")
    rec["proto"] = "TLS"
    kind = {0x14: "Change Cipher Spec", 0x15: "Alert", 0x16: "Handshake", 0x17: "Application Data"}.get(payload[0], "record")
    rec["info"] = "TLS " + kind
    sni = ""
    hs = ""
    if payload[0] == 0x16 and len(payload) >= 6:
        hst = payload[5]
        hs = {1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 11: "Certificate",
              12: "Server Key Exchange", 14: "Server Hello Done", 16: "Client Key Exchange",
              20: "Finished"}.get(hst, "type %s" % hst)
        rec["info"] = "TLS " + hs
        if hst == 1:
            sni = _tls_sni(payload[5:])
            if sni:
                rec["info"] += " (SNI %s)" % sni
    if tree is not None:
        kids = [_node("Content type", kind), _node("Version", "0x%04x" % ver), _node("Length", str(ln))]
        if hs:
            kids.append(_node("Handshake", hs))
        if sni:
            kids.append(_node("Server name", sni))
        tree.append(_node("Transport Layer Security", rec["info"], kids))
    return True


def _tls_sni(hs):
    """hs starts at the handshake type byte of a Client Hello."""
    try:
        if hs[0] != 1 or len(hs) < 38:
            return ""
        ln = (hs[1] << 16) | (hs[2] << 8) | hs[3]
        body = hs[4:4 + ln]
        # version(2) random(32) session_id_len(1) + sid + cipher_suites + compressions + extensions
        p = 2 + 32
        if p >= len(body):
            return ""
        p += 1 + body[p]
        if p + 2 > len(body):
            return ""
        p += 2 + u16(body, p)
        if p + 1 > len(body):
            return ""
        p += 1 + body[p]
        if p + 2 > len(body):
            return ""
        ext_len = u16(body, p)
        p += 2
        end = min(len(body), p + ext_len)
        while p + 4 <= end:
            typ, elen = u16(body, p), u16(body, p + 2)
            p += 4
            if typ == 0 and p + elen <= end and elen >= 5:
                # list_len(2) name_type(1) name_len(2) name
                nlen = u16(body, p + 3)
                return body[p + 5:p + 5 + nlen].decode("ascii", "replace")
            p += elen
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _try_dhcp(payload, rec, layers, tree):
    if len(payload) < 240 or payload[236:240] != b"\x63\x82\x53\x63":
        return False
    layers.append("DHCP")
    rec["proto"] = "DHCP"
    op = {1: "Boot request", 2: "Boot reply"}.get(payload[0], "op %s" % payload[0])
    msg = ""
    i = 240
    while i < len(payload):
        t = payload[i]
        if t == 255:
            break
        if t == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            break
        ln = payload[i + 1]
        if t == 53 and ln >= 1 and i + 2 < len(payload):
            msg = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}.get(payload[i + 2], "type %s" % payload[i + 2])
        i += 2 + ln
    rec["info"] = "DHCP " + (msg or op)
    if tree is not None:
        tree.append(_node("DHCP", rec["info"], [_node("Message type", msg or op)]))
    return True


def _try_dns(payload, rec, layers, tree, mdns, udp):
    if not udp:
        if len(payload) < 2:
            return False
        payload = payload[2:]  # TCP DNS length prefix
    if len(payload) < 12:
        return False
    tid = u16(payload, 0)
    flags = u16(payload, 2)
    # heuristic: if it doesn't look like DNS, bail (QR/opcode reserved bits can still be odd)
    qd, an, ns, ar = u16(payload, 4), u16(payload, 6), u16(payload, 8), u16(payload, 10)
    if qd > 64 or an > 256:
        return False
    qname, qtype, off = "", 0, 12
    if qd:
        qname, off = _dns_name(payload, 12)
        if off + 4 <= len(payload):
            qtype = u16(payload, off)
    typ = _DNS_TYPES.get(qtype, "type %s" % qtype) if qtype else ""
    response = bool(flags & 0x8000)
    label = "MDNS" if mdns else "DNS"
    layers.append("DNS")
    rec["proto"] = label
    kind = "response" if response else "query"
    rec["info"] = "%s %s 0x%04x" % (label, kind, tid)
    if typ or qname:
        rec["info"] += " %s %s" % (typ, qname)
    answers = []
    if response and an and off:
        off = off + 4  # skip qtype qclass of the question
        for _ in range(min(an, 8)):
            name, off = _dns_name(payload, off)
            if off + 10 > len(payload):
                break
            atype, _cls, _ttl, rdlen = u16(payload, off), u16(payload, off + 2), u32(payload, off + 4), u16(payload, off + 8)
            off += 10
            rdata = payload[off:off + rdlen]
            off += rdlen
            if atype == 1 and len(rdata) == 4:
                answers.append(ipv4(rdata))
            elif atype == 28 and len(rdata) == 16:
                answers.append(ipv6(rdata))
            elif atype in (2, 5, 12):
                n, _ = _dns_name(payload, off - rdlen)
                answers.append(n)
        if answers:
            rec["info"] += " " + ", ".join(answers[:5])
    if tree is not None:
        kids = [_node("Transaction id", "0x%04x" % tid), _node("Type", kind),
                _node("Questions", str(qd)), _node("Answers", str(an))]
        if qname:
            kids.append(_node("Query", ("%s %s" % (typ, qname)).strip()))
        for a in answers:
            kids.append(_node("Answer", a))
        tree.append(_node(label, rec["info"], kids))
    return True


def _dns_name(data, offset, depth=0):
    """Parse a DNS name at offset. Returns (name, offset_after_name). Follows compression pointers."""
    if depth > 10 or offset >= len(data):
        return "", offset
    labels, pos, jumped, end = [], offset, False, offset
    for _ in range(20):
        if pos >= len(data):
            break
        ln = data[pos]
        if ln == 0:
            if not jumped:
                end = pos + 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            jumped = True
            rest, _ = _dns_name(data, ptr, depth + 1)
            if rest:
                labels.append(rest)
            break
        if ln & 0xC0:
            break
        pos += 1
        if pos + ln > len(data):
            break
        lab = data[pos:pos + ln]
        try:
            labels.append(lab.decode("idna"))
        except Exception:  # noqa: BLE001
            labels.append(lab.decode("latin-1", "replace"))
        pos += ln
        if not jumped:
            end = pos
    return ".".join(labels), end


# ---------------------------------------------------------------------------------------------- filters and sessions
def match_packet(p, q="", proto="", ip="", port=None):
    if proto:
        want = proto.strip().upper()
        aliases = {"ICMP": {"ICMP", "ICMPV6"}, "DNS": {"DNS", "MDNS"}, "IPV4": {"IPV4"}, "IPV6": {"IPV6"},
                   "802.11": {"802.11"}, "ETHERNET": {"ETHERNET"}}
        names = {x.upper() for x in p.get("layers") or []}
        names.add((p.get("proto") or "").upper())
        if want == "TCP":
            if not names.intersection({"TCP", "HTTP", "TLS"}):
                return False
        elif want == "UDP":
            if not names.intersection({"UDP", "DNS", "MDNS", "DHCP"}):
                return False
        elif want in aliases:
            if not names.intersection(aliases[want]):
                return False
        elif want not in names:
            return False
    if ip:
        s = ip.strip()
        hay = [p.get("src") or "", p.get("dst") or "", p.get("_ip_src") or "", p.get("_ip_dst") or ""]
        ok = False
        try:
            net = ipaddress.ip_network(s, strict=False)
            for h in hay:
                try:
                    if h and ipaddress.ip_address(h) in net:
                        ok = True
                        break
                except ValueError:
                    continue
        except ValueError:
            sl = s.lower()
            ok = any(sl in h.lower() for h in hay if h)
        if not ok:
            return False
    if port not in (None, "", 0):
        try:
            n = int(port)
        except (TypeError, ValueError):
            return False
        if p.get("_sport") != n and p.get("_dport") != n:
            return False
    if q:
        if q.strip().lower() not in (p.get("hay") or ""):
            return False
    return True


def list_captures(folder):
    """*.pcap / *.pcapng in folder, newest first. Does not parse the files."""
    out = []
    if not folder or not os.path.isdir(folder):
        return out
    try:
        names = os.listdir(folder)
    except OSError:
        return out
    for name in names:
        ext = os.path.splitext(name)[1].lower()
        if ext not in (".pcap", ".pcapng"):
            continue
        path = os.path.join(folder, name)
        try:
            st = os.stat(path)
        except OSError:
            continue
        if not os.path.isfile(path):
            continue
        out.append({"name": name, "path": os.path.abspath(path), "size": st.st_size, "mtime": int(st.st_mtime)})
    out.sort(key=lambda x: -x["mtime"])
    return out[:200]


def allowed_path(path, folders=(), extra=()):
    """Resolved path if it is a .pcap/.pcapng the user may open; raises ViewerError otherwise."""
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ViewerError("That is not a valid file path.")
    path = os.path.realpath(os.path.abspath(path.strip()))
    ext = os.path.splitext(path)[1].lower()
    if ext not in (".pcap", ".pcapng"):
        raise ViewerError("The viewer opens .pcap and .pcapng files only.")
    if not os.path.isfile(path):
        raise ViewerError("That file was not found.")
    if path in extra:
        return path
    for folder in folders:
        if not folder:
            continue
        try:
            root = os.path.realpath(os.path.abspath(folder))
            if os.path.commonpath([root, path]) == root:
                return path
        except (ValueError, OSError):
            continue
    raise ViewerError("That file is not in the capture folder. Use Open file to pick it.")


class Store:
    """Open captures kept in memory (summaries only). Safe to use from the server thread and the monitor thread."""

    def __init__(self, max_sessions=4):
        self.lock = threading.Lock()
        self.sessions = {}
        self.allowed = set()
        self.max_sessions = max_sessions

    def allow(self, path):
        with self.lock:
            self.allowed.add(os.path.realpath(os.path.abspath(path)))

    def open(self, path, folders=()):
        with self.lock:
            extra = set(self.allowed)
        path = allowed_path(path, folders, extra)
        with self.lock:
            for sid, ses in self.sessions.items():
                if ses["path"] == path:
                    return self._public(sid, ses)
        t0 = time.time()
        idx = index_file(path)
        idx["opened"] = time.time()
        idx["index_ms"] = int((time.time() - t0) * 1000)
        sid = uuid.uuid4().hex[:12]
        with self.lock:
            while len(self.sessions) >= self.max_sessions:
                oldest = min(self.sessions, key=lambda k: self.sessions[k]["opened"])
                self.sessions.pop(oldest, None)
            self.sessions[sid] = idx
            self.allowed.add(path)
        return self._public(sid, idx)

    def meta(self, sid):
        with self.lock:
            ses = self.sessions.get(sid)
            if not ses:
                raise ViewerError("That capture is no longer open. Open it again from the list.")
            return self._public(sid, ses)

    def packets(self, sid, offset=0, limit=100, q="", proto="", ip="", port=None):
        with self.lock:
            ses = self.sessions.get(sid)
            if not ses:
                raise ViewerError("That capture is no longer open. Open it again from the list.")
            items = ses["packets"]
        try:
            offset = max(0, int(offset))
            limit = min(PAGE_MAX, max(1, int(limit)))
        except (TypeError, ValueError):
            raise ViewerError("offset and limit must be numbers.") from None
        if q or proto or ip or port not in (None, "", 0):
            items = [p for p in items if match_packet(p, q, proto, ip, port)]
        page = items[offset:offset + limit]
        out = [_row(p) for p in page]
        return {"id": sid, "offset": offset, "limit": limit, "matched": len(items), "total": len(self._count(sid)), "packets": out}

    def _count(self, sid):
        with self.lock:
            ses = self.sessions.get(sid)
            return ses["packets"] if ses else []

    def packet(self, sid, n):
        try:
            n = int(n)
        except (TypeError, ValueError):
            raise ViewerError("Packet number must be a whole number.") from None
        with self.lock:
            ses = self.sessions.get(sid)
            if not ses:
                raise ViewerError("That capture is no longer open. Open it again from the list.")
            if n < 1 or n > len(ses["packets"]):
                raise ViewerError("There is no packet %s in this file." % n)
            rec = ses["packets"][n - 1]
            path, off, caplen, lt, iface = ses["path"], rec["off"], rec["caplen"], rec["linktype"], rec.get("if") or ""
        try:
            with open(path, "rb") as f:
                f.seek(off)
                data = f.read(caplen)
        except OSError as e:
            raise ViewerError("Could not read the packet: %s" % e) from None
        # Recreate a fresh rec so the tree decode can fill ports etc. without mutating the summary.
        tmp = dict(rec)
        tree, dump = decode_tree(data, lt, tmp, iface)
        return {"id": sid, "n": n, "summary": _row(rec), "tree": tree, "hex": dump, "length": len(data)}

    def _public(self, sid, ses):
        return {
            "id": sid,
            "path": ses["path"],
            "name": ses["name"],
            "size": ses["size"],
            "count": ses["count"],
            "bytes": ses["bytes"],
            "interfaces": ses["interfaces"],
            "warning": ses.get("warning") or "",
            "index_ms": ses.get("index_ms", 0),
        }


def _row(p):
    return {"n": p["n"], "t": p["t"], "src": p["src"], "dst": p["dst"], "proto": p["proto"], "len": p["len"], "info": p["info"]}
