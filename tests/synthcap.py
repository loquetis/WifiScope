"""Synthetic demo captures (documentation MACs, TEST-NET IPs only). Used by tests and screenshots."""
import os, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import viewer

MAC_A = bytes.fromhex("00005e005301")
MAC_B = bytes.fromhex("00005e005302")
MAC_C = bytes.fromhex("00005e0053aa")
IP_A = bytes.fromhex("c0000201")      # 192.0.2.1
IP_B = bytes.fromhex("c6336401")      # 198.51.100.1
IP_C = bytes.fromhex("cb007101")      # 203.0.113.1

def eth(payload, et, src=MAC_A, dst=MAC_B):
    return dst + src + struct.pack("!H", et) + payload

def ipv4(payload, proto, src=IP_A, dst=IP_B, ttl=64):
    total = 20 + len(payload)
    return struct.pack("!BBHHHBBH", 0x45, 0, total, 0x1234, 0, ttl, proto, 0) + src + dst + payload

def ipv6(payload, nxt, src=None, dst=None):
    src = src or bytes.fromhex("20010db8000000000000000000000001")
    dst = dst or bytes.fromhex("20010db8000000000000000000000002")
    return struct.pack("!IHBB", 0x60000000, len(payload), nxt, 64) + src + dst + payload

def tcp(payload=b"", sport=49152, dport=80, flags=0x18, seq=1, ack=1):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0) + payload

def udp(payload=b"", sport=12345, dport=53):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

def arp(oper=1, spa=IP_A, tpa=IP_B, sha=MAC_A, tha=b"\x00"*6):
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, oper) + sha + spa + tha + tpa

def icmp(typ=8, code=0, ident=1, seq=1):
    return struct.pack("!BBHHH", typ, code, 0, ident, seq) + b"ping"

def llc_snap(payload, et):
    return b"\xaa\xaa\x03\x00\x00\x00" + struct.pack("!H", et) + payload

def dot11_data(payload, src=MAC_A, dst=MAC_B, bssid=MAC_C, qos=True):
    fc = 0x88 if qos else 0x08
    hdr = bytes([fc, 0x02]) + b"\x00\x00" + dst + bssid + src + b"\x00\x00"
    if qos:
        hdr += b"\x00\x00"
    return hdr + payload

def dns_query(name="example.com", typ=1, tid=0xABCD):
    def enc(n):
        out = b""
        for lab in n.split("."):
            b = lab.encode("ascii")
            out += bytes([len(b)]) + b
        return out + b"\x00"
    return struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + enc(name) + struct.pack("!HH", typ, 1)

def dns_answer(name="example.com", ip=IP_C, typ=1, tid=0xABCD):
    def enc(n):
        out = b""
        for lab in n.split("."):
            b = lab.encode("ascii")
            out += bytes([len(b)]) + b
        return out + b"\x00"
    q = enc(name) + struct.pack("!HH", typ, 1)
    rr = b"\xc0\x0c" + struct.pack("!HHIH", typ, 1, 60, 4) + ip
    return struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + q + rr

def http_get():
    return b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"

def tls_client_hello(sni="example.com"):
    name = sni.encode("ascii")
    sni_body = struct.pack("!HBH", 1 + 2 + len(name), 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sni_body)) + sni_body
    body = struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x00\x2f" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = bytes([1]) + struct.pack("!I", len(body))[1:] + body
    return bytes([0x16, 0x03, 0x03]) + struct.pack("!H", len(hs)) + hs

def demo_packets():
    return [
        (1.000, eth(ipv4(tcp(flags=0x02, dport=443, sport=51000, seq=0), 6), 0x0800)),
        (1.001, eth(ipv4(tcp(flags=0x12, dport=51000, sport=443, seq=0, ack=1), 6, src=IP_B, dst=IP_A), 0x0800)),
        (1.010, eth(ipv4(tcp(http_get(), dport=80, sport=51001, flags=0x18), 6), 0x0800)),
        (1.020, eth(ipv4(tcp(tls_client_hello(), dport=443, sport=51002, flags=0x18), 6), 0x0800)),
        (1.030, eth(ipv4(udp(dns_query(), sport=53001, dport=53), 17), 0x0800)),
        (1.031, eth(ipv4(udp(dns_answer(), sport=53, dport=53001), 17, src=IP_B, dst=IP_A), 0x0800)),
        (1.040, eth(ipv4(icmp(), 1, dst=IP_C), 0x0800)),
        (1.050, eth(arp(), 0x0806)),
        (1.060, eth(ipv6(tcp(flags=0x02, dport=22, sport=41000), 6), 0x86DD)),
        (1.070, eth(ipv4(udp(b"hello", sport=40000, dport=40001), 17), 0x0800)),
        (1.080, dot11_data(llc_snap(ipv4(tcp(flags=0x02, dport=443, sport=61000), 6), 0x0800))),
    ]

def write_demo(path, linktype=None):
    """Write a mixed demo pcapng. Packet 11 is 802.11; if linktype is Ethernet the first 10 are used."""
    pkts = demo_packets()
    if linktype == viewer.LT_80211:
        viewer.write_pcapng(path, [pkts[-1]], linktype=viewer.LT_80211, name="Wi-Fi demo")
    else:
        viewer.write_pcapng(path, pkts[:-1], linktype=viewer.LT_ETHERNET, name="demo")
    return path
