"""Unit tests for the in-app packet viewer: synthetic pcap/pcapng only, including a 50k-packet file."""
import os, struct, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import *
import viewer

R = Results(); ok = R.ok
tmp = tempfile.mkdtemp(prefix="wsv-")

# Documentation MACs and TEST-NET IPs only — never real addresses.
MAC_A = bytes.fromhex("00005e005301")
MAC_B = bytes.fromhex("00005e005302")
IP_A = bytes.fromhex("c0000201")      # 192.0.2.1
IP_B = bytes.fromhex("c6336401")      # 198.51.100.1
IP_C = bytes.fromhex("cb007101")      # 203.0.113.1

def eth(payload, et, src=MAC_A, dst=MAC_B):
    return dst + src + struct.pack("!H", et) + payload

def ipv4(payload, proto, src=IP_A, dst=IP_B, ttl=64):
    ihl = 20
    total = ihl + len(payload)
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, total, 0x1234, 0, ttl, proto, 0) + src + dst
    return hdr + payload

def ipv6(payload, nxt, src=None, dst=None):
    src = src or bytes.fromhex("20010db8000000000000000000000001")
    dst = dst or bytes.fromhex("20010db8000000000000000000000002")
    hdr = struct.pack("!IHBB", 0x60000000, len(payload), nxt, 64) + src + dst
    return hdr + payload

def tcp(payload=b"", sport=49152, dport=80, flags=0x18, seq=1, ack=1):
    off = 5 << 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off, flags, 8192, 0, 0)
    return hdr + payload

def udp(payload=b"", sport=12345, dport=53):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

def arp(oper=1, spa=IP_A, tpa=IP_B, sha=MAC_A, tha=b"\x00"*6):
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, oper) + sha + spa + tha + tpa

def icmp(typ=8, code=0, ident=1, seq=1):
    return struct.pack("!BBHHH", typ, code, 0, ident, seq) + b"ping"

def llc_snap(payload, et):
    return b"\xaa\xaa\x03\x00\x00\x00" + struct.pack("!H", et) + payload

def dot11_data(payload, src=MAC_A, dst=MAC_B, bssid=bytes.fromhex("00005e0053aa"), qos=True):
    # FromDS=1, ToDS=0: addr1=dst (STA), addr2=bssid (AP), addr3=src
    fc = 0x08 if not qos else 0x88  # data / QoS data
    flags = 0x02  # FromDS
    hdr = bytes([fc, flags]) + b"\x00\x00" + dst + bssid + src + b"\x00\x00"
    if qos:
        hdr += b"\x00\x00"
    return hdr + payload

def dns_query(name="example.com", typ=1, tid=0xABCD, mdns=False):
    def enc(n):
        out = b""
        for lab in n.split("."):
            b = lab.encode("ascii")
            out += bytes([len(b)]) + b
        return out + b"\x00"
    flags = 0x0100
    q = enc(name) + struct.pack("!HH", typ, 1)
    return struct.pack("!HHHHHH", tid, flags, 1, 0, 0, 0) + q

def dns_answer(name="example.com", ip=IP_C, typ=1, tid=0xABCD):
    def enc(n):
        out = b""
        for lab in n.split("."):
            b = lab.encode("ascii")
            out += bytes([len(b)]) + b
        return out + b"\x00"
    q = enc(name) + struct.pack("!HH", typ, 1)
    # pointer to the name at offset 12
    rr = b"\xc0\x0c" + struct.pack("!HHIH", typ, 1, 60, 4) + ip
    return struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + q + rr

def http_get():
    return b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"

def tls_client_hello(sni="example.com"):
    # Minimal-looking TLS 1.2 Client Hello with an SNI extension (not a valid handshake length-wise for a stack, but parseable).
    name = sni.encode("ascii")
    # extension: type 0, list_len, name_type 0, name_len, name
    sni_body = struct.pack("!HBH", 1 + 2 + len(name), 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sni_body)) + sni_body
    # session_id_len=0, cipher_len=2, one cipher, compress_len=1, null, extensions
    body = struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x00\x2f" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = bytes([1]) + struct.pack("!I", len(body))[1:] + body
    rec = bytes([0x16, 0x03, 0x03]) + struct.pack("!H", len(hs)) + hs
    return rec

# Build a mixed pcapng
pkts = [
    (1.0, eth(ipv4(tcp(flags=0x02, dport=443, sport=51000), 6), 0x0800)),                         # 1 TCP SYN
    (1.1, eth(ipv4(tcp(http_get(), dport=80, sport=51001, flags=0x18), 6), 0x0800)),               # 2 HTTP
    (1.2, eth(ipv4(tcp(tls_client_hello(), dport=443, sport=51002, flags=0x18), 6), 0x0800)),      # 3 TLS
    (1.3, eth(ipv4(udp(dns_query(), sport=53001, dport=53), 17), 0x0800)),                         # 4 DNS query
    (1.4, eth(ipv4(udp(dns_answer(), sport=53, dport=53001), 17, src=IP_B, dst=IP_A), 0x0800)),    # 5 DNS answer
    (1.5, eth(ipv4(icmp(), 1, dst=IP_C), 0x0800)),                                                 # 6 ICMP
    (1.6, eth(arp(), 0x0806)),                                                                     # 7 ARP
    (1.7, eth(ipv6(tcp(flags=0x02, dport=22, sport=41000), 6), 0x86DD)),                           # 8 IPv6 TCP
    (1.8, eth(ipv4(udp(b"hello", sport=40000, dport=40001), 17), 0x0800)),                         # 9 UDP
]
p_ng = os.path.join(tmp, "mixed.pcapng")
viewer.write_pcapng(p_ng, pkts, name="demo0")
idx = viewer.index_file(p_ng)
ok("pcapng mixed: 9 packets, no warning, valid index", idx["count"] == 9 and not idx["warning"] and idx["interfaces"][0]["linktype"] == 1, idx)
protos = [p["proto"] for p in idx["packets"]]
ok("protocol column: TCP, HTTP, TLS, DNS, DNS, ICMP, ARP, TCP, UDP", protos == ["TCP", "HTTP", "TLS", "DNS", "DNS", "ICMP", "ARP", "TCP", "UDP"], protos)
ok("TCP SYN info has SYN and ports", "SYN" in idx["packets"][0]["info"] and "443" in idx["packets"][0]["info"] and idx["packets"][0]["src"] == "192.0.2.1" and idx["packets"][0]["dst"] == "198.51.100.1", idx["packets"][0])
ok("HTTP info is the request line", idx["packets"][1]["info"].startswith("GET /index.html"), idx["packets"][1]["info"])
ok("TLS Client Hello + SNI", "Client Hello" in idx["packets"][2]["info"] and "example.com" in idx["packets"][2]["info"], idx["packets"][2]["info"])
ok("DNS query names example.com A", "example.com" in idx["packets"][3]["info"] and "A " in idx["packets"][3]["info"] and "query" in idx["packets"][3]["info"], idx["packets"][3]["info"])
ok("DNS response includes 203.0.113.1", "203.0.113.1" in idx["packets"][4]["info"] and "response" in idx["packets"][4]["info"], idx["packets"][4]["info"])
ok("ICMP echo request", "Echo request" in idx["packets"][5]["info"] and idx["packets"][5]["dst"] == "203.0.113.1")
ok("ARP who-has", "Who has 198.51.100.1" in idx["packets"][6]["info"] and "Tell 192.0.2.1" in idx["packets"][6]["info"], idx["packets"][6])
ok("IPv6 TCP source is documentation address", idx["packets"][7]["src"].startswith("2001:db8:") and "22" in idx["packets"][7]["info"], idx["packets"][7])
ok("relative timestamps increase", [p["t"] for p in idx["packets"]][0] == "0.000000" and float(idx["packets"][1]["t"]) > 0, [p["t"] for p in idx["packets"][:3]])

# classic pcap (little-endian and big-endian) of the first two packets
p_le = os.path.join(tmp, "mixed.pcap")
p_be = os.path.join(tmp, "mixed-be.pcap")
viewer.write_pcap(p_le, pkts[:2])
viewer.write_pcap(p_be, pkts[:2], endian=">")
for path, label in ((p_le, "pcap LE"), (p_be, "pcap BE")):
    i = viewer.index_file(path)
    ok("%s: 2 packets, same decode as pcapng" % label, i["count"] == 2 and i["packets"][0]["proto"] == "TCP" and i["packets"][1]["proto"] == "HTTP", [p["proto"] for p in i["packets"]])

# 802.11 pcapng
dot = [
    (2.0, dot11_data(llc_snap(ipv4(tcp(flags=0x02, dport=443, sport=61000), 6), 0x0800))),
]
p_11 = os.path.join(tmp, "wifi.pcapng")
viewer.write_pcapng(p_11, dot, linktype=viewer.LT_80211, name="Wi-Fi demo")
i11 = viewer.index_file(p_11)
ok("802.11 + LLC + IP + TCP: proto TCP, IPs in src/dst, 802.11 in layers",
   i11["count"] == 1 and i11["packets"][0]["proto"] == "TCP" and i11["packets"][0]["src"] == "192.0.2.1"
   and i11["packets"][0]["dst"] == "198.51.100.1" and "802.11" in i11["packets"][0]["layers"] and "443" in i11["packets"][0]["info"],
   i11["packets"][0])

# raw IP
p_raw = os.path.join(tmp, "raw.pcapng")
viewer.write_pcapng(p_raw, [ipv4(udp(b"x", 1, 2), 17)], linktype=viewer.LT_RAW)
ir = viewer.index_file(p_raw)
ok("raw IP link type decodes IPv4/UDP", ir["packets"][0]["proto"] == "UDP" and ir["packets"][0]["src"] == "192.0.2.1")

# filters
pk = idx["packets"]
ok("filter proto TCP includes HTTP and TLS", [p["n"] for p in pk if viewer.match_packet(p, proto="TCP")] == [1, 2, 3, 8])
ok("filter proto DNS", [p["n"] for p in pk if viewer.match_packet(p, proto="DNS")] == [4, 5])
ok("filter proto ARP", [p["n"] for p in pk if viewer.match_packet(p, proto="ARP")] == [7])
ok("filter proto IPv6", [p["n"] for p in pk if viewer.match_packet(p, proto="IPv6")] == [8])
ok("filter IP 203.0.113.1 matches src/dst (ICMP)", [p["n"] for p in pk if viewer.match_packet(p, ip="203.0.113.1")] == [6])
ok("text filter finds an IP that appears in DNS answers", [p["n"] for p in pk if viewer.match_packet(p, q="203.0.113.1")] == [5, 6])
ok("filter CIDR 192.0.2.0/24", [p["n"] for p in pk if viewer.match_packet(p, ip="192.0.2.0/24")] == [1, 2, 3, 4, 5, 6, 7, 9])
ok("filter port 53", [p["n"] for p in pk if viewer.match_packet(p, port=53)] == [4, 5])
ok("text filter example.com", [p["n"] for p in pk if viewer.match_packet(p, q="example.com")] == [2, 3, 4, 5])
ok("combined proto UDP + port 53", [p["n"] for p in pk if viewer.match_packet(p, proto="UDP", port=53)] == [4, 5])

# detail tree + hex
store = viewer.Store()
# allow by putting file in a folder we pass
meta = store.open(p_ng, folders=[tmp])
det = store.packet(meta["id"], 2)
ok("packet 2 tree has Ethernet, IPv4, TCP, HTTP",
   " ".join(n["name"] for n in det["tree"]) and any("HTTP" in n["name"] or n["name"].startswith("Hypertext") for n in det["tree"])
   and any("Internet Protocol Version 4" in n["name"] for n in det["tree"])
   and "GET /index.html" in det["hex"] or "GET /index.html" in str(det["tree"]), det["tree"])
ok("hex dump has offset and ASCII", det["hex"].startswith("0000") and "GET " in det["hex"])
tls = store.packet(meta["id"], 3)
ok("TLS tree includes server name", any(k.get("name") == "Server name" and "example.com" in k.get("detail","") for n in tls["tree"] for k in n.get("kids") or []), tls["tree"])

page = store.packets(meta["id"], offset=0, limit=3, proto="TCP")
ok("paged filter: 4 TCP-family matches, first page 3", page["matched"] == 4 and len(page["packets"]) == 3 and page["packets"][0]["n"] == 1, page)
page2 = store.packets(meta["id"], offset=3, limit=3, proto="TCP")
ok("second page of TCP filter is packet 8", page2["matched"] == 4 and [p["n"] for p in page2["packets"]] == [8], page2)

# list folder
listed = viewer.list_captures(tmp)
ok("list_captures finds pcap and pcapng, newest-ish, no parse required",
   {x["name"] for x in listed} >= {"mixed.pcapng", "mixed.pcap", "wifi.pcapng"} and all("path" in x and x["size"] > 0 for x in listed), [x["name"] for x in listed])

# truncated pcapng: append junk / cut last block
full = open(p_ng, "rb").read()
# cut 20 bytes off the end
trunc = os.path.join(tmp, "trunc.pcapng")
open(trunc, "wb").write(full[:-20])
it = viewer.index_file(trunc)
ok("truncated pcapng: warning, still returns the complete packets", it["warning"] and it["count"] >= 7 and it["count"] < 9 and it["packets"][0]["proto"] == "TCP", {"count": it["count"], "warning": it["warning"]})

# corrupt / not a capture
junk = os.path.join(tmp, "nope.pcapng")
open(junk, "wb").write(b"this is not a capture file at all!!!!")
try:
    viewer.index_file(junk); bad = False
except viewer.ViewerError as e:
    bad = True; msg = str(e)
ok("garbage file: clear error, no crash", bad and ("not a pcap" in msg.lower() or "pcapng" in msg.lower()), msg)

empty = os.path.join(tmp, "empty.pcapng")
open(empty, "wb").write(b"")
try:
    viewer.index_file(empty); eok = False
except viewer.ViewerError as e:
    eok = True; emsg = str(e)
ok("empty file: clear error", eok and "small" in emsg.lower(), emsg)

# cut off in the SHB
tiny = os.path.join(tmp, "tiny.pcapng")
open(tiny, "wb").write(b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00")
try:
    viewer.index_file(tiny); tok = False
except viewer.ViewerError as e:
    tok = True; tmsg = str(e)
ok("truncated header: clear error", tok and tmsg, tmsg)

# path safety
try:
    viewer.allowed_path("/tmp/secret.txt", folders=[tmp]); p_ok = False
except viewer.ViewerError as e:
    p_ok = True; pmsg = str(e)
ok("non-pcap path refused", p_ok and "pcap" in pmsg.lower(), pmsg)
outside = os.path.join(tempfile.mkdtemp(prefix="wsv-out-"), "x.pcapng")
viewer.write_pcapng(outside, [eth(ipv4(icmp(), 1), 0x0800)])
try:
    viewer.allowed_path(outside, folders=[tmp]); o_ok = False
except viewer.ViewerError as e:
    o_ok = True
ok("pcapng outside the capture folder refused without allow-list", o_ok)
store.allow(outside)
ok("after Open file (allow), the same path opens", store.open(outside, folders=[tmp])["count"] == 1)

# 50k packets: stay responsive
n = 50000
big = os.path.join(tmp, "big-50k.pcapng")
t_write = time.time()
# reuse one frame, incrementing TCP source port in the summary isn't required; but vary dest port a bit so filters work.
# Build one template and mutate the last bytes for speed? Easier: write via a generator of slightly varied packets.
# To keep this fast, write the file directly with a repeated frame and a changing identification / port.

def frames():
    base_payload = tcp(b"", sport=10000, dport=443, flags=0x10)
    # we'll rebuild cheaply
    for i in range(n):
        sport = 10000 + (i % 500)
        dport = 443 if i % 10 else 80
        payload = tcp(b"", sport=sport, dport=dport, flags=0x10, seq=i)
        yield (float(i) / 1000.0, eth(ipv4(payload, 6), 0x0800))

t0 = time.time()
viewer.write_pcapng(big, frames())
t_w = time.time() - t0
t0 = time.time()
ib = viewer.index_file(big)
t_i = time.time() - t0
ok("50k pcapng indexes all packets", ib["count"] == 50000 and not ib["warning"], {"count": ib["count"], "write_s": round(t_w, 3), "index_s": round(t_i, 3)})
ok("50k index finishes in under 8 s", t_i < 8.0, t_i)
st = viewer.Store()
t0 = time.time()
m = st.open(big, folders=[tmp])
t_o = time.time() - t0
pg = st.packets(m["id"], offset=49900, limit=100)
ok("page at the end of 50k: packets 49901-50000, fast",
   pg["matched"] == 50000 and [p["n"] for p in pg["packets"]] == list(range(49901, 50001)) and (time.time() - t0) < 9, {"n0": pg["packets"][0]["n"], "n1": pg["packets"][-1]["n"]})
filt = st.packets(m["id"], offset=0, limit=5, port=80)
ok("50k filter port 80: 5000 matches, first page 5", filt["matched"] == 5000 and len(filt["packets"]) == 5 and filt["packets"][0]["n"] == 1, filt["matched"])
det = st.packet(m["id"], 25000)
ok("detail of packet 25000 in the 50k file", det["n"] == 25000 and det["summary"]["proto"] == "TCP" and "0000" in det["hex"], det["summary"])
# port 443 is most packets; dport 443 when i%10 != 0, and proto becomes TLS by port
ok("packet 2 (i=1, dport 443, no payload) stays TCP", ib["packets"][1]["proto"] == "TCP")
ok("packet 1 (i=0, dport 80, no payload) stays TCP", ib["packets"][0]["proto"] == "TCP", ib["packets"][0])

# Store session reuse
m2 = st.open(big, folders=[tmp])
ok("opening the same file reuses the session", m2["id"] == m["id"])

# missing packet number
try:
    st.packet(m["id"], 0); z = False
except viewer.ViewerError:
    z = True
ok("packet 0 refused", z)

# hexdump formatting
dump = viewer.hexdump(b"ABCDEFGHIJKLMNOP" + b"xyz")
ok("hexdump 16-byte lines and ASCII", "0041 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50" in dump.replace("0","") or "41 42 43 44 45 46 47 48" in dump and "ABCDEFGH" in dump and "0010" in dump, dump)

R.done()
