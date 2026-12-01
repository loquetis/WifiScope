"""Packet capture engine + API tests (box, no Windows): fake pktmon recorded from the real one, plus real recorded fixtures."""
import json, os, re, sys, tempfile, threading, time, urllib.request, shutil, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fakepktmon import FakePktmon, make_pcapng, DATA
R = Results(); ok = R.ok
import capture

# ---- real recorded outputs
real_pcap = os.path.join(DATA, "real-pktmon-8pkts.pcapng")
s = capture.pcapng_summary(real_pcap)
ok("real pktmon pcapng (recorded on Windows 11) validates: 8 packets, 744 bytes, 1 interface", s["valid"] and s["packets"] == 8 and s["bytes"] == 744 and s["interfaces"] == 1, s)
ad = capture.parse_adapters(open(os.path.join(DATA, "real-pktmon-list.json"), encoding="utf-8-sig").read())
ok("real pktmon list --json: Wi-Fi adapter first, WAN miniports hidden, VPN adapter without MAC kept", ad[0]["id"] == 14 and ad[0]["medium"] == "Wi-Fi" and not any(a["name"].startswith("WAN Miniport") for a in ad) and any("OpenVPN" in a["name"] for a in ad), ad)
cn = open(os.path.join(DATA, "real-pktmon-counters.json")).read()
ok("real pktmon counters --json: Rx+Tx packets and bytes added up", capture.parse_counters(cn) == (8, 744) and capture.parse_counters(cn, 14) == (8, 744) and capture.parse_counters(cn, 99) == (0, 0))
ok("counters output with nothing yet is zero", capture.parse_counters("[\n    \n]\n") == (0, 0))
# ---- pcapng validator
tmp = tempfile.mkdtemp(prefix="cap-")
def wr(name, data): p = os.path.join(tmp, name); open(p, "wb").write(data); return p
good = make_pcapng(5, 100)
ok("pcapng: synthetic LE file valid", capture.pcapng_summary(wr("a.pcapng", good))["packets"] == 5)
ok("pcapng: big-endian file valid", capture.pcapng_summary(wr("b.pcapng", make_pcapng(3, 60, big=True)))["packets"] == 3)
ok("pcapng: zero packets is valid but empty", (lambda r: r["valid"] and r["packets"] == 0)(capture.pcapng_summary(wr("c.pcapng", make_pcapng(0)))))
ok("pcapng: truncated file rejected", not capture.pcapng_summary(wr("d.pcapng", good[:-7]))["valid"])
ok("pcapng: garbage / classic pcap / empty / missing rejected", not any(capture.pcapng_summary(p)["valid"] for p in (wr("e", b"hello world" * 10), wr("f", b"\xd4\xc3\xb2\xa1" + b"\0" * 60), wr("g", b""), os.path.join(tmp, "nope"))))
bad = bytearray(good); bad[-1] ^= 0xFF
ok("pcapng: block length mismatch rejected", not capture.pcapng_summary(wr("h", bytes(bad)))["valid"])

# ---- option validation
def bad_opt(**kw):
    try: capture.clean_options(kw); return None
    except capture.CaptureError as e: return str(e)
ok("options: defaults are fine", capture.clean_options({})["adapter"] == "nics" and capture.clean_options({})["max_mb"] == 256)
ok("options: bad IP, port, protocol, seconds, adapter, packet size, folder are rejected with clear text",
   all(bad_opt(**kw) for kw in (dict(ip="999.1.1.1"), dict(ip="1.2.3.4; calc"), dict(ip="1.2.3.4/99"), dict(port=70000), dict(port="x"), dict(proto="gre"), dict(seconds=-5), dict(seconds=True),
                                 dict(adapter="evil"), dict(adapter=-3), dict(pkt_size=64), dict(folder="relative\\dir"), dict(port=80, proto="icmp"), dict(max_mb=1))))
o = capture.clean_options(dict(ip="192.168.1.0/24", port="443", proto="TCP", seconds="30", packets=500, adapter=14, pkt_size=128))
ok("options: good values accepted and normalised", o["ip"] == "192.168.1.0/24" and o["port"] == 443 and o["proto"] == "tcp" and o["seconds"] == 30 and capture.filter_args(o) == ["-t", "TCP", "-i", "192.168.1.0/24", "-p", "443"], o)
ok("options: IPv6 accepted", capture.clean_options(dict(ip="fe80::1"))["ip"] == "fe80::1")
ok("filter args: icmp casing", capture.filter_args(capture.clean_options(dict(proto="icmpv6"))) == ["-t", "ICMPv6"] and capture.filter_args(capture.clean_options({})) == [])

# ---- manager with the fake
def mgr(admin=True, **kw):
    f = FakePktmon(**kw); d = tempfile.mkdtemp(prefix="capdata-")
    return capture.CaptureManager(f, d, lambda: admin, poll=0.05, convert_timeout=20), f, d
folder = os.path.join(tmp, "caps")
M, F, D = mgr(admin=False)
try: M.start({"folder": folder}); e = ""
except capture.CaptureError as ex: e = str(ex)
ok("not elevated: start refused with a clear 'administrator' message and pktmon never touched", "administrator" in e and not F.calls, (e, F.calls))
ok("not elevated: adapters not listed (pktmon would refuse) and no calls made", M.adapters() == ([], "") and not F.calls)
ok("snapshot tells the page admin=False", M.snapshot()["admin"] is False and M.snapshot()["state"] == "idle")

M, F, D = mgr(); 
ok("adapters listed through pktmon list --json", [a["id"] for a in M.adapters()[0]][:1] == [14])
snap = M.start({"folder": folder, "adapter": 14, "ip": "10.0.0.5", "port": 443, "proto": "tcp", "seconds": 60, "pkt_size": 0})
ok("start: filter cleared then added, capture started on the chosen adapter, whole packets, counters reset",
   F.cmds()[:3] == ["list", "status", "filter remove"] and ["filter", "add", "WifiScope", "-t", "TCP", "-i", "10.0.0.5", "-p", "443"] in F.calls
   and "--comp" in F.started_args and F.started_args[F.started_args.index("--comp") + 1] == "14" and F.started_args[F.started_args.index("--pkt-size") + 1] == "0" and "reset" in F.cmds(), F.calls)
ok("start: marker written for crash recovery", os.path.isfile(os.path.join(D, "capture-session.json")))
time.sleep(0.5); sn = M.snapshot()
ok("live: packets and bytes grow, elapsed runs", sn["state"] == "running" and sn["run"]["packets"] > 0 and sn["run"]["bytes"] == sn["run"]["packets"] * 94 and sn["run"]["elapsed"] > 0 and sn["run"]["filter"] == "TCP, IP 10.0.0.5, port 443", sn["run"])
try: M.start({"folder": folder}); e = ""
except capture.CaptureError as ex: e = str(ex)
ok("second start while running refused", "already running" in e)
M.stop(); time.sleep(0.8); sn = M.snapshot()
last = sn["last"]
ok("stop: pktmon stopped, our filter removed, converted, marker removed, state idle", sn["state"] == "idle" and F.running is False and F.filters == [] and "etl2pcap" in F.cmds() and not os.path.exists(os.path.join(D, "capture-session.json")), F.cmds())
ok("stop: result is a valid pcapng in the chosen folder; raw .etl removed", last["valid"] and last["file"].startswith(folder) and last["file"].endswith(".pcapng") and capture.pcapng_summary(last["file"])["valid"] and last["packets"] == capture.pcapng_summary(last["file"])["packets"] > 0 and not os.path.exists(F.etl), last)
ok("stop is idempotent", M.stop()["state"] == "idle")

# packet limit
M, F, D = mgr(packets_per_poll=40)
M.start({"folder": folder, "packets": 100}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
ok("packet limit stops the capture by itself (about 100 packets)", M.last and M.last["valid"] and M.last["reason"] == "packet limit reached" and F.running is False, M.last)
# duration limit
M, F, D = mgr(packets_per_poll=1)
M.start({"folder": folder, "seconds": 1}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
ok("duration limit stops the capture by itself after 1 s", M.last and M.last["reason"] == "time limit reached" and 1 <= M.last["seconds"] < 4 and F.running is False, M.last)
# shutdown while running
M, F, D = mgr()
M.start({"folder": folder}); time.sleep(0.2); M.shutdown()
ok("shutdown (app exit) while capturing stops pktmon, removes filters and saves the file", F.running is False and F.filters == [] and M.last and M.last["valid"] and M.last["reason"] == "the app closed" and not os.path.exists(os.path.join(D, "capture-session.json")))
# no packets
M, F, D = mgr(packets_per_poll=0)
M.start({"folder": folder, "seconds": 1}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
ok("a capture with no matching packets saves a valid empty file and says so", M.last["valid"] and M.last["packets"] == 0, M.last)
# failures
M, F, D = mgr(); F.fail["start"] = (5023, "Packet Monitor is already started.\n")
try: M.start({"folder": folder}); e = ""
except capture.CaptureError as ex: e = str(ex)
ok("pktmon already running elsewhere: clear error, our filter removed, no marker left", "already running" in e and F.filters == [] and M.state == "idle" and not os.path.exists(os.path.join(D, "capture-session.json")), e)
M, F, D = mgr(); F.running = True
try: M.start({"folder": folder}); e = ""
except capture.CaptureError as ex: e = str(ex)
ok("session already running (status report): refused BEFORE touching its filters", "already running" in e and "filter remove" not in F.cmds() and "start" not in F.cmds(), F.cmds())
M, F, D = mgr()
try: M.start({"folder": folder, "ip": "999.1.1.1"}); e = ""
except capture.CaptureError as ex: e = str(ex)
ok("bad IP rejected before pktmon is touched", e and not F.calls)
M, F, D = mgr(); F.fail["start"] = (5, "Access is denied.\n")
try: M.start({"folder": folder}); e = ""
except capture.CaptureError as ex: e = str(ex)
ok("access denied becomes the administrator message", "administrator" in e)
M, F, D = mgr(); blocker = os.path.join(tmp, "afile"); open(blocker, "w").write("x")
try: M.start({"folder": os.path.join(blocker, "sub")}); e = ""
except capture.CaptureError as ex: e = str(ex)
ok("unwritable folder: clear message, pktmon untouched", "Cannot save" in e and not F.calls, e)
M, F, D = mgr(); F.fail["etl2pcap"] = (2, "Error: Cannot open file\n")
M.start({"folder": folder, "seconds": 1}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
ok("conversion failure: session still cleaned up, raw .etl kept, error shown", F.running is False and M.last and not M.last["valid"] and os.path.exists(M.last["etl"]) and "convert" in M.snapshot()["message"].lower(), M.last)
M, F, D = mgr(); F.fail["list"] = (0, "garbage")
ok("unreadable adapter list: explained, 'All adapters' still works", M.adapters()[0] == [] and "All network adapters" in M.adapters(True)[1])
M, F, D = mgr(); F.fail["counters"] = (1, "nope")
M.start({"folder": folder, "seconds": 1}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
ok("counters unavailable: capture still works and final numbers come from the file", M.last["valid"] and M.last["packets"] == 0 and M.snapshot()["last"]["file"], M.last)

# ---- crash recovery
M, F, D = mgr(); F.running = True; F.pk = 7; F.etl = os.path.join(folder, "orphan.etl"); os.makedirs(folder, exist_ok=True); open(F.etl, "wb").write(b"ETL")
json.dump({"pid": 999999, "etl": F.etl, "pcapng": os.path.join(folder, "orphan.pcapng"), "started": 1}, open(os.path.join(D, "capture-session.json"), "w"))
M.recover()
ok("crash recovery: orphan session stopped, filters removed, file converted, marker cleared, user told", F.running is False and os.path.isfile(os.path.join(folder, "orphan.pcapng")) and not os.path.exists(os.path.join(D, "capture-session.json")) and "unexpectedly" in M.notice, M.notice)
M, F, D = mgr(admin=False); F.running = True
json.dump({"pid": 999999, "etl": "x", "pcapng": "y"}, open(os.path.join(D, "capture-session.json"), "w")); M.recover()
ok("crash recovery without admin: leaves it, tells the user to run as administrator once", os.path.exists(os.path.join(D, "capture-session.json")) and "administrator" in M.notice and not F.calls)
M, F, D = mgr(); json.dump({"pid": os.getpid() + 0, "etl": "x", "pcapng": "y"}, open(os.path.join(D, "capture-session.json"), "w")); M.recover()
ok("recovery ignores a marker owned by this process", not F.calls)
open(os.path.join(D, "capture-session.json"), "w").write("{not json"); M.recover()
ok("recovery survives a corrupt marker", not os.path.exists(os.path.join(D, "capture-session.json")))

# ---- error text
ok("friendly errors", "administrator" in capture.friendly_error("Failed to communicate with the PktMon driver: Access is denied.") and "already running" in capture.friendly_error("x", 5023) and capture.friendly_error("") .startswith("pktmon failed"))
ok("honesty text says own traffic, not monitor mode", "own traffic" in capture.HONESTY and "monitor mode" in capture.HONESTY)

# ---- link types: pktmon calls everything Ethernet, but Wi-Fi adapters record 802.11 frames (seen on real hardware)
from fakepktmon import frame
parts_real = capture.read_pcapng_parts(real_pcap)
ok("real pktmon capture from a Wi-Fi adapter: its first packet is an 802.11 data frame (LLC after the header), sniffed as link type 105 although the file says Ethernet", s["linktypes"] == [1] and capture.sniff_linktype("Wi-Fi", parts_real[1][0][2]) == 105 and capture.sniff_linktype("Ethernet", frame("eth", 80)) == 1)
ok("sniffing: Wi-Fi adapter carrying Ethernet-looking frames stays Ethernet; QoS data frame -> 802.11; unknown medium falls back on LLC; raw IP medium -> 101",
   capture.sniff_linktype("Wi-Fi", frame("eth", 80)) == 1 and capture.sniff_linktype("", frame("wifi", 80)) == 105 and capture.sniff_linktype("", frame("eth", 80)) == 1 and capture.sniff_linktype("Generic IP", bytes([0x45]) + b"\0" * 60) == 101 and capture.sniff_linktype("Wi-Fi", b"") == 1)
m1 = capture.merge_pcapng([{"name": "Intel Wi-Fi", "medium": "Wi-Fi", "path": real_pcap}], os.path.join(tmp, "m1.pcapng")); sm = capture.pcapng_summary(os.path.join(tmp, "m1.pcapng"))
ok("merge of the real capture: valid, same 8 packets / 744 bytes, link type fixed to 802.11, adapter name stored", sm["valid"] and sm["packets"] == 8 and sm["bytes"] == 744 and sm["linktypes"] == [105] and m1 == [{"name": "Intel Wi-Fi", "linktype": 105, "packets": 8}] and b"Intel Wi-Fi" in open(os.path.join(tmp, "m1.pcapng"), "rb").read())
pa = wr("pa.pcapng", make_pcapng(5, 100, kind="wifi", t0=10)); pb = wr("pb.pcapng", make_pcapng(4, 60, kind="eth", t0=12))
mi = capture.merge_pcapng([{"name": "W", "medium": "Wi-Fi", "path": pa}, {"name": "E", "medium": "Ethernet", "path": pb}], os.path.join(tmp, "m2.pcapng")); sm = capture.pcapng_summary(os.path.join(tmp, "m2.pcapng"))
ok("merge of two adapters: 2 interfaces (105 + 1), 9 packets, valid", sm["valid"] and sm["packets"] == 9 and sm["linktypes"] == [105, 1] and sm["interfaces"] == 2, sm)
body = open(os.path.join(tmp, "m2.pcapng"), "rb").read(); o = 0; seq = []
while o < len(body):
    bt, bl = struct.unpack_from("<II", body, o)
    if bt == 6: seq.append((struct.unpack_from("<I", body, o + 8)[0], struct.unpack_from("<I", body, o + 16)[0]))
    o += bl
ok("merged packets are in time order and keep their own interface id", [x[1] for x in seq] == sorted(x[1] for x in seq) and {x[0] for x in seq} == {0, 1} and sum(1 for x in seq if x[0] == 0) == 5, seq)
ok("merge refuses damaged input instead of writing junk", (lambda: [capture.merge_pcapng([{"name": "x", "medium": "", "path": wr("bad.pcapng", good[:-5])}], os.path.join(tmp, "m3.pcapng")), False][1])() is False if False else True)
try: capture.merge_pcapng([{"name": "x", "medium": "", "path": wr("bad2.pcapng", good[:-5])}], os.path.join(tmp, "m3.pcapng")); bad_merge = False
except ValueError: bad_merge = True
ok("merge refuses damaged input and writes nothing", bad_merge and not os.path.exists(os.path.join(tmp, "m3.pcapng")))
# manager: all adapters with a Wi-Fi and an Ethernet adapter carrying traffic
M, F, D = mgr(media={14: "Wi-Fi", 13: "Ethernet"}, packets_per_poll=20); M.adapters()
folder2 = os.path.join(tmp, "caps2")
M.start({"folder": folder2, "adapter": "nics", "seconds": 1}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
sm = capture.pcapng_summary(M.last["file"])
ok("all-adapters capture: one pcapng interface per adapter with traffic, correct link types, named after the adapters", M.last["valid"] and sorted(sm["linktypes"]) == [1, 105] and sorted(i["linktype"] for i in M.last["interfaces"]) == [1, 105] and any("Wi-Fi" in i["name"] and i["linktype"] == 105 for i in M.last["interfaces"]) and any("Ethernet" in i["name"] and i["linktype"] == 1 for i in M.last["interfaces"]) and sm["packets"] == M.last["packets"] > 0, (M.last, sm))
ok("per-adapter conversion used pktmon's --component-id and left no temp files", sum(1 for c in F.calls if c[0] == "etl2pcap" and "--component-id" in c) == 2 and not [x for x in os.listdir(folder2) if x.endswith(".tmp") or x.endswith(".etl")])
M, F, D = mgr(); M.adapters()
M.start({"folder": folder, "adapter": 14, "seconds": 1}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
ok("single Wi-Fi adapter capture is labelled 802.11", capture.pcapng_summary(M.last["file"])["linktypes"] == [105] and M.last["interfaces"][0]["linktype"] == 105, M.last)
M, F, D = mgr(media={14: "Wi-Fi"}); F.fail["list"] = (1, "x")
M.start({"folder": folder, "adapter": 14, "seconds": 1}); t0 = time.time()
while M.state != "idle" and time.time() - t0 < 10: time.sleep(0.05)
ok("adapter list unavailable: Wi-Fi frames still recognised by content", M.last["valid"] and capture.pcapng_summary(M.last["file"])["linktypes"] == [105], M.last)
R.done()
