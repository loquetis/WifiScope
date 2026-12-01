"""Viewer API tests: list, open, page, filter, detail, path rules, truncated files. Synthetic captures only."""
import json, os, re, sys, tempfile, threading, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fixtures import *
from fakepktmon import FakePktmon
import synthcap, viewer
R = Results(); ok = R.ok
PORT = 18827; os.environ["WIFISCOPE_PORT"] = str(PORT)
tmp = tempfile.mkdtemp(prefix="wsvapi-"); os.environ["WIFISCOPE_DATA"] = tmp
import server, capture

class FakeDesktop:
    def __init__(self): self.opened, self.wire, self.elev, self.pick, self.file, self.elev_ok = [], [], 0, "", "", True
    def browse_folder(self, start): return self.pick
    def browse_file(self, start): return self.file
    def open_folder(self, folder, select=None): self.opened.append((folder, select))
    def open_wireshark(self, exe, path): self.wire.append((exe, path))
    def elevate(self, port=None): self.elev += 1; self.port = port; return self.elev_ok

fake = FakeNetsh(); fp = FakePktmon(); desk = FakeDesktop(); admin = [True]
folder = os.path.join(tmp, "caps"); os.makedirs(folder)
server.init(netsh=fake, opener=lambda u: None, settle=0, settings_path=os.path.join(tmp, "settings.json"), pktmon=fp, admin=lambda: admin[0], desktop=desk, data_dir=tmp)
server.SETTINGS.update({"capture_dir": folder})
httpd = server.build_server(PORT); threading.Thread(target=httpd.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d" % PORT
def req(path, method="GET", body=None, headers=None):
    r = urllib.request.Request(URL + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=15) as resp: return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e: return e.code, e.read(), dict(e.headers)
s, page, hdr = req("/"); token = re.search(rb'name="app-token" content="([^"]+)"', page).group(1).decode()
J = {"Content-Type": "application/json", "X-App-Token": token}
def get(path):
    s, b, h = req(path); 
    try: return s, json.loads(b)
    except Exception: return s, b
def post(path, obj):
    s, b, h = req(path, "POST", json.dumps(obj).encode(), J)
    return s, json.loads(b)

ok("version is 1.2.0", get("/api/status")[1]["version"] == "1.2.0")
s, r = get("/api/captures")
ok("empty folder lists no files", s == 200 and r["files"] == [] and r["folder"] == folder, r)

demo = os.path.join(folder, "WifiScope-capture-20261201-152342.pcapng")
synthcap.write_demo(demo)
pcap = os.path.join(folder, "older.pcap")
viewer.write_pcap(pcap, [synthcap.eth(synthcap.ipv4(synthcap.icmp(), 1), 0x0800)])
s, r = get("/api/captures")
names = [f["name"] for f in r["files"]]
ok("lists pcap and pcapng in the capture folder", set(names) >= {"WifiScope-capture-20261201-152342.pcapng", "older.pcap"}, names)

for pth in ("/api/viewer/open", "/api/viewer/browse"):
    ok("POST %s without the token -> 403" % pth, req(pth, "POST", b"{}", {"Content-Type": "application/json"})[0] == 403)

s, r = post("/api/viewer/open", {"path": demo})
ok("open a file in the folder", s == 200 and r["ok"] and r["capture"]["count"] == 10 and r["capture"]["name"].endswith(".pcapng") and not r["capture"]["warning"], r)
sid = r["capture"]["id"]
s, meta = get("/api/viewer?id=" + sid)
ok("GET /api/viewer returns the same meta", s == 200 and meta["id"] == sid and meta["count"] == 10)

s, pg = get("/api/viewer/packets?id=%s&offset=0&limit=4" % sid)
ok("first page of 4, 10 matched", s == 200 and pg["matched"] == 10 and [p["n"] for p in pg["packets"]] == [1, 2, 3, 4] and pg["packets"][2]["proto"] == "HTTP", pg)
s, pg = get("/api/viewer/packets?id=%s&offset=8&limit=4" % sid)
ok("last page starts at packet 9", [p["n"] for p in pg["packets"]] == [9, 10], pg)
s, pg = get("/api/viewer/packets?id=%s&proto=DNS" % sid)
ok("filter proto DNS: 2 packets", pg["matched"] == 2 and all(p["proto"] == "DNS" for p in pg["packets"]))
s, pg = get("/api/viewer/packets?id=%s&q=example.com" % sid)
ok("text filter example.com", pg["matched"] >= 3 and pg["matched"] <= 5, pg["matched"])
s, pg = get("/api/viewer/packets?id=%s&port=53" % sid)
ok("port 53 filter", pg["matched"] == 2)
s, pg = get("/api/viewer/packets?id=%s&ip=203.0.113.1" % sid)
ok("IP filter (src/dst)", pg["matched"] >= 1 and any("203.0.113.1" in (p["dst"]+p["src"]) for p in pg["packets"]))

s, det = get("/api/viewer/packet?id=%s&n=3" % sid)
ok("packet 3 is HTTP with a tree and a hex dump", s == 200 and det["summary"]["proto"] == "HTTP" and "GET" in det["hex"] and ".html" in det["hex"] and any("Hypertext" in n["name"] or "HTTP" in n["name"] for n in det["tree"]), [n["name"] for n in det["tree"]])
s, det = get("/api/viewer/packet?id=%s&n=4" % sid)
ok("packet 4 TLS Client Hello in the tree", "Client Hello" in det["summary"]["info"] and "example.com" in det["summary"]["info"])
s, det = get("/api/viewer/packet?id=%s&n=99" % sid)
ok("missing packet -> 400", s == 400 and "no packet" in det["error"].lower(), det)

s, r = post("/api/viewer/open", {"path": os.path.join(folder, "../x.pcapng")})
ok("path traversal outside the folder is refused", s == 400, r)
s, r = post("/api/viewer/open", {"path": "/etc/passwd"})
ok("non-pcap path refused", s == 400 and "pcap" in r["error"].lower(), r)
outside = os.path.join(tempfile.mkdtemp(prefix="wsv-out-"), "other.pcapng")
synthcap.write_demo(outside)
s, r = post("/api/viewer/open", {"path": outside})
ok("file outside the capture folder refused until Open file", s == 400 and "Open file" in r["error"], r)
desk.file = outside
s, r = post("/api/viewer/browse", {})
ok("Open file picker allows a file from anywhere", s == 200 and r["ok"] and r["picked"] and r["capture"]["count"] == 10, r)
desk.file = ""
s, r = post("/api/viewer/browse", {})
ok("cancelled file picker: picked false, no error", s == 200 and r["ok"] and r["picked"] is False)

# truncated
full = open(demo, "rb").read()
trunc = os.path.join(folder, "trunc.pcapng")
open(trunc, "wb").write(full[:-30])
s, r = post("/api/viewer/open", {"path": trunc})
ok("truncated file opens with a warning and some packets", s == 200 and r["capture"]["warning"] and 0 < r["capture"]["count"] < 10, r["capture"])

# classic pcap via the API
s, r = post("/api/viewer/open", {"path": pcap})
ok("classic pcap opens", s == 200 and r["capture"]["count"] == 1 and r["capture"]["name"].endswith(".pcap"))

# empty / garbage
junk = os.path.join(folder, "junk.pcapng")
open(junk, "wb").write(b"not a capture")
s, r = post("/api/viewer/open", {"path": junk})
ok("garbage file: 400 with a clear message", s == 400 and r["error"], r)

# open after a live (fake) capture finishes
s, r = post("/api/capture/start", {"adapter": 14, "folder": folder, "seconds": 5})
ok("start capture", s == 200, r)
time.sleep(0.4)
post("/api/capture/stop", {})
t0 = time.time()
while get("/api/capture")[1]["state"] != "idle" and time.time() - t0 < 10: time.sleep(0.1)
last = get("/api/capture")[1]["last"]
ok("capture saved a file in the folder", last and last.get("valid") and last.get("file"), last)
s, r = post("/api/viewer/open", {"path": last["file"]})
ok("the just-saved capture opens in the viewer", s == 200 and r["capture"]["count"] > 0, r)

R.done()
