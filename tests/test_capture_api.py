"""Capture API tests (box): routes, token/CSP rules, elevation relaunch, folder picker, Explorer/Wireshark buttons - all with fakes."""
import json, os, re, sys, tempfile, threading, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fixtures import *
from fakepktmon import FakePktmon
R = Results(); ok = R.ok
PORT = 18826; os.environ["WIFISCOPE_PORT"] = str(PORT)
tmp = tempfile.mkdtemp(prefix="wsc-"); os.environ["WIFISCOPE_DATA"] = tmp
import server, capture

class FakeDesktop:
    def __init__(self): self.opened, self.wire, self.elev, self.pick, self.elev_ok = [], [], 0, "", True
    def browse_folder(self, start): return self.pick
    def open_folder(self, folder, select=None): self.opened.append((folder, select))
    def open_wireshark(self, exe, path): self.wire.append((exe, path))
    def elevate(self, port=None): self.elev += 1; self.port = port; return self.elev_ok

fake = FakeNetsh(); fp = FakePktmon(packets_per_poll=5); desk = FakeDesktop(); admin = [False]
server.init(netsh=fake, opener=lambda u: None, settle=0, settings_path=os.path.join(tmp, "settings.json"), pktmon=fp, admin=lambda: admin[0], desktop=desk, data_dir=tmp)
server.CAP.poll = 0.05
httpd = server.build_server(PORT); threading.Thread(target=httpd.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d" % PORT
def req(path, method="GET", body=None, headers=None):
    r = urllib.request.Request(URL + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=15) as resp: return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e: return e.code, e.read(), dict(e.headers)
s, page, hdr = req("/"); token = re.search(rb'name="app-token" content="([^"]+)"', page).group(1).decode()
J = {"Content-Type": "application/json", "X-App-Token": token}
def get(path): s, b, h = req(path); return s, json.loads(b)
def post(path, obj): s, b, h = req(path, "POST", json.dumps(obj).encode(), J); return s, json.loads(b)
server.on_start()
folder = os.path.join(tmp, "out")

s, c = get("/api/capture")
ok("GET /api/capture: not admin -> admin false, no adapters, honesty text, folder default", s == 200 and c["admin"] is False and c["adapters"] == [] and "own traffic" in c["honesty"] and c["state"] == "idle" and c["folder"] and c["pktmon"], c)
ok("version is 1.1.0", get("/api/status")[1]["version"] == "1.1.0")
for p in ("start", "stop", "elevate", "browse", "open-folder", "open-wireshark"):
    ok("POST /api/capture/%s without the token -> 403" % p, req("/api/capture/" + p, "POST", b"{}", {"Content-Type": "application/json"})[0] == 403)
s, r = post("/api/capture/start", {"folder": folder})
ok("start without admin -> 400 with the administrator message, pktmon untouched", s == 400 and "administrator" in r["error"] and not fp.calls, r)
# elevation
desk.elev_ok = False; s, r = post("/api/capture/elevate", {})
ok("elevate refused in the UAC prompt: clear message, app keeps running", r["ok"] is False and "not granted" in r["error"] and not server.quit_event.is_set())
desk.elev_ok = True; s, r = post("/api/capture/elevate", {}); time.sleep(1.5)
ok("elevate accepted: the old copy quits so the elevated one can take over (port passed on)", r["ok"] and server.quit_event.is_set() and desk.port == PORT and desk.elev == 2, desk.port)
server.quit_event.clear()
# admin now
admin[0] = True
s, c = get("/api/capture?refresh=1")
ok("admin: adapters listed (Wi-Fi first)", c["admin"] and c["adapters"][0]["id"] == 14 and c["adapters_error"] == "", c["adapters"][:1])
ok("elevate when already admin says so", post("/api/capture/elevate", {})[1]["ok"] is False)
s, r = post("/api/capture/start", {"adapter": 14, "folder": folder, "ip": "10.1.2.3", "proto": "udp", "port": 53, "seconds": 60})
ok("start ok; folder remembered in settings", s == 200 and r["capture"]["state"] == "running" and server.SETTINGS.data["capture_dir"] == folder and json.load(open(os.path.join(tmp, "settings.json")))["capture_dir"] == folder, r)
time.sleep(0.6); c = get("/api/capture")[1]
ok("running snapshot: live packets, bytes, filter text, adapter", c["state"] == "running" and c["run"]["packets"] > 0 and c["run"]["bytes"] > 0 and c["run"]["filter"] == "UDP, IP 10.1.2.3, port 53" and c["folder"] == folder)
s, r = post("/api/capture/start", {"folder": folder}); ok("start while running -> 400", s == 400 and "already" in r["error"])
ok("stop request accepted", post("/api/capture/stop", {})[0] == 200)
t0 = time.time()
while get("/api/capture")[1]["state"] != "idle" and time.time() - t0 < 10: time.sleep(0.1)
c = get("/api/capture")[1]; last = c["last"]
ok("stopped: valid pcapng in the folder, packet count > 0", last["valid"] and os.path.dirname(last["file"]) == folder and last["packets"] > 0 and fp.running is False, last)
# buttons
s, r = post("/api/capture/open-folder", {}); ok("Open folder selects the saved file in Explorer", r["ok"] and desk.opened[-1] == (folder, last["file"]), desk.opened)
os.environ.pop("ProgramFiles", None); capture.find_wireshark = lambda: None
s, r = post("/api/capture/open-wireshark", {}); ok("Open in Wireshark without Wireshark: clear message, nothing launched", r["ok"] is False and "not installed" in r["error"] and not desk.wire)
capture.find_wireshark = lambda: "C:\\Program Files\\Wireshark\\Wireshark.exe"
s, r = post("/api/capture/open-wireshark", {}); ok("Open in Wireshark launches Wireshark with the saved file only", r["ok"] and desk.wire == [("C:\\Program Files\\Wireshark\\Wireshark.exe", last["file"])], desk.wire)
ok("the client cannot choose the file to open (extra fields ignored)", post("/api/capture/open-wireshark", {"file": "C:\\evil.exe"})[1]["ok"] and desk.wire[-1][1] == last["file"])
c = get("/api/capture")[1]; ok("snapshot says wireshark true when installed", c["wireshark"] is True)
# browse
desk.pick = os.path.join(tmp, "picked"); s, r = post("/api/capture/browse", {})
ok("Browse saves the picked folder", r["ok"] and r["picked"] and server.SETTINGS.data["capture_dir"] == desk.pick)
desk.pick = ""; s, r = post("/api/capture/browse", {}); ok("Browse cancelled keeps the old folder", r["ok"] and not r["picked"] and r["folder"] == os.path.join(tmp, "picked"))
# bad input over the wire
for body, what in (({"ip": "nope"}, "bad ip"), ({"port": 0, "proto": "icmp", "seconds": 5, "adapter": "x"}, "bad adapter"), ({"seconds": "abc"}, "bad seconds"), ({"folder": "relative"}, "relative folder")):
    s, r = post("/api/capture/start", dict(body)); ok("bad input rejected (%s)" % what, s == 400 and r["error"], r)
s, b, h = req("/api/capture/start", "POST", b"[1]", J); ok("non-object body rejected cleanly", s in (400, 200) and fp.running is False)
# open-folder with missing folder
server.CAP.last = dict(server.CAP.last, folder=os.path.join(tmp, "gone"), file=""); s, r = post("/api/capture/open-folder", {}); ok("Open folder when it is gone: message, no crash", r["ok"] is False and "does not exist" in r["error"])
# shutdown stops a running capture
post("/api/capture/start", {"folder": folder}); time.sleep(0.3); server.on_stop()
ok("server.on_stop (app exit) stops pktmon and saves", fp.running is False and server.CAP.last["valid"] and server.CAP.last["reason"] == "the app closed")
ok("JS/HTML still obey the security rules (no innerHTML etc.)", not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", open(os.path.join(ROOT, "web", "app.js")).read()))
R.done()
