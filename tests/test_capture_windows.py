"""Native Windows test: the real pktmon. Run as administrator for the capture part (without admin it only checks the refusal path).
Generates its own traffic (ping to 1.1.1.1 and an HTTPS request), captures it with CaptureManager and validates the pcapng."""
import os, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import Results
import capture
R = Results(); ok = R.ok
tmp = tempfile.mkdtemp(prefix="wscapwin-")
M = capture.CaptureManager(capture.Pktmon(), tmp, poll=0.5)
ok("pktmon.exe present", M.available())
admin = M.admin(); print("admin:", admin)
if not admin:
    try: M.start({"folder": tmp}); e = ""
    except capture.CaptureError as ex: e = str(ex)
    ok("not admin: refused with the administrator message", "administrator" in e, e)
    print("SKIP real capture (not elevated)"); R.done()
M.recover()
ads, err = M.adapters(True)
ok("real adapter list parsed (has a Wi-Fi or Ethernet adapter with a MAC)", any(a["mac"] for a in ads), (ads, err))
print([a["name"] + " #" + str(a["id"]) for a in ads])
wifi = next((a for a in ads if a["medium"] == "Wi-Fi" and a["mac"]), None) or next((a for a in ads if a["mac"]), None)
for label, opts in (("all adapters, ICMP filter", {"adapter": "nics", "proto": "icmp"}), ("single adapter, IP filter 1.1.1.1 + port 443 TCP", {"adapter": wifi["id"], "ip": "1.1.1.1", "port": 443, "proto": "tcp"})):
    folder = os.path.join(tmp, "caps"); opts = dict(opts, folder=folder, seconds=8)
    M.start(opts)
    t0 = time.time(); seen = 0
    ok("[%s] session is running in Windows" % label, M._running_elsewhere())
    subprocess.run(["ping", "-n", "4", "1.1.1.1"], capture_output=True)
    subprocess.run(["curl.exe", "-s", "-m", "6", "-o", "NUL", "https://1.1.1.1/"], capture_output=True)
    while M.state != "idle" and time.time() - t0 < 40:
        seen = max(seen, M.snapshot()["run"]["packets"] if M.snapshot()["run"] else 0); time.sleep(0.5)
    last = M.last
    print(label, "->", {k: last[k] for k in ("file", "packets", "bytes", "valid", "reason", "seconds")})
    ok("[%s] stopped by the duration limit" % label, last["reason"] == "time limit reached")
    s = capture.pcapng_summary(last["file"])
    ok("[%s] real pcapng is valid and has packets" % label, s["valid"] and s["packets"] > 0 and s["packets"] == last["packets"], s)
    ok("[%s] live counter saw packets while running" % label, seen > 0, seen)
    ok("[%s] raw .etl removed, pktmon idle, our filter gone" % label, not [f for f in os.listdir(folder) if f.endswith(".etl")] and not M._running_elsewhere())
    rc, t = M.pm.run(["filter", "list"]); ok("[%s] no filters left behind" % label, "None" in t or "WifiScope" not in t, t)
# manual stop + shutdown path
M.start({"adapter": "nics", "folder": os.path.join(tmp, "caps")}); time.sleep(2); M.shutdown()
ok("shutdown while capturing leaves nothing running and saves a valid file", not M._running_elsewhere() and M.last["valid"] and M.last["reason"] == "the app closed")
# orphan recovery with a real session: start pktmon behind the manager's back, leave a marker for a dead pid
etl = os.path.join(tmp, "orphan.etl"); pc = os.path.join(tmp, "orphan.pcapng")
M.pm.run(["start", "--capture", "--comp", "nics", "--pkt-size", "0", "--file-name", etl]); subprocess.run(["ping", "-n", "2", "1.1.1.1"], capture_output=True)
import json; json.dump({"pid": 999999, "etl": etl, "pcapng": pc}, open(os.path.join(tmp, "capture-session.json"), "w")); M.recover()
ok("orphan session from a 'crashed' app is stopped and saved on the next elevated start", not M._running_elsewhere() and os.path.isfile(pc) and capture.pcapng_summary(pc)["valid"], M.notice)
R.done()
