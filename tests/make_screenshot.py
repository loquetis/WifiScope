"""Make screenshot.png (+ -channels / -signal / -capture / -capture-done / -viewer) with made-up demo data, headless Chrome 1280x820.
The capture and viewer screenshots use a fake pktmon, a made-up adapter name, a made-up folder path and a synthetic pcapng (documentation MACs and TEST-NET IPs); nothing is read from the real PC."""
import math, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fixtures import *
from playwright.sync_api import sync_playwright
PORT = 18824; os.environ["WIFISCOPE_PORT"] = str(PORT)
tmp = tempfile.mkdtemp(prefix="wsshot-"); os.environ["WIFISCOPE_DATA"] = tmp
import server
from fakepktmon import FakePktmon
import synthcap
import json as _json
extra = [
 dict(ssid="Pixel_8812", auth="WPA2-Personal", enc="CCMP", aps=[dict(mac="3c:5a:b4:00:12:01", sig=48, radio="802.11n", band="2.4", ch=1)]),
 dict(ssid="Studio-Mesh", auth="WPA3-Personal", enc="CCMP", aps=[dict(mac="f0:9f:c2:10:00:01", sig=62, radio="802.11ax", band="5", ch=44), dict(mac="f0:9f:c2:10:00:02", sig=35, radio="802.11n", band="2.4", ch=11)]),
]
fake = FakeNetsh(APS + extra); fp = FakePktmon(packets_per_poll=380, bytes_per_packet=410)
_l = _json.loads(fp.list_json); _l = [g for g in _l if g["Group"].startswith("Killer(R) Wi-Fi") or g["Group"].startswith("Killer E2500")]
_l[0]["Group"] = _l[0]["Components"][0]["Name"] = "Intel(R) Wi-Fi 6E AX211 160MHz"; _l[1]["Group"] = _l[1]["Components"][0]["Name"] = "Realtek PCIe 2.5GbE Family Controller"
_l[0]["Components"][0]["Properties"][0]["Value"] = "AA-BB-CC-00-11-22"; _l[1]["Components"][0]["Properties"][0]["Value"] = "AA-BB-CC-00-11-33"
fp.list_json = _json.dumps(_l)
class _D:
    def open_folder(self, *a): pass
    def open_wireshark(self, *a): pass
    def browse_folder(self, s): return ""
    def elevate(self, port=None): return False
server.init(netsh=fake, opener=lambda u: None, settle=0, settings_path=os.path.join(tmp, "settings.json"), pktmon=fp, admin=lambda: True, desktop=_D(), data_dir=tmp)
server.CAP.poll = 0.25
import capture as _capture; _capture.find_wireshark = lambda: r"C:\Program Files\Wireshark\Wireshark.exe"
now = time.time(); N = 150
for i in range(N):
    t = now - (N - i) * 2.0; sig = int(86 + 5 * math.sin(i / 7.0) + 2 * math.sin(i / 2.3))
    if 70 < i < 80: sig = 60 - (i - 70)
    if i >= 80 and i < 95: sig = 70 + (i - 80)
    roam = i >= 80
    server.M.history.append({"t": t, "signal": sig, "rssi": sig // 2 - 100, "bssid": "aa:bb:cc:dd:ee:02" if roam and i < 120 else "aa:bb:cc:dd:ee:01", "channel": 6 if roam and i < 120 else 36, "ssid": "HomeNet"})
server.on_start(); httpd = server.build_server(PORT); threading.Thread(target=httpd.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    pg = b.new_context(viewport={"width": 1280, "height": 820}).new_page()
    pg.goto("http://127.0.0.1:%d/" % PORT); pg.wait_for_selector("#rows tr"); pg.wait_for_timeout(2500)
    pg.click("[data-view='channels']"); pg.wait_for_selector("#bands canvas"); pg.wait_for_timeout(500); pg.screenshot(path="screenshot-channels.png")
    pg.click("[data-view='signal']"); pg.wait_for_timeout(2500); pg.click("[data-min='5']"); pg.wait_for_timeout(1200); pg.screenshot(path="screenshot-signal.png")
    DEMO = r"C:\Users\demo\Documents\WifiScope Captures"
    caps = os.path.join(tmp, "caps")
    pg.set_viewport_size({"width": 1280, "height": 1060})
    pg.click("[data-view='capture']"); pg.wait_for_selector("#c-adapter option[value='14']", state="attached"); pg.wait_for_timeout(300)
    pg.fill("#c-folder", caps); pg.fill("#c-seconds", "120"); pg.fill("#c-ip", "192.168.1.0/24"); pg.select_option("#c-proto", "tcp"); pg.fill("#c-port", "443")
    pg.click("#cap-start"); pg.wait_for_selector("#cap-live .card"); pg.wait_for_timeout(5200)
    def demo_text():
        pg.evaluate("""(args) => { const [real, demo] = args; const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n; while ((n = w.nextNode())) { if (n.textContent.includes(real)) n.textContent = n.textContent.split(real + "/").join(demo + "\\\\").split(real).join(demo); }
            const i = document.querySelector('#c-folder'); i.value = demo; }""", [caps, DEMO])
    demo_text(); pg.screenshot(path="screenshot-capture.png")
    pg.click("#cap-stop")
    # the viewer auto-opens once the file is saved; go back for the "last capture" shot, then open a synthetic demo file
    pg.wait_for_selector("#v-viewer:not([hidden]) #pv-rows tr", timeout=25000)
    pg.click("#pv-back")
    pg.wait_for_selector("#cap-result:not([hidden])", timeout=10000)
    pg.wait_for_function("() => document.querySelector('#cap-live-panel').hidden", timeout=10000)
    pg.wait_for_timeout(400); demo_text(); pg.screenshot(path="screenshot-capture-done.png")
    demo_path = os.path.join(caps, "WifiScope-capture-20261201-152342.pcapng")
    synthcap.write_demo(demo_path)
    pg.click("[data-view='networks']"); pg.click("[data-view='capture']")
    pg.wait_for_selector(".cap-file")
    # open the demo file (not the fake pktmon output)
    pg.locator(".cap-file", has_text="WifiScope-capture-20261201-152342.pcapng").locator("button", has_text="Open").click()
    pg.wait_for_selector("#pv-rows tr")
    pg.locator("#pv-rows tr", has_text="TLS").first.click()
    pg.wait_for_timeout(400)
    pg.evaluate("document.querySelector('#pv-tree').scrollTop = 9999")
    pg.wait_for_timeout(200)
    def demo_viewer():
        pg.evaluate("""(args) => { const [real, demo] = args; const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n; while ((n = w.nextNode())) { if (n.textContent.includes(real)) n.textContent = n.textContent.split(real).join(demo); } }""", [caps, DEMO])
    demo_viewer()
    pg.set_viewport_size({"width": 1280, "height": 900})
    pg.wait_for_timeout(300)
    pg.screenshot(path="screenshot-viewer.png")
    pg.set_viewport_size({"width": 1280, "height": 820})
    pg.click("[data-view='networks']"); pg.wait_for_timeout(500); pg.screenshot(path="screenshot.png")
    b.close()
print("ok")
