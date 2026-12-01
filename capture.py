"""Packet capture for WifiScope 1.2.0, built on Windows' own Packet Monitor (pktmon.exe). No driver is installed or bundled.

What it captures: the traffic this PC sends and receives through its network adapters (as Ethernet frames, even on Wi-Fi).
It is NOT 802.11 monitor mode: it cannot see other devices' traffic or raw Wi-Fi management frames.

pktmon needs administrator rights. The capture session is always cleaned up: stop button, limits, app exit (atexit and the
launcher's shutdown), and after a crash by a marker file that the next start of an elevated WifiScope acts on.
"""
import atexit
import datetime
import ipaddress
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time

import wifi

log = logging.getLogger("wifiscope.capture")
NO_WINDOW = 0x08000000
RC_ALREADY_STARTED = 5023
PKT_SIZES = (0, 256, 128)               # bytes kept per packet; 0 = the whole packet
PROTOCOLS = ("any", "tcp", "udp", "icmp", "icmpv6")
MAX_SECONDS = 24 * 3600
MAX_PACKETS = 100_000_000
HONESTY = ("Windows captures this PC's own traffic, as it passes through its network adapters. It is not Wi-Fi monitor mode: other devices' "
           "traffic, beacons and other Wi-Fi channels cannot be captured (that needs a monitor-mode adapter and driver, which Windows does not offer for normal adapters).")
LT_ETHERNET, LT_RAW, LT_80211 = 1, 101, 105


class CaptureError(Exception):
    """A problem the user can read and act on."""


# ---------------------------------------------------------------------------------------------- environment helpers
def is_admin():
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def pid_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.OpenProcess.restype = ctypes.c_void_p
            h = k.OpenProcess(0x1000, False, pid)           # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return False
            try:
                code = ctypes.c_ulong()
                k.GetExitCodeProcess(ctypes.c_void_p(h), ctypes.byref(code))
                return code.value == 259                     # STILL_ACTIVE
            finally:
                k.CloseHandle(ctypes.c_void_p(h))
        except Exception:  # noqa: BLE001
            return True
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def find_wireshark():
    if os.name != "nt":
        return shutil.which("wireshark")
    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        base = os.environ.get(env)
        if base:
            p = os.path.join(base, "Wireshark", "Wireshark.exe")
            if os.path.isfile(p):
                return p
    return shutil.which("Wireshark.exe")


def has_npcap():
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.name == "nt" and os.path.isdir(os.path.join(root, "System32", "Npcap"))


def default_folder():
    return os.path.join(os.path.expanduser("~"), "Documents", "WifiScope Captures")


# ---------------------------------------------------------------------------------------------- pktmon runner
class Pktmon:
    """Runs pktmon.exe hidden. run() returns (return code, text)."""
    def __init__(self):
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        self.exe = os.path.join(root, "System32", "PktMon.exe") if os.name == "nt" else None

    def available(self):
        return bool(self.exe and os.path.isfile(self.exe))

    def run(self, args, timeout=30):
        if not self.available():
            return 1, "Packet Monitor (pktmon.exe) was not found on this PC."
        try:
            p = subprocess.run([self.exe] + list(args), capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
            return p.returncode, wifi.decode(p.stdout + p.stderr).lstrip("\ufeff")
        except subprocess.TimeoutExpired:
            return 1, "pktmon did not answer in time"
        except OSError as e:
            return 1, "could not run pktmon: %s" % e


def friendly_error(text, rc=None):
    t = (text or "").strip()
    low = t.lower()
    if "access is denied" in low or "access denied" in low:
        return "Windows refused access to Packet Monitor. Run WifiScope as administrator to capture packets."
    if rc == RC_ALREADY_STARTED or "already started" in low:
        return "Another Packet Monitor session is already running (maybe from a terminal or another tool). Stop it with “pktmon stop” in an administrator terminal, then try again."
    first = next((ln.strip() for ln in t.splitlines() if ln.strip()), "")
    return first[:300] or "pktmon failed (code %s)" % rc


# ---------------------------------------------------------------------------------------------- parsing
def _loads(text):
    text = (text or "").strip().lstrip("\ufeff")
    i = text.find("[")
    if i < 0:
        raise ValueError("no JSON in pktmon output")
    return json.loads(text[i:])


def parse_adapters(text):
    """pktmon list --json -> [{id, name, medium, mac}] for real-looking network adapters (not WAN miniports)."""
    out = []
    for g in _loads(text):
        for c in g.get("Components", []):
            if c.get("Type") != "Miniport" or not isinstance(c.get("Id"), int):
                continue
            props = {p.get("Name"): p.get("Value") for p in c.get("Properties", []) if isinstance(p, dict)}
            name = str(c.get("Name") or "adapter %s" % c["Id"])
            mac = str(props.get("MAC Address") or "")
            if name.startswith("WAN Miniport") or (not mac and str(props.get("NdisMedium")) in ("Connection-Oriented WAN", "Ethernet") and "VPN" not in name.upper()):
                continue
            out.append({"id": c["Id"], "name": name, "medium": str(props.get("NdisMedium") or ""), "mac": mac})
    out.sort(key=lambda a: (a["medium"] != "Wi-Fi", a["name"].lower()))
    return out


def parse_counters(text, only_id=None):
    """pktmon counters --json -> (packets, bytes) summed over flow counters (both directions)."""
    pk = by = 0
    for g in _loads(text):
        for c in g.get("Components", []):
            if only_id is not None and c.get("Id") != only_id:
                continue
            for k in c.get("Counters", []):
                if str(k.get("Type", "Flows")).lower().startswith("drop"):
                    continue
                for d in ("Inbound", "Outbound"):
                    v = k.get(d)
                    if isinstance(v, dict):
                        pk += int(v.get("Packets") or 0)
                        by += int(v.get("Bytes") or 0)
    return pk, by


def parse_counters_by_component(text):
    """pktmon counters --json -> {component id: (packets, bytes)} (flow counters, both directions)."""
    out = {}
    for g in _loads(text):
        for c in g.get("Components", []):
            if not isinstance(c.get("Id"), int):
                continue
            pk = by = 0
            for k in c.get("Counters", []):
                if str(k.get("Type", "Flows")).lower().startswith("drop"):
                    continue
                for d in ("Inbound", "Outbound"):
                    v = k.get(d)
                    if isinstance(v, dict):
                        pk += int(v.get("Packets") or 0)
                        by += int(v.get("Bytes") or 0)
            p0, b0 = out.get(c["Id"], (0, 0))
            out[c["Id"]] = (p0 + pk, b0 + by)
    return out


def pcapng_summary(path):
    """Strictly walks a pcapng file. Returns {valid, packets, bytes, interfaces, error}. Bytes = captured packet bytes."""
    res = {"valid": False, "packets": 0, "bytes": 0, "interfaces": 0, "linktypes": [], "error": ""}
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        res["error"] = str(e)
        return res
    if size < 28 or data[:4] != b"\x0a\x0d\x0d\x0a":
        res["error"] = "not a pcapng file"
        return res
    endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">" if data[8:12] == b"\x1a\x2b\x3c\x4d" else None
    if endian is None:
        res["error"] = "bad byte-order magic"
        return res
    o = 0
    try:
        while o < len(data):
            if o + 12 > len(data):
                raise ValueError("truncated block header")
            btype, blen = struct.unpack_from(endian + "II", data, o)
            if blen < 12 or blen % 4 or o + blen > len(data):
                raise ValueError("bad block length at offset %d" % o)
            if struct.unpack_from(endian + "I", data, o + blen - 4)[0] != blen:
                raise ValueError("block length mismatch at offset %d" % o)
            if btype == 1:
                res["interfaces"] += 1
                if blen >= 20:
                    res["linktypes"].append(struct.unpack_from(endian + "H", data, o + 8)[0])
            elif btype == 6 and blen >= 32:
                res["packets"] += 1
                res["bytes"] += struct.unpack_from(endian + "I", data, o + 20)[0]
            elif btype == 3 and blen >= 16:
                res["packets"] += 1
                res["bytes"] += min(struct.unpack_from(endian + "I", data, o + 8)[0], blen - 16)
            o += blen
    except (ValueError, struct.error) as e:
        res["error"] = str(e)
        return res
    res["valid"] = True
    return res


# ---------------------------------------------------------------------------------------------- link types and merging
# pktmon labels everything it writes as Ethernet (link type 1), but on Wi-Fi adapters the frames it records are 802.11 data frames
# (checked on Windows 11: an 802.11 header + LLC/SNAP + IP). Wireshark would show garbage, so each adapter becomes its own
# pcapng interface with the right link type. Done by hand: nothing here depends on Wireshark.
_LLC = b"\xaa\xaa\x03\x00\x00\x00"
_ETHERTYPES = (0x0800, 0x0806, 0x86DD, 0x8100, 0x888E, 0x88CC, 0x8847)


def sniff_linktype(medium, packet):
    """Link type for the first packet of one adapter's capture, from the adapter's NDIS medium and the bytes themselves."""
    b = bytes(packet[:48])
    if medium in ("Wi-Fi", "") and len(b) >= 32 and (b[0] & 0x03) == 0:
        ethertype = int.from_bytes(b[12:14], "big")
        if any(b[o:o + 6] == _LLC for o in (24, 26, 30, 32, 34)) or (medium == "Wi-Fi" and (b[0] & 0x0C) in (0x00, 0x04, 0x08) and ethertype not in _ETHERTYPES):
            return LT_80211
    if medium not in ("Ethernet", "Wi-Fi", "") and b[:1] and (b[0] >> 4) in (4, 6) and not (len(b) >= 14 and int.from_bytes(b[12:14], "big") in _ETHERTYPES):
        return LT_RAW
    return LT_ETHERNET


def read_pcapng_parts(path):
    """Little-endian pcapng written by pktmon -> (idb options bytes, [(timestamp, block body after the interface id)]). Raises ValueError."""
    with open(path, "rb") as f:
        d = f.read()
    if d[:4] != b"\x0a\x0d\x0d\x0a" or d[8:12] != b"\x4d\x3c\x2b\x1a":
        raise ValueError("not a little-endian pcapng")
    o, opts, pkts = 0, b"", []
    while o < len(d):
        t, n = struct.unpack_from("<II", d, o)
        if n < 12 or n % 4 or o + n > len(d) or struct.unpack_from("<I", d, o + n - 4)[0] != n:
            raise ValueError("damaged block")
        if t == 1 and not opts:
            raw = d[o + 16:o + n - 4]
            p, keep = 0, b""
            while p + 4 <= len(raw):
                code, ln = struct.unpack_from("<HH", raw, p)
                if code == 0:
                    break
                keep += raw[p:p + 4 + ((ln + 3) // 4) * 4]
                p += 4 + ((ln + 3) // 4) * 4
            opts = keep
        elif t == 6 and n >= 32:
            hi, lo = struct.unpack_from("<II", d, o + 12)
            pkts.append(((hi << 32) | lo, d[o + 12:o + n - 4], d[o + 28:o + 76]))
        o += n
    return opts, pkts


def merge_pcapng(parts, out_path):
    """parts: [{name, medium, path}] each a pktmon pcapng for one adapter. Writes one pcapng with one interface per adapter
    (correct link type, if_name) and packets in time order. Returns [{name, linktype, packets}]."""
    def blk(t, body):
        n = 12 + len(body)
        return struct.pack("<II", t, n) + body + struct.pack("<I", n)

    def opt(code, value):
        v = value.encode("utf-8")[:200]
        return struct.pack("<HH", code, len(v)) + v + b"\x00" * (-len(v) % 4)

    out = [blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + opt(4, "WifiScope 1.2.0 (Windows Packet Monitor)") + struct.pack("<HH", 0, 0))]
    info, allp = [], []
    for idx, p in enumerate(parts):
        opts, pkts = read_pcapng_parts(p["path"])
        lt = sniff_linktype(p["medium"], pkts[0][2]) if pkts else (LT_80211 if p["medium"] == "Wi-Fi" else LT_ETHERNET)
        out.append(blk(1, struct.pack("<HHI", lt, 0, 0) + opts + opt(2, p["name"]) + struct.pack("<HH", 0, 0)))
        info.append({"name": p["name"], "linktype": lt, "packets": len(pkts)})
        allp += [(ts, idx, body) for ts, body, _ in pkts]
    allp.sort(key=lambda x: x[0])
    for ts, idx, body in allp:
        out.append(blk(6, struct.pack("<I", idx) + body))
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(b"".join(out))
    os.replace(tmp, out_path)
    return info


# ---------------------------------------------------------------------------------------------- options
def clean_options(body):
    """Validate what the page sent. Raises CaptureError with a message fit for the screen."""
    def num(key, lo, hi, label, default=None):
        v = body.get(key)
        if v in (None, "", 0) and not isinstance(v, bool):
            return default
        if isinstance(v, bool):
            raise CaptureError("%s must be a number." % label)
        try:
            n = int(v)
        except (TypeError, ValueError):
            raise CaptureError("%s must be a whole number." % label) from None
        if n < lo or n > hi:
            raise CaptureError("%s must be between %s and %s." % (label, f"{lo:,}", f"{hi:,}"))
        return n

    adapter = body.get("adapter", "nics")
    if adapter != "nics":
        if isinstance(adapter, bool) or not isinstance(adapter, int) or adapter < 0 or adapter > 100000:
            raise CaptureError("Pick an adapter from the list.")
    seconds = num("seconds", 1, MAX_SECONDS, "Duration (seconds)")
    packets = num("packets", 1, MAX_PACKETS, "Packet limit")
    max_mb = num("max_mb", 16, 8192, "Maximum file size (MB)", default=256)
    pkt_size = body.get("pkt_size", 0)
    if pkt_size not in PKT_SIZES or isinstance(pkt_size, bool):
        raise CaptureError("Packet size must be full packets, 256 bytes or 128 bytes.")
    ip = str(body.get("ip") or "").strip()
    if ip:
        try:
            ip = str(ipaddress.ip_network(ip, strict=False)) if "/" in ip else str(ipaddress.ip_address(ip))
        except ValueError:
            raise CaptureError("The IP filter must be an IPv4/IPv6 address or a range like 192.168.1.0/24.") from None
    port = num("port", 1, 65535, "Port")
    proto = str(body.get("proto") or "any").lower()
    if proto not in PROTOCOLS:
        raise CaptureError("Protocol must be one of: " + ", ".join(PROTOCOLS) + ".")
    if port and proto in ("icmp", "icmpv6"):
        raise CaptureError("A port filter only works with TCP, UDP or any protocol.")
    folder = str(body.get("folder") or "").strip()
    if folder and ("\x00" in folder or not os.path.isabs(folder) or len(folder) > 400):
        raise CaptureError("Choose a full folder path, for example C:\\Users\\you\\Documents\\Captures.")
    return {"adapter": adapter, "seconds": seconds, "packets": packets, "max_mb": max_mb, "pkt_size": pkt_size, "ip": ip,
            "port": port, "proto": proto, "folder": folder}


def filter_args(o):
    a = []
    if o["proto"] != "any":
        a += ["-t", o["proto"].upper() if o["proto"] in ("tcp", "udp") else {"icmp": "ICMP", "icmpv6": "ICMPv6"}[o["proto"]]]
    if o["ip"]:
        a += ["-i", o["ip"]]
    if o["port"]:
        a += ["-p", str(o["port"])]
    return a


def describe_filter(o):
    bits = []
    if o["proto"] != "any":
        bits.append(o["proto"].upper())
    if o["ip"]:
        bits.append("IP " + o["ip"])
    if o["port"]:
        bits.append("port %d" % o["port"])
    return ", ".join(bits) or "no filter (all traffic)"


# ---------------------------------------------------------------------------------------------- the manager
class CaptureManager:
    def __init__(self, pktmon=None, data_dir=None, admin=None, clock=time.time, poll=1.0, convert_timeout=600):
        self.pm = pktmon or Pktmon()
        self.data_dir = data_dir
        self._admin = admin or is_admin
        self.clock, self.poll, self.convert_timeout = clock, poll, convert_timeout
        self.lock = threading.RLock()
        self.state = "idle"            # idle | running | finishing
        self.message = ""              # last user-facing problem or note (cleared on start)
        self.notice = ""               # about an earlier session that was cleaned up
        self.last = None               # result of the last finished capture
        self.cur = None                # the running capture
        self.thread = None
        self._finish_lock = threading.Lock()
        self._adapters, self._adapters_at, self._adapters_err = [], 0.0, ""
        atexit.register(self.shutdown)

    # -- small helpers
    @property
    def marker(self):
        return os.path.join(self.data_dir, "capture-session.json") if self.data_dir else None

    def _write_marker(self, **kw):
        if not self.marker:
            return
        try:
            os.makedirs(self.data_dir, exist_ok=True)
            with open(self.marker, "w", encoding="utf-8") as f:
                json.dump(kw, f)
        except OSError:
            log.exception("could not write the capture marker")

    def _clear_marker(self):
        try:
            if self.marker and os.path.exists(self.marker):
                os.remove(self.marker)
        except OSError:
            pass

    def available(self):
        return self.pm.available()

    def admin(self):
        return bool(self._admin())

    # -- adapters
    def adapters(self, refresh=False):
        """(list, error text). Needs admin: pktmon will not even list components otherwise."""
        if not self.available():
            return [], "This version of Windows has no Packet Monitor (pktmon.exe). Windows 10 version 1809 or newer is needed."
        if not self.admin():
            return [], ""
        if not refresh and self._adapters and self.clock() - self._adapters_at < 30:
            return self._adapters, ""
        rc, text = self.pm.run(["list", "--json"], 20)
        try:
            if rc != 0:
                raise ValueError(friendly_error(text, rc))
            self._adapters = parse_adapters(text)
            self._adapters_at, self._adapters_err = self.clock(), ""
        except (ValueError, TypeError, KeyError, AttributeError) as e:
            log.warning("could not list adapters: %s", e)
            self._adapters_err = "Could not list network adapters (%s). “All network adapters” still works." % (str(e)[:160] or "unreadable pktmon output")
        return self._adapters, self._adapters_err

    # -- session control
    def _running_elsewhere(self):
        """True when a Packet Monitor session exists. A stopped pktmon prints one line; a running one prints a report."""
        rc, text = self.pm.run(["status"], 15)
        lines = [ln for ln in text.splitlines() if ln.strip()]
        return rc == 0 and len(lines) > 2

    def start(self, body, default_dir=None):
        o = clean_options(body)
        with self.lock:
            if self.state != "idle":
                raise CaptureError("A capture is already running. Stop it first.")
            if not self.available():
                raise CaptureError("This PC has no Packet Monitor (pktmon.exe), so packets cannot be captured.")
            if not self.admin():
                raise CaptureError("Packet capture needs administrator rights. Use “Restart as administrator”, or right-click WifiScope.exe and choose Run as administrator.")
            folder = o["folder"] or default_dir or default_folder()
            try:
                os.makedirs(folder, exist_ok=True)
                probe = os.path.join(folder, ".wifiscope-write-test")
                with open(probe, "w") as f:
                    f.write("x")
                os.remove(probe)
            except OSError as e:
                raise CaptureError("Cannot save into %s (%s). Pick another folder." % (folder, e.strerror or e)) from None
            if self._running_elsewhere():
                raise CaptureError(friendly_error("", RC_ALREADY_STARTED))
            adapter_name = "All network adapters"
            comp = ["--comp", "nics"]
            known, _ = self.adapters()
            if o["adapter"] != "nics":
                match = next((a for a in known if a["id"] == o["adapter"]), None)
                if known and not match:
                    raise CaptureError("That adapter is no longer listed. Refresh the list and pick again.")
                adapter_name = match["name"] if match else "adapter %s" % o["adapter"]
                comp = ["--comp", str(o["adapter"])]
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            base = os.path.join(folder, "WifiScope-capture-" + stamp)
            n = 1
            while os.path.exists(base + ".pcapng") or os.path.exists(base + ".etl"):
                n += 1
                base = os.path.join(folder, "WifiScope-capture-%s-%d" % (stamp, n))
            etl, pcap = base + ".etl", base + ".pcapng"
            self.message = ""
            self.pm.run(["filter", "remove"], 15)
            fargs = filter_args(o)
            if fargs:
                rc, text = self.pm.run(["filter", "add", "WifiScope"] + fargs, 15)
                if rc != 0:
                    raise CaptureError("pktmon did not accept that filter: " + friendly_error(text, rc))
            args = ["start", "--capture"] + comp + ["--pkt-size", str(o["pkt_size"]), "--file-name", etl, "--file-size", str(o["max_mb"]), "--log-mode", "circular"]
            self._write_marker(pid=os.getpid(), etl=etl, pcapng=pcap, started=self.clock())
            rc, text = self.pm.run(args, 30)
            if rc != 0:
                self.pm.run(["filter", "remove"], 15)
                self._clear_marker()
                raise CaptureError(friendly_error(text, rc))
            self.pm.run(["reset"], 15)
            base_pk = base_by = 0
            rc, text = self.pm.run(["counters", "--json"], 15)
            if rc == 0:
                try:
                    base_pk, base_by = parse_counters(text, o["adapter"] if o["adapter"] != "nics" else None)
                except (ValueError, TypeError, AttributeError):
                    pass
            self.cur = {"opts": o, "etl": etl, "pcapng": pcap, "folder": folder, "adapter": adapter_name, "filter": describe_filter(o),
                        "t0": self.clock(), "packets": 0, "bytes": 0, "by_comp": {}, "known": {a["id"]: a for a in (self._adapters or [])}, "base": (base_pk, base_by), "counters_ok": rc == 0, "stop_reason": ""}
            self.state = "running"
            self.thread = threading.Thread(target=self._loop, name="capture", daemon=True)
            self.thread.start()
        return self.snapshot()

    def _loop(self):
        while True:
            with self.lock:
                cur = self.cur
                if self.state != "running" or not cur:
                    return
                o = cur["opts"]
            self._read_counters()
            with self.lock:
                if self.state != "running":
                    return
                elapsed = self.clock() - cur["t0"]
                reason = ""
                if o["seconds"] and elapsed >= o["seconds"]:
                    reason = "time limit reached"
                elif o["packets"] and cur["packets"] >= o["packets"]:
                    reason = "packet limit reached"
            if reason:
                self._finish(reason)
                return
            time.sleep(self.poll)

    def _read_counters(self):
        with self.lock:
            cur = self.cur
            if not cur:
                return
            only = cur["opts"]["adapter"] if cur["opts"]["adapter"] != "nics" else None
        rc, text = self.pm.run(["counters", "--json"], 10)
        if rc != 0:
            return
        try:
            pk, by = parse_counters(text, only)
            comps = parse_counters_by_component(text)
        except (ValueError, TypeError, AttributeError):
            return
        with self.lock:
            if self.cur is cur:
                cur["packets"], cur["bytes"] = max(0, pk - cur["base"][0]), max(0, by - cur["base"][1])
                cur["by_comp"] = comps

    def stop(self):
        with self.lock:
            if self.state != "running":
                return self.snapshot()
        threading.Thread(target=self._finish, args=("stopped",), name="capture-stop", daemon=True).start()
        deadline = time.time() + 0.3
        while time.time() < deadline and self.state == "running":
            time.sleep(0.02)
        return self.snapshot()

    def _finish(self, reason):
        """Stop pktmon, drop our filter, convert to pcapng, check the file. Safe to call twice (second call is a no-op)."""
        if not self._finish_lock.acquire(blocking=False):
            return
        try:
            with self.lock:
                cur = self.cur
                if self.state != "running" or not cur:
                    return
                self.state = "finishing"
                cur["stop_reason"] = reason
            self._read_counters()
            rc, text = self.pm.run(["stop"], 120)
            stop_note = "" if rc == 0 else friendly_error(text, rc)
            self.pm.run(["filter", "remove"], 15)
            self._clear_marker()
            result = {"adapter": cur["adapter"], "filter": cur["filter"], "reason": reason, "seconds": round(self.clock() - cur["t0"], 1),
                      "file": "", "folder": cur["folder"], "packets": 0, "bytes": 0, "valid": False, "error": "", "etl": "", "interfaces": []}
            if not os.path.exists(cur["etl"]):
                result["error"] = stop_note or "Windows did not write a capture file."
            else:
                err = self._convert(cur, result)
                if err:
                    result.update(error="Could not convert the capture to pcapng: " + err + ". The raw log was kept.", etl=cur["etl"])
                else:
                    try:
                        os.remove(cur["etl"])
                    except OSError:
                        result["etl"] = cur["etl"]
            with self.lock:
                self.last = result
                self.cur = None
                self.state = "idle"
                if result["error"]:
                    self.message = result["error"]
        except Exception:  # noqa: BLE001
            log.exception("finishing the capture failed")
            with self.lock:
                self.cur, self.state = None, "idle"
                self.message = "Something went wrong while saving the capture. See the log."
            try:
                self.pm.run(["stop"], 60)
                self.pm.run(["filter", "remove"], 15)
            except Exception:  # noqa: BLE001
                pass
        finally:
            self._finish_lock.release()

    def _convert(self, cur, result):
        """etl -> final pcapng, one pktmon conversion per adapter that saw packets, merged with the right link type per adapter.
        Fills result; returns an error text or ''."""
        etl, pcap, o = cur["etl"], cur["pcapng"], cur["opts"]
        known = cur.get("known") or {}
        if o["adapter"] != "nics":
            ids = [o["adapter"]]
        else:
            ids = sorted(i for i, (pk, _) in (cur.get("by_comp") or {}).items() if pk > 0)
        specs = []
        for i in ids:
            a = known.get(i) or {}
            specs.append({"id": i, "name": a.get("name") or "adapter %s" % i, "medium": a.get("medium") or "", "path": "%s.part%s.tmp" % (pcap, i)})
        try:
            info = None
            if specs:
                for sp in specs:
                    rc, text = self.pm.run(["etl2pcap", etl, "--out", sp["path"], "--component-id", str(sp["id"])], self.convert_timeout)
                    if rc != 0:
                        return friendly_error(text, rc)
                try:
                    info = merge_pcapng(specs, pcap)
                except (ValueError, OSError, struct.error) as e:
                    log.warning("could not merge the per-adapter files (%s); using pktmon's own conversion", e)
            if info is None:
                rc, text = self.pm.run(["etl2pcap", etl, "--out", pcap], self.convert_timeout)
                if rc != 0:
                    return friendly_error(text, rc)
            else:
                result["interfaces"] = info
            s = pcapng_summary(pcap)
            if not s["valid"]:
                return s["error"] or "unknown error"
            result.update(file=pcap, packets=s["packets"], bytes=s["bytes"], valid=True)
            return ""
        finally:
            for sp in specs:
                try:
                    os.remove(sp["path"])
                except OSError:
                    pass

    def shutdown(self):
        """Called on exit (and by atexit): never leave a Packet Monitor session behind. Waits for a finish that is already in progress."""
        with self.lock:
            running = self.state == "running"
        if running:
            self._finish("the app closed")
        deadline = time.time() + self.convert_timeout
        while self.state == "finishing" and time.time() < deadline:
            time.sleep(0.1)

    def recover(self):
        """After a crash or a killed process the Packet Monitor session may still be recording. A marker file tells us."""
        if not self.marker or not os.path.isfile(self.marker):
            return
        try:
            with open(self.marker, "r", encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            self._clear_marker()
            return
        if not isinstance(m, dict) or (m.get("pid") != os.getpid() and pid_alive(m.get("pid"))):
            return                                                    # another live WifiScope owns it
        if m.get("pid") == os.getpid():
            return
        if not self.available() or not self.admin():
            self.notice = "A capture from an earlier WifiScope session may still be running in Windows. Run WifiScope as administrator once to stop it."
            return
        self.pm.run(["stop"], 120)
        self.pm.run(["filter", "remove"], 15)
        etl, pcap = m.get("etl"), m.get("pcapng")
        saved = ""
        if isinstance(etl, str) and isinstance(pcap, str) and os.path.isfile(etl):
            rc, _ = self.pm.run(["etl2pcap", etl, "--out", pcap], self.convert_timeout)
            if rc == 0 and pcapng_summary(pcap)["valid"]:
                saved = pcap
                try:
                    os.remove(etl)
                except OSError:
                    pass
        self._clear_marker()
        self.notice = "A capture from an earlier WifiScope session ended unexpectedly. It was stopped" + (" and saved as %s." % saved if saved else ".")

    # -- views
    def snapshot(self, with_adapters=False, refresh=False):
        with self.lock:
            cur, last, state = self.cur, self.last, self.state
            run = None
            if cur:
                o = cur["opts"]
                size = 0
                try:
                    size = os.path.getsize(cur["etl"])
                except OSError:
                    pass
                run = {"elapsed": round(self.clock() - cur["t0"], 1), "packets": cur["packets"], "bytes": cur["bytes"], "file_bytes": size,
                       "adapter": cur["adapter"], "filter": cur["filter"], "seconds": o["seconds"], "packet_limit": o["packets"], "folder": cur["folder"],
                       "counters_ok": cur["counters_ok"], "finishing": state == "finishing"}
            snap = {"state": state, "pktmon": self.available(), "admin": self.admin(), "wireshark": bool(find_wireshark()), "npcap": has_npcap(),
                    "message": self.message, "notice": self.notice, "run": run, "last": last, "honesty": HONESTY}
        if with_adapters:
            snap["adapters"], snap["adapters_error"] = self.adapters(refresh)
        return snap


# ---------------------------------------------------------------------------------------------- things that open windows
class Desktop:
    """Folder dialog, Explorer, Wireshark and the UAC relaunch. Kept separate so tests can replace it."""

    def browse_folder(self, start):
        if os.name != "nt":
            raise CaptureError("The folder picker is only available on Windows. Type the folder path instead.")
        script = ("Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                  "$o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true};"
                  "$f=New-Object System.Windows.Forms.FolderBrowserDialog;$f.Description='Choose where WifiScope saves packet captures';"
                  "$f.ShowNewFolderButton=$true;if($env:WIFISCOPE_START -and (Test-Path -LiteralPath $env:WIFISCOPE_START)){$f.SelectedPath=$env:WIFISCOPE_START};"
                  "if($f.ShowDialog($o) -eq 'OK'){$f.SelectedPath}")
        env = dict(os.environ, WIFISCOPE_START=start or "")
        try:
            p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-WindowStyle", "Hidden", "-Command", script],
                               capture_output=True, timeout=600, env=env, creationflags=NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            raise CaptureError("Could not open the folder picker. Type the folder path instead.") from None
        out = wifi.decode(p.stdout).strip().lstrip("\ufeff")
        return out if out and os.path.isabs(out) else ""

    def browse_file(self, start):
        if os.name != "nt":
            raise CaptureError("The file picker is only available on Windows. Type the path instead, or pick a file from the list.")
        script = ("Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                  "$o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true};"
                  "$f=New-Object System.Windows.Forms.OpenFileDialog;$f.Title='Open a packet capture';"
                  "$f.Filter='Packet captures (*.pcapng;*.pcap)|*.pcapng;*.pcap|All files (*.*)|*.*';$f.FilterIndex=1;"
                  "if($env:WIFISCOPE_START -and (Test-Path -LiteralPath $env:WIFISCOPE_START)){$f.InitialDirectory=$env:WIFISCOPE_START};"
                  "if($f.ShowDialog($o) -eq 'OK'){$f.FileName}")
        env = dict(os.environ, WIFISCOPE_START=start or "")
        try:
            p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-WindowStyle", "Hidden", "-Command", script],
                               capture_output=True, timeout=600, env=env, creationflags=NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            raise CaptureError("Could not open the file picker.") from None
        out = wifi.decode(p.stdout).strip().lstrip("\ufeff")
        return out if out and os.path.isabs(out) else ""

    def open_folder(self, folder, select=None):
        if os.name != "nt":
            raise CaptureError("Opening folders is only supported on Windows.")
        if select and os.path.isfile(select):
            subprocess.Popen('explorer.exe /select,"%s"' % select)
        else:
            os.startfile(folder)                          # noqa: S606 - a folder path chosen by the user

    def open_wireshark(self, exe, path):
        subprocess.Popen([exe, path])

    def elevate(self, port=None):
        """Relaunch this program with the UAC prompt. The new copy waits for this process to exit. True when Windows accepted it."""
        if os.name != "nt":
            return False
        import ctypes
        args = ["--elevated", "--wait-pid", str(os.getpid())]
        if port:
            args += ["--port", str(port)]
        if getattr(sys, "frozen", False):
            exe, params = sys.executable, " ".join(args)
        else:
            exe, params = sys.executable, subprocess.list2cmdline([os.path.abspath(sys.argv[0])] + args)
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        rc = shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return (rc or 0) > 32
