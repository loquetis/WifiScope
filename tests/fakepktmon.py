"""A fake pktmon.exe that behaves like the real one did on Windows 11 (outputs recorded on a Windows 11 PC, build 26300)."""
import json, os, struct, threading

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
STATUS_RUNNING = ("\nCollected Data:\n    Packet counters, packet capture\n\nCapture Type:\n    All packets\n\nMonitored Components:\n"
                  "    Id Driver       Name\n    14 Netwtw10.sys Killer Wi-Fi\n\nLogger Parameters:\n    Logger name:        PktMon\n")


def frame(kind, size, i=0):
    """kind 'eth' (Ethernet II + IPv4) or 'wifi' (802.11 data frame + LLC/SNAP + IPv4), padded to `size` bytes."""
    ip = bytes([0x45, 0, 0, 0x34, 0, i & 255, 0x40, 0, 0x40, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2])
    if kind == "wifi":
        f = bytes([0x08, 0x01, 0x00, 0x80]) + bytes.fromhex("d88ed41bb207") + bytes.fromhex("50e085dcf09b") + bytes.fromhex("9c57bcaf6bd2") + b"\x00\x00" + bytes.fromhex("aaaa03000000") + b"\x08\x00" + ip
    else:
        f = bytes.fromhex("d88ed41bb207") + bytes.fromhex("50e085dcf09b") + b"\x08\x00" + ip
    return (f + b"\x00" * size)[:max(size, len(f))]


def make_pcapng(n, size=94, big=False, kind="eth", t0=0):
    """A valid pcapng (little endian by default) with n packets of `size` bytes. Like pktmon, the interface says Ethernet whatever the packets are."""
    e = ">" if big else "<"
    def blk(t, body):
        L = 12 + len(body); return struct.pack(e + "II", t, L) + body + struct.pack(e + "I", L)
    out = blk(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += blk(1, struct.pack(e + "HHI", 1, 0, 0))
    for i in range(n):
        d = frame(kind, size, i); sz = len(d); pad = (4 - sz % 4) % 4
        out += blk(6, struct.pack(e + "IIIII", 0, 0, t0 + i, sz, sz) + d + b"\x00" * pad)
    return out


class FakePktmon:
    def __init__(self, packets_per_poll=10, bytes_per_packet=94, converted_packets=None, media=None):
        self.media = media or {14: "Wi-Fi"}          # component id -> NDIS medium of the adapters that carry traffic
        self.per_comp = {}
        self.calls, self.lock = [], threading.Lock()
        self.running = False
        self.filters = []
        self.etl = None
        self.pk = 0
        self.per_poll, self.bpp = packets_per_poll, bytes_per_packet
        self.converted = converted_packets
        self.fail = {}                      # first word(s) of a command -> (rc, text)
        self.list_json = open(os.path.join(DATA, "real-pktmon-list.json"), encoding="utf-8-sig").read()
        self.started_args = None

    def available(self): return True

    def run(self, args, timeout=30):
        args = list(args)
        with self.lock:
            self.calls.append(args)
            key = " ".join(args[:2]) if args[0] == "filter" else args[0]
            if key in self.fail: return self.fail[key]
            c = args[0]
            if c == "status": return 0, ("\n" + STATUS_RUNNING if self.running else "\nPacket Monitor is not running.\n")
            if c == "list": return 0, self.list_json
            if c == "filter" and args[1] == "remove": self.filters = []; return 0, "Removed all filters.\n"
            if c == "filter" and args[1] == "add":
                ip = args[args.index("-i") + 1] if "-i" in args else ""
                if ip.startswith("999"): return 87, "Error: '%s' is not a valid IP address." % ip
                self.filters.append(args[3:]); return 0, "Filter added.\n"
            if c == "start":
                if self.running: return 5023, "Packet Monitor is already started.\n"
                self.running, self.pk, self.started_args = True, 0, args; self.per_comp = {}
                self.etl = args[args.index("--file-name") + 1]
                open(self.etl, "wb").write(b"ETL")
                return 0, "\nLogger Parameters:\n    Log file: %s\n" % self.etl
            if c == "reset": return 0, ""
            if c == "counters":
                if not self.running and self.pk == 0: return 0, "[\n    \n]\n"
                if self.running:
                    self.pk += self.per_poll
                    try: open(self.etl, "ab").write(b"\0" * self.per_poll * self.bpp)
                    except OSError: pass
                    comp = self.started_args[self.started_args.index("--comp") + 1]
                    ids = list(self.media) if comp == "nics" else [int(comp)]
                    for j, i in enumerate(ids):
                        self.per_comp[i] = self.per_comp.get(i, 0) + self.per_poll // len(ids) + (self.per_poll % len(ids) if j == 0 else 0)
                comps = []
                for i, n in self.per_comp.items():
                    half = n // 2
                    comps.append({"Name": "NIC %d" % i, "Id": i, "Counters": [{"Name": "Upper", "Type": "Flows",
                        "Inbound": {"DirectionTag": "Rx", "Packets": half, "Bytes": half * self.bpp}, "Outbound": {"DirectionTag": "Tx", "Packets": n - half, "Bytes": (n - half) * self.bpp}}]})
                return 0, json.dumps([{"Group": "NICs", "Components": comps}])
            if c == "stop":
                if not self.running: return 0, "Packet Monitor is not running.\n"
                self.running = False; return 0, "Flushing logs...\nLog file: %s (No events lost)\n" % self.etl
            if c == "etl2pcap":
                out = args[args.index("--out") + 1]
                if "--component-id" in args:
                    cid = int(args[args.index("--component-id") + 1]); n = self.per_comp.get(cid, 0)
                    open(out, "wb").write(make_pcapng(n, self.bpp, kind="wifi" if self.media.get(cid) == "Wi-Fi" else "eth", t0=cid * 1000 % 7)); return 0, "Packets total: %d\n" % n
                n = sum(self.per_comp.values()) if self.converted is None else self.converted
                open(out, "wb").write(make_pcapng(n, self.bpp)); return 0, "Packets total: %d\n" % n
        return 1, "unknown"

    def cmds(self): return [" ".join(a[:2]) if a[0] == "filter" else a[0] for a in self.calls]
