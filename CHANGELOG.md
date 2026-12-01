# Changelog

## 1.1.0 (1 Dec 2026)
- New **Packet capture** tab: capture this PC's own traffic with Windows' built-in Packet Monitor (pktmon) and save it as .pcapng. Adapter choice, IP/port/protocol filter, duration or packet limit, packet size, live packets/bytes/elapsed, Open folder and Open in Wireshark buttons.
- Needs administrator rights: clear message plus a "Restart as administrator" button (UAC), or run the exe as administrator.
- The capture session is stopped and the filter removed on stop, limit, quit, window close and after a crash.
- Honest about limits: this is not Wi-Fi monitor mode and does not see other devices.
- Settings gained the capture folder. Everything from 1.0.0 is unchanged.

## 1.0.0 (19 Nov 2026)
- First release.
