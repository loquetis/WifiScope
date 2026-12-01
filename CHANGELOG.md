# Changelog

## 1.2.0 (1 Dec 2026)
- New **in-app packet viewer**: open a capture from the saved-files list, with Open file for any .pcap or .pcapng, or automatically right after a capture finishes.
- Packet table (number, time, source, destination, protocol, length, info) with a text filter and quick filters by protocol, IP and port.
- Click a packet for a decoded detail tree and a hex/ASCII dump.
- Large files stay responsive: the table is virtualized and the server pages results (tested with 50,000 packets).
- Pure-Python parser (pcap and pcapng, little- and big-endian). Truncated or damaged files open up to the last complete packet, with a warning. No extra dependency.
- Protocols recognized: 802.11, Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, DNS, TLS and HTTP (including TLS SNI and HTTP Host).
- Everything from 1.1.0 is unchanged.

## 1.1.0 (1 Dec 2026)
- New **Packet capture** tab: capture this PC's own traffic with Windows' built-in Packet Monitor (pktmon) and save it as .pcapng. Adapter choice, IP/port/protocol filter, duration or packet limit, packet size, live packets/bytes/elapsed, Open folder and Open in Wireshark buttons.
- Needs administrator rights: clear message plus a "Restart as administrator" button (UAC), or run the exe as administrator.
- The capture session is stopped and the filter removed on stop, limit, quit, window close and after a crash.
- Honest about limits: this is not Wi-Fi monitor mode and does not see other devices.
- Settings gained the capture folder. Everything from 1.0.0 is unchanged.

## 1.0.0 (19 Nov 2026)
- First release.
