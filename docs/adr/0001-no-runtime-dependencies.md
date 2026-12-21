# ADR 0001: Hand-written decoders instead of libpcap / PcapPlusPlus

- Status: accepted
- Date: 2026-12

## Context

An IDS parses bytes that an attacker controls. The project has two goals: be a credible
detection engine, and show that untrusted binary input can be parsed safely in C++.

## Options considered

| Option | Pros | Cons |
|---|---|---|
| libpcap for reading + own protocol decoders | battle-tested file and live capture | extra system dependency; live capture not needed for the first version |
| PcapPlusPlus for everything | many protocols, fast | hides exactly the parsing logic the project wants to show; large dependency |
| **Own pcap reader and decoders** | full control, small attack surface, fuzzable end to end, no runtime deps | more code to maintain; fewer protocols |

## Decision

Write the pcap file reader and the Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP decoders in-house.
All reads go through `ByteReader`, a bounds-checked cursor with a sticky failure flag, so a
decoder can read a whole header and check once at the end instead of before every field.

## Consequences

- The decoder and rule parser are libFuzzer targets and run under ASan + UBSan in CI.
- Live capture is out of scope for now. When it is added, libpcap (or AF_PACKET) will be used
  only as a frame source; decoding stays in this code base.
- Protocol coverage is deliberately small. Unknown EtherTypes and IP protocols are counted as
  `Unsupported`, not treated as errors.
