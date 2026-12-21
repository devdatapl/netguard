# netguard

[![ci](https://github.com/devdatapl/netguard/actions/workflows/ci.yml/badge.svg)](https://github.com/devdatapl/netguard/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-blue)
![license](https://img.shields.io/badge/license-MIT-green)

A small, fast **network intrusion detection engine in modern C++20**. It reads pcap captures,
decodes Ethernet / VLAN / IPv4 / IPv6 / TCP / UDP / ICMP by hand, matches a **Snort-compatible
rule subset** with an **Aho-Corasick multi-pattern prefilter**, tracks flows, runs two behavioural
detectors (port scan, DNS tunnelling) and writes **Suricata-EVE-style JSON alerts**.

No third-party runtime dependencies: every parser that touches untrusted bytes is written here,
covered by unit tests, run under AddressSanitizer + UndefinedBehaviorSanitizer and fuzzed with libFuzzer.

```text
$ make demo
loaded 11 rules, 0 errors
packets 2238  bytes 160968  flows 738  alerts 7  time 0.001s
decode malformed    1
decode truncated    1
sid 1000001    1     WEB SQL injection UNION SELECT
sid 1000002    1     WEB path traversal to /etc/passwd
sid 1000003    1     WEB Log4Shell JNDI lookup (CVE-2021-44228)
sid 1000010    1     SSH brute force: 20 connection attempts in 60s
sid 1000020    1     MALWARE EICAR test file in transit
sid 9000001    1     NETGUARD port scan detected
sid 9000002    1     NETGUARD possible DNS tunnelling to example.net
```

![netguard alerts on a demo capture](docs/images/demo.png)

*Demo capture with seven simulated attacks.*

## What this project demonstrates

| Area | Where to look |
|---|---|
| Safe binary parsing of untrusted input (bounds-checked reader, no raw pointer arithmetic) | [`include/netguard/bytes.hpp`](include/netguard/bytes.hpp), [`src/decoder.cpp`](src/decoder.cpp) |
| Algorithms: Aho-Corasick automaton, case-folded second automaton, generation stamps instead of per-packet clears | [`src/aho_corasick.cpp`](src/aho_corasick.cpp), [`src/engine.cpp`](src/engine.cpp) |
| A real rule language: Snort header + `content`, `nocase`, `offset/depth`, `flags`, `threshold`, `$HOME_NET`, port lists, hex bytes | [`src/rules.cpp`](src/rules.cpp), [`rules/default.rules`](rules/default.rules) |
| Stateful detection: flow table with idle eviction and size cap, sliding-window port-scan detector, entropy-based DNS tunnelling detector | [`src/flow_table.cpp`](src/flow_table.cpp), [`src/detectors.cpp`](src/detectors.cpp) |
| Quality gates: `-Werror -Wconversion`, ASan/UBSan, libFuzzer, clang-tidy, cppcheck, gcc + clang matrix | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |
| Reproducible test data: a generator that writes a deterministic pcap with benign traffic and 7 labelled attacks | [`tools/make_pcap.cpp`](tools/make_pcap.cpp) |
| Engineering decisions with alternatives and trade-offs | [`docs/adr/`](docs/adr) |

## Architecture

```mermaid
flowchart LR
    A[pcap file] --> B[PcapReader<br/>endianness, ns/us, snaplen]
    B --> C[Decoder<br/>Eth / VLAN / IPv4 / IPv6 / TCP / UDP / ICMP]
    C -->|Packet view| D[FlowTable<br/>bidirectional, idle eviction]
    C --> E[Aho-Corasick prefilter<br/>exact + nocase automata]
    E -->|candidate rules only| F[Rule evaluation<br/>header, offsets, flags, threshold]
    C --> G[PortScanDetector]
    C --> H[DnsTunnelDetector]
    F --> I[Alert sink]
    G --> I
    H --> I
    I --> J[EVE-style JSON lines]
```

A packet is decoded once into a non-owning `Packet` view (spans into the frame buffer). The
prefilter scans the payload with two automata, one for case-sensitive and one for `nocase`
patterns, and marks which content clauses were seen. Only rules whose contents were *all* seen,
plus the few rules without any content, are evaluated in full. This keeps the cost almost
independent of the rule count, see [Performance](#performance).

## Quick start

Requirements: a C++20 compiler (GCC 12+ or Clang 15+), CMake 3.20+, Ninja.
GoogleTest is taken from the system (`apt install libgtest-dev`) or fetched automatically.

```bash
make test        # build + 28 unit and end-to-end tests
make demo        # generate demo.pcap and analyse it -> alerts.json
make asan        # clang build with AddressSanitizer + UBSan, tests again
make fuzz        # 60 s libFuzzer run per target (decoder, rule parser)
make bench       # throughput with 11, 1 011 and 5 011 rules
```

Analyse your own capture:

```bash
./build/netguard -r capture.pcap -R rules/default.rules --home-net 10.0.0.0/8,192.168.0.0/16 -o alerts.json
./build/netguard --check-rules -R my.rules      # validate a rule file in CI
docker build -t netguard . && docker run --rm -v "$PWD:/data" netguard -r /data/capture.pcap
```

Example alert (one JSON object per line, compatible with tools that read Suricata EVE):

```json
{"timestamp":"2026-11-26T09:00:43.998364Z","event_type":"alert","detector":"dns_tunnel",
 "src_ip":"10.0.0.42","src_port":52000,"dest_ip":"10.0.0.2","dest_port":53,"proto":"UDP",
 "alert":{"signature_id":9000002,"rev":1,"signature":"NETGUARD possible DNS tunnelling to example.net",
 "category":"policy-violation","severity":1},
 "detail":"subdomain length 59, longest label 52, entropy 4.67 bits/char"}
```

All seven alerts of the demo capture are in [`docs/sample-alerts.jsonl`](docs/sample-alerts.jsonl).

## Rule language (supported subset)

```text
alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH brute force"; flags:S;
      threshold:type both, track by_src, count 20, seconds 60;
      classtype:attempted-admin; priority:2; sid:1000010; rev:1;)
```

| Part | Supported |
|---|---|
| Action / protocol | `alert`; `tcp`, `udp`, `icmp`, `ip` |
| Addresses | `any`, IPv4/IPv6 CIDR, lists `[a,b]`, negation `!`, `$HOME_NET`, `$EXTERNAL_NET` |
| Ports | `any`, single, range `1024:`, list `[80,443,8080]`, negation |
| Direction | `->` and `<>` |
| Payload | `content` (text and `\|hex\|` bytes), `nocase`, `offset`, `depth`, negated `content:!"..."` |
| Other options | `flags` (S, A, F, R, P, U, with `+`), `threshold` (`limit`, `threshold`, `both`; `by_src`/`by_dst`), `msg`, `sid`, `rev`, `classtype`, `priority` |

Unsupported options are reported with the line number and the rule is skipped, so a rule file
written for Snort or Suricata fails loudly instead of silently matching too much.

## Detectors beyond signatures

**Port scan (sid 9000001).** Per source, the detector keeps the distinct `(destination, port)`
pairs seen in a sliding window (default 25 targets in 10 s). Only SYN-without-ACK, UDP and ICMP
echo packets count, so normal established traffic does not inflate the number. One alert per
source and window.

**DNS tunnelling (sid 9000002).** The DNS question name is parsed with label-length checks;
compression pointers are rejected because a query's question never needs them. The labels left of the registered domain are concatenated; the query is flagged
when one label is at least 40 characters long, or the subdomain is at least 30 characters and
its Shannon entropy is at least 4.0 bits per character. Alerts are rate-limited per
source and base domain.

Both thresholds are heuristics, chosen to be clearly explainable. Their trade-offs are written
down in [ADR 0004](docs/adr/0004-behavioural-detectors.md).

## Performance

`make bench` pushes 200 000 synthetic HTTP request packets through the full engine
(decode, flow tracking, prefilter, rule evaluation) on one core:

| Rules loaded | Packets/s | Throughput |
|---:|---:|---:|
| 11 | ~690 000 | ~1.2 Gbit/s |
| 1 011 | ~670 000 | ~1.2 Gbit/s |
| 5 011 | ~600 000 | ~1.1 Gbit/s |

Measured on a 4-vCPU cloud VM, GCC 13, `-O3`. The point is the shape, not the absolute number:
going from 11 to 5 011 content rules costs about 12 %, because rules that cannot match are never
evaluated. A naive loop over all rules grows linearly with the rule count.

## Security engineering

- **Bounds-checked parsing.** All reads go through `ByteReader`, which has a sticky failure flag;
  a truncated header yields `DecodeStatus::Truncated` instead of an out-of-bounds read.
- **Fuzzing.** `fuzz_decoder` (raw frames for Ethernet and raw-IP link types) and `fuzz_rules`
  (rule parser). During development each target ran for 90 s under ASan + UBSan
  (≈6.7 million and ≈320 000 executions) without findings; CI runs a 60 s smoke test on every push.
- **Hardened build.** `-D_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, warnings are errors,
  `-Wconversion -Wsign-conversion` across the code base.
- **Bounded state.** The flow table has a hard cap and idle eviction, so a flood of new flows
  cannot grow memory without limit (see limitations for the remaining unbounded maps).
- **Minimal runtime image.** Distroless, non-root, statically linked C++ runtime.

## Testing

| Suite | What it checks |
|---|---|
| `ByteReader`, `Cidr` | big/little endian reads, sticky overrun, IPv4/IPv6 prefix matching, invalid input |
| `Decoder` | TCP over Ethernet, VLAN-tagged UDP, Ethernet padding, raw IPv6, truncated and malformed frames, non-first fragments |
| `AhoCorasick` | overlapping patterns, randomized comparison against a naive search, misuse |
| `Rules` | full Snort-style rule, errors with line numbers, negation and port ranges |
| `FlowTable` | both directions share one flow, idle eviction, size cap |
| `PortScan`, `Dns` | alert once above threshold, slow probes stay below, one port is not a scan; DNS parsing rejects garbage, entropy ordering, tunnel vs normal query |
| `EndToEnd` | SQLi needs both contents and direction, brute-force threshold fires once per window, benign traffic is silent, the demo capture yields exactly the 7 expected alerts and 2 decode errors |

## Limitations (honest list)

- **Packet-level matching, no TCP stream reassembly.** A pattern split across two TCP segments is
  missed. This is the biggest gap compared to Snort/Suricata and is the next planned step
  ([ADR 0002](docs/adr/0002-packet-level-matching.md)).
- **Offline only.** Input is a pcap file; there is no live capture (libpcap/AF_PACKET) yet.
- **No IP defragmentation.** Fragments are counted and skipped.
- The threshold and DNS de-duplication maps are not yet capped like the flow table.
- The rule language is a subset: no `pcre`, `flow`, `byte_test`, `http_*` buffers.
- Single-threaded. Flow-hash sharding across worker threads is the natural next step.

## Project layout

```text
include/netguard/   public headers (one component per header)
src/                implementation + CLI (main.cpp)
rules/              default rule set
tools/make_pcap.cpp deterministic test capture generator
tests/              GoogleTest suites
fuzz/               libFuzzer targets
bench/              throughput benchmark
docs/adr/           architecture decision records
```

## License

MIT, see [LICENSE](LICENSE).
