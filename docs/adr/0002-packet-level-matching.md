# ADR 0002: Packet-level content matching without TCP reassembly (for now)

- Status: accepted, to be revisited
- Date: 2026-12

## Context

Snort and Suricata match most rules on reassembled TCP streams. Reassembly is the single most
complex part of an IDS: out-of-order segments, overlaps with conflicting data (an evasion
technique), retransmissions, memory limits per stream.

## Options considered

1. **Full stream reassembly** with an overlap policy per target OS. Correct, but large and
   easy to get subtly wrong; it would dominate the project.
2. **Packet-level matching.** Each segment's payload is matched on its own. Simple and fast,
   but a pattern split across segments is missed, and an attacker can evade by segmenting.
3. **Small sliding overlap buffer per flow** (keep the last *n* bytes of the previous segment,
   where *n* is the longest pattern minus one). Catches in-order splits cheaply, still fails on
   out-of-order data.

## Decision

Ship option 2 in the first version and document the gap in the README. The flow table already
exists, so option 3 can be added without changing the rule engine; option 1 is the long-term
target if the project grows.

## Consequences

- The demo traffic and tests use single-segment requests; this is stated, not hidden.
- Detection results are deterministic per packet, which keeps tests simple.
- Known evasion: segmenting an HTTP request byte-by-byte bypasses content rules.
