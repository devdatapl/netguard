# ADR 0003: Aho-Corasick prefilter with two automata

- Status: accepted
- Date: 2026-12

## Context

A naive engine evaluates every rule against every packet. With thousands of content rules the
cost grows linearly with the rule set, while almost all rules cannot match a given packet.

## Options considered

| Option | Notes |
|---|---|
| Loop over rules, `memmem` per content | simplest; O(rules × payload) |
| Hyperscan | fastest in practice, but an x86-only external dependency and a black box for this project |
| **Aho-Corasick over all contents, then evaluate only candidate rules** | one pass over the payload; well understood; ~200 lines |

## Decision

Build two automata at start-up: one for case-sensitive patterns, one for `nocase` patterns over
a lower-cased copy of the payload. A match marks the content clause as seen. A rule is evaluated
in full only if all of its positive contents were seen, or if it has no content at all.

Per-packet bookkeeping uses **generation stamps**: instead of clearing a "seen" array for every
packet, each entry stores the packet generation that last set it. This avoids O(rules) work per
packet.

## Consequences

- Benchmark: going from 11 to 5 011 rules reduces throughput by about 12 %
  (≈690k → ≈600k packets/s on one core), instead of a linear slowdown.
- `offset`, `depth` and negated contents are still checked in the full evaluation step;
  the prefilter is only a necessary condition.
- Memory grows with the total pattern length (dense 256-wide transition table). For very large
  rule sets a compressed table would be needed.
