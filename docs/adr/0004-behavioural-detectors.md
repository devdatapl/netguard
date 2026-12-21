# ADR 0004: Two behavioural detectors with explainable thresholds

- Status: accepted
- Date: 2026-12

## Context

Signatures miss behaviour that has no fixed byte pattern. Two common cases are reconnaissance
(port scans) and data exfiltration over DNS. Both are easy to describe statistically.

## Decision

**Port scan.** Per source, count distinct `(destination, port)` pairs in a sliding window
(default 25 in 10 s). Only connection attempts count: TCP SYN without ACK, UDP, ICMP echo.
Many connections to *one* service (a busy client) therefore do not trigger it.

**DNS tunnelling.** Flag a query when one subdomain label is ≥ 40 characters, or when the
subdomain is ≥ 30 characters with Shannon entropy ≥ 4.0 bits per character. Encoded data
(base32/base64/hex) sits near 4–6 bits per character; ordinary host names are usually lower.
Alerts are de-duplicated per source and base domain for 60 s.

## Alternatives considered

- A trained model (isolation forest, sequence model) for DNS names. Better recall in
  research settings, but needs labelled data and is much harder to explain in an alert.
- Volume-based DNS detection (queries per minute per domain). Complements the current
  heuristic well; planned as a next step.

## Consequences and known weaknesses

- CDNs and some cloud services use long random-looking labels and can produce false positives;
  an allow-list of base domains would be the operational fix.
- The base domain is taken as the last two labels, which is wrong for suffixes such as
  `co.uk`. A public-suffix list would fix it.
- Slow scans that stay below 25 targets per 10 s are not detected by design (tested).
