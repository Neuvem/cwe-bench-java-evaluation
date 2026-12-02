# Controlled Engine Comparison (`N = 88`)

## Head-to-head: Decypher R1-v2 vs. our prior static-pack engine

This is a **controlled, apples-to-apples** evaluation across the **88 CWE-Bench-Java projects**
scored by both engines. Both engines are evaluated under the **identical** protocol: uncapped
candidate sets (`cap-off`), full dataflow `path` attribution, identical upstream oracle corrections,
and identical multi-stage True-CVE verification. The **only** variable is the detection engine.

| Metric (`N = 88` matched set) | Decypher R1-v2 (zero-seed autonomous) | Prior static-pack engine | Advantage |
|---|---|---|---|
| **Verified file-level recall** | **62.5%** (55 / 88) | 45.5% (40 / 88) | **+17.0 pts** (+15 CVEs) |
| **Verified exact-method recall** | **56.8%** (50 / 88) | 42.0% (37 / 88) | **+14.8 pts** (+13 CVEs) |
| **Avg. candidates per project** | **185.1** | 530.9 | **2.9x fewer candidates** (-65%) |

Note that R1-v2's verified recall on the 88-project matched subset (**62.5% file / 56.8% method**)
matches its verified recall across all 104 scorable projects (**63.5% file / 56.7% method**) within
`1.0` percentage point, confirming that the 88-project subset is representative of the full corpus.

## Why autonomous boundary discovery outperforms static signature packs

1. **Finds custom, codebase-specific vulnerability mechanisms (+17.0 pts verified file recall):**
   Static sink/source packs only recognize pre-cataloged JDK and popular-framework APIs. When a
   vulnerability lives inside a repository's *own* security or domain logic — such as custom HTML/CSS
   sanitizers (`antisamy`, `json-sanitizer`, `sling-xss`, `xwiki`), custom path-containment helpers
   (`ESAPI`, `venice`, `graylog2`, `mina-sshd`), or custom deserialization allowlists (`xstream`,
   `ff4j`) — R1-v2 autonomously identifies the broken invariant without needing a pre-existing rule.
2. **Eliminates generic constructor noise (2.9x fewer candidates per project):**
   Static signature packs fire indiscriminately on ubiquitous primitives such as `new File(...)` or
   generic XML/HTTP calls, generating `530.9` candidates per project on average and producing
   frequent wrong-class location overlaps. By modeling repository-specific entry surfaces and
   guards before enumeration, R1-v2 cuts candidate volume by **65%** (`185.1` per project on the
   matched set; `178.6` across all `104` projects) while finding **37.5% more verified CVEs** (`55`
   vs. `40`).

_(For reconciliation with unverified Stage-1 location counts on the same 88 projects, see
[`APPENDIX.md`](APPENDIX.md).)_

## Next milestones to strengthen external validity

- **Additional languages and zero-day holdouts:** extend the same zero-seed evaluation protocol to
  post-cutoff advisories and non-Java runtimes.
- **Monorepo build and indexing hardening:** close the `protoc`, bytecode-extractor, and million-method
  budget gaps documented in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) to expand scorable coverage toward
  all 111 production-oracle projects.
