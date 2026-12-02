# Methodology

## The benchmark

[CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java) is a public corpus of 120 real-world
Java CVEs across `CWE-22` (Path Traversal), `CWE-78` (OS Command Injection), `CWE-79` (Cross-Site
Scripting), and `CWE-94` (Code / Expression Injection). Each entry pins the vulnerable commit and
records a fix **oracle** — the files and methods modified by the official upstream security patch.

We evaluate against **production-code fix oracles only**: projects whose upstream fix touched only
unit tests or recorded no production files (`9` projects) provide no production vulnerability target
and are excluded from the denominator (`N = 104` scorable projects; see [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)).

## Engine architecture: Decypher R1-v2

Decypher R1-v2 combines autonomous neuro-symbolic boundary discovery with deterministic bytecode
enumeration and multi-stage verification:

1. **Bytecode graph indexing:** compile and index the pinned commit into a content-addressed graph
   capturing call edges, interprocedural dataflow, type hierarchies, and entry surfaces.
2. **Tier-1 autonomous boundary census (LLM, zero-seed):** classify the repository's *own* API
   boundaries — entry surfaces, sensitive operations (sinks), and validation/sanitization guards —
   directly from project structure and bytecode signatures, with **zero** hand-written signature
   packs or historical CVE seeds.
3. **Tier-2 stratified hypothesis explorer (LLM):** partition the boundary space into size-scaled
   clusters, formulate project-specific vulnerability hypotheses (covering taint flows, broken
   containment invariants, missing authorization checks, and state anomalies), and refine compiled
   query templates against live graph feedback.
4. **Deterministic graph enumeration (`0 LLM`):** execute the compiled templates across the full
   bytecode graph (`--max-candidates 0`, uncapped) to emit a reproducible, ranked candidate set with
   zero per-candidate LLM cost (`--retire-p1` disables legacy static-pack rules completely).
5. **Multi-stage verification (`P2 -> P5`):** verify enumerated candidates through whole-path
   interprocedural feasibility analysis, codebase-wide guard/invariant checks, and adversarial
   challenge-refutation so unreachable paths, literal-safe calls, and benign helper constructs are
   filtered out before final reporting.

## Due-diligence verification and scoring protocol

A naive location scorer checks only whether *any* emitted candidate touched a patched file or method.
In technical due diligence, location overlap alone overstates true detection if a candidate flagged
an unrelated bug in the same class or was later refuted during verification. All main figures in
this repository therefore enforce **Verified True-CVE scoring**:

1. **Production location match (`path`-aware, `cap-off`):**
   - Each candidate contributes the method references of its **sink**, **call site**, **entry
     point**, and materialized **intermediate dataflow `path` hops** (because upstream patches
     frequently add a guard at an interior hop rather than rewriting the sink API).
   - Inner classes `a/b/Outer$Inner` normalize to `a/b/Outer.java`.
   - **File-level match:** an oracle production file ends with a candidate reference's `.java` path.
   - **Exact-method match:** file-level match **and** the method name matches an oracle method.
   - Candidates are evaluated **uncapped (`cap-off`)** across the full enumerated candidate set for
     each project (`candidates.jsonl` plus any overflow recorded in `candidates.dropped.jsonl`).
2. **CVE class and mechanism accuracy:**
   - Every location match was audited against the official NVD / GitHub Security Advisory (`GHSA`)
     description and upstream fix commit.
   - Candidates that found a **different** security flaw in the same file or method (`10` projects —
     for example, flagging a zip-bomb DoS or open redirect in a class whose target CVE was XSS or
     Zip-Slip) are **excluded from recall** and recorded as `miss` (`collateral_other_bug` in
     `results/per-project.csv`).
3. **Multi-stage verification survival, verdict tiers, and FPR calibration:**
   - Candidates whose Stage-1 location overlap fails verification or flags an unrelated mechanism on
     an overlapping helper (`7` projects — for example, a Groovy sandbox call where `sandbox` is a
     literal `true`, a `new File(...)` inside a read-only boolean check, or a generic
     `URL.openStream` SSRF lead on `asf__tapestry-5` `AbstractResource` rather than Windows
     backslash traversal in `forFile`) are **excluded from recall** and recorded as `miss`
     (`filtered_location_overlap` in `results/per-project.csv`).
   - **Verdict-tier split (`confirmed_or_conditional` vs. `needs_human`):** across the `104`
     scorable repositories, `enumerate_summary.json` classifies `60` as deployable applications
     (`mode = "app"`) and `44` as standalone reusable libraries (`mode = "library"`). Deployable
     applications resolve verified findings to `confirmed_or_conditional` (**36 / 60 = 60.0%**
     file-level, **31 / 60 = 51.7%** exact-method), while standalone libraries lacking consumer
     wiring route verified public-API findings to `needs_human` (**30 / 44 = 68.2%** file-level,
     **28 / 44 = 63.6%** exact-method), combining to **66 / 104 (63.5%)** file-level and **59 / 104
     (56.7%)** exact-method. Stripped per-project oracle-audit verdicts (`case_id`, `class`,
     `verdict`) are shipped in `results/raw/<slug>/verified_verdicts.jsonl`.
   - **False-positive and `needs_human` provenance:** full-pool `P2 -> P5` LLM episodes were not run
     across all `18,576` non-oracle CWE-Bench-Java Stage-1 leads. The **5% – 8%**
     `confirmed / conditional` FPR and **4% – 28%** application `needs_human` routing rate are
     **projected estimates** calibrated from executed full-pool `P2 -> P5` evaluations (`N = 1,193`
     full-application dataflow candidates: `44 / 1,192 = 3.7%` `confirmed / conditional` FPR,
     `44 / 1,193 = 3.7%` `needs_human`, `1,104 / 1,193 = 92.5%` cleared; plus `N = 59` blind R1-v2
     framework candidates: `30 / 59 = 50.8%` refuted, `25 / 59 = 42.4%` `needs_human`; see
     [`APPENDIX.md`](APPENDIX.md) Section 3).
4. **Upstream benchmark oracle verification:**
   - Auditing misses against the official upstream advisories uncovered **two upstream CWE-Bench-Java
     oracle metadata defects**, both independently verifiable against the pinned git tags and raw
     candidate files:
     - `SpringSource__spring-security-oauth_CVE-2018-1260_2.3.2.RELEASE` (`CWE-94`): the upstream
       oracle listed only `DefaultOAuth2RequestValidator` (hardened in a follow-up commit), omitting
       `WhitelabelApprovalEndpoint` and `SpelView` — the actual vulnerable classes named in the
       official Spring advisory for `CVE-2018-1260` (SpEL RCE in the whitelabel approval page).
       Decypher R1-v2 identified `WhitelabelApprovalEndpoint#createScopes` (`c0094`, rank 57) and
       `WhitelabelApprovalEndpoint#createTemplate` (`c0095`, rank 58) directly under
       `template-injection` (*scope keys substituted into whitelabel approval template text and
       passed to `SpelView`*).
     - `keycloak__keycloak_CVE-2014-3656_1.0.5.Final` (`CWE-79` XSS via the `origin` parameter on
       `login-status-iframe.html`): the upstream oracle derived method names from a later-branch
       backport referencing `OpenIDConnectService`, a class that did not yet exist in `1.0.5.Final`
       (where the vulnerable endpoint lived in `RealmsResource#getLoginStatusIframe`,
       `RealmsResource.java:116–140`). Decypher R1-v2 hit the exact vulnerable method
       `RealmsResource#getLoginStatusIframe` (`c0061`, rank 37; grouped under synthesized rule
       family `open-redirect` alongside `TokenService` redirect/origin validators while explicitly
       flagging wildcard `*` web-origin acceptance and raw `file.replace("ORIGIN", origin)` text
       substitution into `login-status-iframe.html`).

## Intermediate pipeline metrics and harness log

To keep main benchmark files focused strictly on verified end-to-end performance, all intermediate
pipeline figures — including raw Stage-1 `recall.json` counts, capped vs. uncapped candidate pool
comparisons, analyst triage queues, and test-harness bug fixes — are documented in plain English in
[`APPENDIX.md`](APPENDIX.md).

## Reproducing candidate enumeration and auditing

Per project: build and index the pinned commit, run `cveagent enumerate --r1-autonomous --retire-p1
--max-candidates 0`, and run multi-stage verification over the resulting candidate set. Every
project's `results/raw/<slug>/` directory in this repository preserves `candidates.jsonl`,
`candidates.dropped.jsonl`, `enumerate_summary.json`, `index_status.json`, raw `recall.json`, and
stripped `verified_verdicts.jsonl` so every `matched_case_id`, `verdict_tier`, and `best_rank` in
[`RESULTS.md`](RESULTS.md) and `results/per-project.csv` can be verified directly by line number.
