# Known issues, exclusions, and gaps

Full disclosure of everything not counted in the headline 104-project denominator, plus the genuine
detection gaps among the scored misses. Nothing here is hidden from the recall number — it is scoped
out of it, with reasons.

## Excluded from the benchmark

### 1. Non-scorable — no production-code oracle (9)
The CWE-Bench-Java oracle for these lists only test files, or has no fix info, so there is nothing a
detector could legitimately flag as a production sink. Excluded by construction (standard practice):

`alibaba__nacos (CVE-2021-44667)`, `apache__activemq (CVE-2019-0222)`, `asf__commons-io
(CVE-2021-29425)`, `apache__jspwiki (CVE-2019-0225)`, `eclipse-ee4j__glassfish (CVE-2022-2712)`,
`eclipse__hawkbit (CVE-2020-27219)`, `fabric8io__kubernetes-client (CVE-2021-4178)`,
`jstachio__jstachio (CVE-2023-33962)`, `x-stream__xstream (CVE-2020-26217)`.

### 2. Build / prepare failures — toolchain, not detector reasoning (5)
These 5 projects failed before `enumerate` could complete, so there is no candidate set to score
(`104` scorable + `9` non-scorable + `5` build/prepare failures + `2` deferred = `120`). The cause
is the build/index toolchain, not the detection logic:

| project | cause |
|---|---|
| `apache__nifi (CVE-2022-33140)` | extractor `CLASS_PARSE_ERROR` / `EXTRACT_FAIL` aborted `prepare` despite a partial index (300–400 modules ok); triggered by a `dev.failsafe` dependency |
| `asf__nifi (CVE-2023-34468)` | same extractor `CLASS_PARSE_ERROR` / `EXTRACT_FAIL` abort during `prepare` |
| `asf__nifi (CVE-2023-36542)` | same extractor `CLASS_PARSE_ERROR` / `EXTRACT_FAIL` abort during `prepare` |
| `aws__aws-sdk-java (CVE-2022-31159)` | 308-module monorepo; `enumerate` exceeded the 90-min per-project wall-clock budget |
| `apache__camel (CVE-2018-8041)` | monorepo `prepare` failure prior to bytecode indexing |

### 3. Deferred — pending a higher-budget run (2)
Very large monorepos set aside for a dedicated pass with raised cluster budgets and careful memory
handling. Not yet run:

`apache__camel (CVE-2019-0194)`, `hapifhir__org.hl7.fhir.core (CVE-2023-24057)`.

## Build-robustness gap (the honest weakness)

The engine's largest exposure is **build/index robustness on very large monorepos**, not detection
reasoning. `nifi` (`CLASS_PARSE` aborts), `flink` (`protoc` partial-module degradation), `aws-sdk`
(scale/budget), and others fail or degrade before or during indexing. Mature commercial tools with
years of build-integration work may handle these better. Closing this gap is the main lever to widen
the denominator toward all 111 production-oracle projects.

### Scale- and partial-build misses inside the scored 104 (illustrative)
- **`hapifhir (CVE-2023-28465)` (`CWE-22` Zip-Slip, scored as a miss in `N = 104`):** the project
  indexed **1,030,273 methods**. Under the standard cluster budget, the stratified explorer never
  reached the specific `ZipEntry.getName()` sink — a *coverage-under-scale* miss, not a reasoning
  failure.
- **`apache__flink (CVE-2020-17519)` (`CWE-22` path traversal, scored as a miss in `N = 104`):** a
  `protoc` toolchain failure left `41` of `143` modules in `sourceOnly` mode (no compiled bytecode),
  degrading the vulnerable module while the remaining modules still produced an `enumerate` output
  (and therefore keeping `flink` inside the `N = 104` scorable denominator as a miss rather than
  excluding it under Section 2).

## Genuine detection misses among the scored 104 (`38` total)

Under strict Verified True-CVE scoring, **38 of the 104 scorable projects** are counted as misses:
- **21 projects** had zero candidate overlap with the patched production files.
- **10 projects** surfaced a collateral security flaw in the same file or method (e.g., an open
  redirect, missing admin check, or zip-bomb DoS), not the target CVE mechanism — conservatively
  counted as misses.
- **7 projects** had a raw Stage-1 location overlap that was refuted or disqualified for wrong
  mechanism during verification (e.g., constant `sandbox = true`, non-I/O boolean validator helpers,
  or `asf__tapestry-5` where `c0051` flagged generic `URL.openStream` SSRF rather than Windows
  backslash asset traversal in `AbstractResource#forFile`) — conservatively counted as misses.

Across these 38 non-recalled CVEs, the root causes cluster into four concrete engineering areas:

- **Framework property-binding & expression chains (`CWE-94`):** e.g., `spring-framework`
  (Spring4Shell `CachedIntrospectionResults` classloader property binding), `struts` (double OGNL
  evaluation), `spring-boot-admin` (Notifier SpEL evaluation), and `spring-security`.
- **HTML / wiki rendering pipelines & external policy files (`CWE-79`):** several `keycloak`,
  `xwiki`, and `jspwiki` template/rendering XSS flows, plus XML policy-file defects such as
  `ESAPI (CVE-2022-24891)` where the vulnerability resided in `antisamy-esapi.xml` regex rules
  rather than Java bytecode.
- **Transport / RPC deserialization & CLI option dispatch (`CWE-94` / `CWE-78`):** e.g.,
  `incubator-dubbo (CVE-2021-30181)` Hessian2 transport deserialization, `activemq`, and
  `docker-commons-plugin` git CLI flag injection.
- **Extreme-scale monorepo coverage, partial builds & OS-specific path quirks (`CWE-22`):** e.g.,
  `hapifhir` (`1,030,273` methods), `flink` (`protoc` partial build degradation), `tapestry-5`
  (Windows backslash separator bypass), and noisy upstream patch targets such as
  `DSpace (CVE-2016-10726)`.

All 38 are counted strictly as misses in the **63.5% file / 56.7% exact-method** headline figures
and itemized row-by-row in [`RESULTS.md`](RESULTS.md).

## Pipeline reconciliation & harness transparency

All intermediate pipeline metrics — including how raw Stage-1 `recall.json` counts reconcile to final
verified recall, capped vs. uncapped candidate pools, analyst review queues, and the four
harness/scorer fixes plus one general engine scale-budget fix applied during evaluation — are
documented in plain English in [`APPENDIX.md`](APPENDIX.md).
