# End-to-End Verification Study (`P2 -> P5`): CWE-Filtered FDR, F1, and Alert Volume on a Stratified Cohort

A controlled evaluation of **Decypher R1-v2 run end-to-end through full-pool multi-stage verification**
(`R1-v2 enumerate -> P2 whole-path flow -> P3 conditions/invariants -> P4 adversarial challenge -> P5 report`)
on a stratified **20-project cohort** drawn from CWE-Bench-Java (`11` deployable applications + `9`
standalone libraries across `CWE-22`, `CWE-78`, `CWE-79`, and `CWE-94`).

Whereas the main [`N = 104` benchmark](../README.md) measures **corpus-wide verified recall**, this
companion study evaluates **full-pool verifier precision, false-discovery rate (FDR), F1, verdict-tier
routing (`confirmed / consumer_dependent` vs. `needs_human`), and final analyst alert volume** when
every enumerated Stage-1 candidate is judged through `P2 -> P5`.

---

## Executive Summary

1. **Primary engineering finding — Verifier Workspace Isolation governs measured FDR:**
   In an initial diagnostic pass across the cohort (`19` of `20` projects completed), the verification
   subagent ran in an **unisolated workspace** with broad filesystem visibility across neighboring
   cohort checkouts. Roughly **60% – 65%** of its symbol lookups queried classes belonging to *other*
   repositories, exhausting the `100`-call per-episode budget and defaulting unresolved candidates to
   `needs_human`. Across those `19` projects (`1,585` candidates), **`754` of `816` surviving alerts
   (`92.4%`, a `12.2 : 1` ratio) were budget-exhausted abstentions** rather than asserted detections.
   Treating abstentions as asserted findings produces an artificial upper bound (**`0.644` macro
   deduplicated FDR / `0.346` macro F1**, median **`29`** total alerts/project).
2. **Controlled same-candidate ablation (`apache__mina-sshd`, `N = 63` identical candidates):**
   Locking the verifier into an **isolated workspace** restricted strictly to the target repository's
   bytecode/source graph protocol — holding the exact `63` Stage-1 candidates and `100`-call episode
   budget fixed — increased completed verdict episodes from **`1 -> 97`**, raised formal refutations
   from **`0 -> 43` (`68.3%` of candidates)**, reduced final P5 alerts by **`67.7%` (`62 -> 20`: `8`
   `consumer_dependent` + `12` `needs_human`)**, cut `needs_human` abstentions by **`80.6%`
   (`62 -> 12`)**, and **preserved exact-method recall** on `CVE-2023-35887` (`6` of `8` surviving
   `CWE-22` alerts directly implicate `RootedFileSystemProvider` / `SftpFileSystemProvider`).
3. **End-to-end isolated-verifier evaluation (`8` completed repositories, `191` uncapped candidates):**
   Combining the controlled `mina-sshd` validation (`63` candidates) with `7` completed fresh-enumeration
   cohort re-runs (`3` deployable applications [`69` candidates] + `5` standalone libraries [`122`
   candidates]; candidate caps were disabled [`--max-candidates 0`], and the `23.9` candidates/repo
   mean vs. `87.0` across all `20` cohort repos and `178.6` across `N = 104` reflects smallest-first
   queue scheduling halted while `203–633`-candidate repositories were still in P2):

| Metric (`N = 8` Completed Isolated-Verifier Repositories; `191` Candidates) | Result |
|---|---|
| **Candidates formally refuted (`P2` flow + `P4` adversarial challenge)** | **51.8%** (`99 / 191`: `31 / 69` `app` + `68 / 122` `library`) |
| **Omitted unresolved (`status = None` pre-fix non-dataflow transition)** | **3.7%** (`7 / 191`: `6 / 69` `app` + `1 / 122` `library`; see §3) |
| **Final P5 SARIF survivors (`confirmed / consumer_dependent + needs_human`)** | **44.5%** (`85 / 191`: `0` `confirmed` + `11` `consumer_dependent` + `74` `needs_human`), down from `174` unisolated (**-51.1%**) |
| **Median final alerts per repository (all classes, paired `N = 8`)** | **8.0** *(down from **16.0** unisolated; **-50.0%**)* |
| **Canonical True-CVE survival (`RESULTS.md` reconciliation)** | **100% of canonical hits preserved** (`6 / 6` hits recalled; `2 / 2` canonical misses scored `TP = 0`) |
| **Standalone `confirmed` tier (`3` `mode = "app"` plugin/starter repos, `69` candidates)** | **`0 / 69` standalone `confirmed`** (`0` TP, `0` FP — all `3` are Jenkins `.hpi` plugins or the `spring-cloud-gateway` starter JAR, where external host/Actuator exposure routed flow-confirmed hits to `needs_human`; see §3 & §5) |
| **Library `consumer_dependent` contract sub-tier (`5` `library` repos, `122` candidates)** | **`11 / 122` (`9.0%`)**: **`6` in-CWE (`5` True-CVE + `1` FP = `83.3%` precision / `16.7%` FDR)** + **`5` out-of-CWE** *(rolls into library `needs_human` bucket in `RESULTS.md`)* |
| **Pooled (`consumer_dependent + needs_human`) in-CWE alert-level precision / FDR** | **56.7% precision** (`17 / 30`) · **43.3% pooled FDR** (`13 / 30`) · **0.483 macro alert FDR** (`0.311` on `6` hit repos) |
| **Pooled (`consumer_dependent + needs_human`) strict single-TP deduplicated macro FDR / F1** | **0.586 AvgFDR · 0.490 AvgF1** across all `8` repos (**0.449 AvgFDR · 0.653 AvgF1** across the `6` hit repos) |

> **Scope note:** There is **no** complete `20 / 20` isolated-verifier aggregate because the isolated
> cohort re-run was halted after `7` re-enumerated repositories finished (`8` total including the
> controlled `mina-sshd` validation). Every isolated-verifier figure above is backed by stripped
> per-candidate verdicts in [`data/isolated-verifier-verdicts.csv`](data/isolated-verifier-verdicts.csv)
> (`191` rows). Provenance boundaries for the earlier `19`-project unisolated diagnostic pass are
> documented transparently in §6.

---

## 1. Cohort Design, Pipeline, and Scoring Definitions

### Stratified 20-project cohort
The cohort was stratified across compiled bytecode size (`34` to `46,752` methods; small, medium, and
large tertiles), repository deployment mode (`11` `app` + `9` `library`), all four CWE-Bench-Java
vulnerability families (`6` `CWE-22`, `3` `CWE-78`, `6` `CWE-79`, `5` `CWE-94`), and canonical
benchmark outcomes (`15` verified True-CVE hits + `5` verified misses in [`../RESULTS.md`](../RESULTS.md):
`2` `no_candidate_overlap`, `2` `collateral_other_bug`, and `1` `filtered_location_overlap`).

### End-to-end pipeline
1. **Stage 1 (`R1-v2 enumerate`, zero-seed, uncapped):** Autonomous trust-boundary census and
   hypothesis synthesis compiled into deterministic (`0-LLM` per candidate) bytecode-graph enumeration
   with candidate caps disabled (`--max-candidates 0 --per-class-max 0 --retire-p1`).
2. **Stages 2–5 (`P2 -> P5`, full-pool judging):** Every enumerated candidate (not merely oracle
   overlaps) is evaluated through **P2 whole-path dataflow**, **P3 guard/invariant verification**,
   **P4 adversarial refutation**, and **P5 SARIF report generation** under a `100`-tool-call episode
   budget.

### Scoring rules (aligned 100% with main `RESULTS.md`)
Because each CWE-Bench-Java entry labels **one** historical CVE in one target CWE family while the
engine scans across all vulnerability classes simultaneously, precision and FDR are evaluated within
each repository's **target CWE family** under the exact same ground-truth rules as the main benchmark:

- **True-CVE CWE-consistent matching (no collateral-bug credit):** A surviving alert counts as a true
  positive **only** if its vulnerability class maps to the repository's benchmark CWE **and** it
  implicates the actual CVE mechanism (including the two documented upstream CWE-Bench-Java oracle
  metadata corrections on `spring-security-oauth` `CVE-2018-1260` and `keycloak` `CVE-2014-3656`; see
  [`../METHODOLOGY.md`](../METHODOLOGY.md)). Collateral findings in other CWE classes that happen to
  touch the patched file (e.g., `missing-authorization` on `jenkinsci__docker-commons-plugin` or XML
  parser findings on `x-stream__xstream` when both benchmark CVEs are `CWE-78`) are **strictly
  excluded (`TP = 0`)**.
- **Two transparent FDR denominators (reported side by side):**
  Multiple synthesized R1 hypotheses can legitimately traverse distinct call paths into the same
  vulnerable class or method (e.g., `6` path-traversal specs reaching `RootedFileSystemProvider` /
  `SftpFileSystemProvider` in `mina-sshd`). To prevent denominator ambiguity, we report both:
  1. **Alert-level in-CWE FDR (`FP_alerts / In_CWE_Alerts`):** Fraction of target-CWE alerts that do
     *not* implicate the target CVE (`0.000` when `0` target-CWE alerts are emitted).
  2. **Strict deduplicated target-CVE FDR & F1 (`FP_alerts / (TP_event + FP_alerts)`):** Collapses all
     surviving True-CVE alerts in a repository into a single event (`TP_event ∈ {0, 1}`) while
     counting every non-oracle target-CWE alert individually as a false positive (`FP_alerts`), with
     `Precision = TP_event / (TP_event + FP_alerts)`, `Recall = TP_event`, and `F1 = 2PR / (P + R)`
     (by standard zero-discovery convention, when `TP_event = 0` and `FP_alerts = 0`, `FDR = 0.000`
     and `F1 = 0.000`).
- **Verdict-tier separation & reconciliation with main `RESULTS.md`:**
  In raw P5 SARIF output (`findings/*.json` and `report/findings.sarif`), surviving findings carry one
  of three statuses:
  1. **`confirmed` (`app` mode only):** Standalone application exploitability established without
     external caller assumptions.
  2. **`consumer_dependent` (`library` mode sub-tier):** Intra-library reachability proven up to a
     documented public-API contract (`api_entry`), conditional on a downstream application passing
     untrusted input across that boundary.
  3. **`needs_human` (`app` and `library`):** Unresolved analyst review queue (e.g., tool-budget cap
     or missing caller wiring).
  *Bridge to main benchmark (`RESULTS.md` / `APPENDIX.md` §3A):* Because standalone library JARs have
  no attached server inside the repository, the main `N = 104` benchmark conservatively rolls **both**
  library sub-tiers (`consumer_dependent` and `needs_human`) into the library caller-context review
  bucket (`needs_human`, `30 / 30` verified library hits). In this companion study, we expose P5's
  `consumer_dependent` sub-tier separately from `needs_human` (column `p5_asserted_alerts` in the CSVs)
  so technical reviewers can inspect intra-library contract precision directly alongside the full
  `99 + 7 + 11 + 74 = 191` candidate accounting.

---

## 2. Controlled Same-Candidate Validation (`apache__mina-sshd`, `N = 63`)

In the unisolated diagnostic run, the verification subagent had access to general filesystem search
tools and a working directory from which sibling benchmark checkouts were visible. Telemetry inspection
showed why `14` of `19` repositories abstained on `>= 50%` of candidates: during single-project
episodes, **60% – 65% of symbol queries targeted classes from unrelated cohort repositories** (e.g.,
an `xstream` episode querying `com.cronutils.*`, `org.owasp.dependencycheck.*`, or
`org.xwiki.rendering.*`). Because Decypher's bytecode graph is strictly per-project, every cross-repo
query safely returned `SYMBOL_NOT_FOUND` (no cross-project code ever contaminated a verdict), but the
wasted queries exhausted the `100`-call episode cap and forced mass `needs_human` abstentions.

To isolate the effect of **workspace and tool-surface confinement** with zero Stage-1 enumeration
variance, we re-judged the **exact same `63` enumerated candidates** on `apache__mina-sshd`
(`CVE-2023-35887`, `17,581` methods, `CWE-22`) inside an empty working directory with general
filesystem/shell tools disabled — restricting the verifier exclusively to the target project's
Decypher graph/source MCP interface and an explicit single-repository scope contract
([`data/mina-controlled-ablation.csv`](data/mina-controlled-ablation.csv)):

| Metric (`apache__mina-sshd` `CVE-2023-35887`, Identical `63` Candidates) | Unisolated Harness | Isolated Harness | Change |
|---|---:|---:|---|
| **Verification episodes submitting a structured verdict** | `1` | **`97`** | Budget timeouts converted to completed verdicts |
| **Formally refuted candidates (`P2` flow + `P4` challenge)** | `0` (`0.0%`) | **`43` (`68.3%`)** | `16` refuted in P2 flow + `27` in P4 challenge |
| **P5 `consumer_dependent` contract findings** | `0` | **`8`** | `5` in `CWE-22` (`4` True-CVE + `1` FP) + `3` out-of-CWE (`2` DoS + `1` SSRF) |
| **P5 `needs_human` review queue** | `62` | **`12`** | **`-80.6%`** (`16` pre-P5 contract promotion in `case.json`) |
| **Total P5 SARIF alerts (all classes)** | `62` | **`20`** | **`-67.7%` total alert volume** |
| **Surviving `CWE-22` alerts (`True-CVE : FP`)** | `27` (`25 : 2`) | **`8` (`6 : 2`)** | **`75.0%` (`6 / 8`)** of `CWE-22` alerts hit `CVE-2023-35887` |
| **Out-of-scope symbol-lookup waste** | `65.0%` | **`45.0%`** | **`-20.0 pts`** wasted tool calls |
| **Exact-method `CVE-2023-35887` recall** | Recalled | **Recalled** | `4` `consumer_dependent` + `2` `needs_human` True-CVE hits |

---

## 3. End-to-End Isolated-Verifier Results (`N = 8` Completed Repositories)

Following the `mina-sshd` validation, a fresh isolated-verifier cohort run was launched (`auto-JDK`
build + fresh `R1-v2` enumeration + full `P2 -> P5` judging) and stopped after **`7` repositories**
completed all five stages (`3` larger repositories — `DependencyCheck`, `xstream`, and
`spring-security-oauth` — were mid-P2 at stop time; see note below). Together with `mina-sshd`, **`8`
repositories (`191` total candidates)** completed full isolated `P2 -> P5` verification.

Complete per-project figures ([`data/isolated-verifier-8repos.csv`](data/isolated-verifier-8repos.csv),
backed case-by-case by [`data/isolated-verifier-verdicts.csv`](data/isolated-verifier-verdicts.csv)):

| Project (`CVE` · `CWE` · Mode) | `RESULTS.md` Ground Truth | Enum | Refuted | P5 Alerts (`Conf/CD` + `NH`) | Uniso Alerts | In-CWE (`TP` : `FP`) | Alert FDR | Dedup FDR / F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `OWASP__json-sanitizer` (`CVE-2020-13973` · `CWE-79` · lib) | `verified_method` | 12 | 7 | **5** (`1` + `4`) | 4 | **5** (`4` : `1`) | `0.200` | `0.500` / `0.667` |
| `apache__mina-sshd` (`CVE-2023-35887` · `CWE-22` · lib)\* | `verified_method` | 63 | 43 | **20** (`8` + `12`) | 62 | **8** (`6` : `2`) | `0.250` | `0.667` / `0.500` |
| `apache__sling-xss` (`CVE-2016-5394` · `CWE-79` · lib) | `verified_method` | 12 | 6 | **6** (`0` + `6`) | 15 | **3** (`3` : `0`) | `0.000` | `0.000` / `1.000` |
| `jenkinsci__docker-commons` (`CVE-2022-20617` · `CWE-78` · app) | `collateral_other_bug` (miss) | 20 | 11 (+1†) | **8** (`0` + `8`) | 19 | **1** (`0` : `1`) | `1.000` | `1.000` / `0.000` |
| `jenkinsci__perfecto-plugin` (`CVE-2020-2261` · `CWE-78` · app) | `verified_method` | 12 | 2 (+2†) | **8** (`0` + `8`) | 6 | **1** (`1` : `0`) | `0.000` | `0.000` / `1.000` |
| `jmrozanec__cron-utils` (`CVE-2021-41269` · `CWE-94` · lib) | `verified_method` | 23 | 7 (+1†) | **15** (`1` + `14`) | 17 | **8** (`2` : `6`) | `0.750` | `0.857` / `0.250` |
| `spring-cloud-gateway` (`CVE-2022-22947` · `CWE-94` · app) | `verified_method` | 37 | 18 (+3†) | **16** (`0` + `16`) | 38 | **3** (`1` : `2`) | `0.667` | `0.667` / `0.500` |
| `whitesource__curekit` (`CVE-2022-23082` · `CWE-22` · lib) | `filtered_location_overlap` (miss) | 12 | 5 | **7** (`1` + `6`) | 13 | **1** (`0` : `1`) | `1.000` | `1.000` / `0.000` |
| **Total / Macro Summary (`N = 8`)** | **`6` hits / `2` misses** | **191** | **99** (+7†) | **85** (`11` + `74`) | **174** | **30** (`17` : `13`) | **0.483** | **0.586 / 0.490** |

*\*`mina-sshd` ran under controlled same-candidate isolation (`§2`); the other `7` repositories ran fresh `R1-v2` enumeration + isolated `P2 -> P5` (`7`-repo total alerts `112 -> 65`, median `15 -> 8`).*  
*†`7` non-dataflow invariant/authz candidates (`1` `docker-commons`, `2` `perfecto-plugin`, `1` `cron-utils`, `3` `spring-cloud-gateway`) exited P2/P3 with `status = None` prior to a status-transition fix (§5) and were omitted by P5.*

### Key takeaways from the isolated-verifier runs
- **100% ground-truth agreement (`8 / 8`) with `RESULTS.md`:** Every canonical True-CVE hit (`6 / 6`)
  survived `P2 -> P5`, and both canonical misses (`docker-commons-plugin` collateral authz bug;
  `curekit`, where P4 rightly refuted both raw location-overlapping `File` candidates `c0002` and
  `c0007` as non-exploitable) scored `TP = 0`.
- **Complete `191`-candidate accounting across `app` (`69`) and `library` (`122`) modes:**
  - **`3` `mode = "app"` repositories (`69` candidates):** `31` refuted (`44.9%`), `6` omitted
    `status = None` (`8.7%`), **`0` standalone `confirmed` (`0` TP, `0` FP)**, and `32` `needs_human`
    (`46.4%`, holding `2` in-CWE True-CVE hits [`perfecto-plugin` `c0010`, `spring-cloud-gateway`
    `c0023`], `3` in-CWE FPs, and `27` out-of-CWE leads). Because the smallest-first queue finished
    two embeddable Jenkins `.hpi` plugins (`perfecto-plugin`, `docker-commons-plugin`) and the
    `spring-cloud-gateway` starter JAR—auto-labeled `mode = "app"` due to `@PostMapping` /
    `@DataBoundConstructor` annotations (`api_entry = null`) rather than standalone servers—neither
    True-CVE hit a P2 budget cap (both proved `wholepath = flows` at `0.85`–`0.90` confidence). The
    `32` `needs_human` verdicts split into: (a) `4` flow-confirmed cases with zero `unknown` P3
    preconditions (including `spring-cloud-gateway` `c0023` `CVE-2022-22947`, `5 / 6` P4 checks
    `resolved_in_favour`) demoted from `conditional` to `needs_human` when P4 re-flagged Actuator or
    caller exposure as `entry-not-attacker-facing = unresolved` (`keep_unknown_contract_findings`
    previously applied only when `mode = "library"`), (b) `12` flow-confirmed plugin/framework cases
    (including `perfecto-plugin` `c0010` `CVE-2020-2261`) with external host OS or Jenkins controller
    ACL preconditions marked `unknown`, and (c) `16` pre-fix P2 unsubmitted (`13`) or `unclear` (`3`)
    episodes.
  - **`5` `library` repositories (`122` candidates):** `68` refuted (`55.7%`), `1` omitted
    `status = None` (`0.8%`), **`11` `consumer_dependent` (`9.0%`: `6` in-target-CWE [`4` True-CVE +
    `1` FP on `mina-sshd`; `1` True-CVE + `0` FP on `json-sanitizer` -> `5 / 6 = 83.3%` precision] +
    `5` out-of-target-CWE [`3` DoS, `1` SSRF, `1` unsafe-deserialization])**, and `42` `needs_human`
    (`34.4%`: `10` in-CWE True-CVE + `9` in-CWE FP + `23` out-of-CWE).
- **Queue-order candidate density (`23.9` vs. `178.6` corpus-wide):** No candidate cap was active
  (`--max-candidates 0`). The `8` completed repositories average `23.9` candidates/repo (`191 / 8`)
  because the cohort driver scheduled repositories smallest-first (`34` to `2,210` methods across the
  `7` re-runs, plus `mina-sshd` at `63` candidates) and stopped while larger repositories
  (`DependencyCheck` `633` candidates, `xstream` `203`, `cxf` `155`; `87.0` avg across all `20`
  cohort projects) were still in P2 or queued.
- **Alert volume drops `51.1%` (`174 -> 85`), while remaining `needs_human` items reflect library
  boundaries and sibling hypotheses:** Five of the eight repositories are standalone libraries whose
  public entry points require downstream caller context (`needs_human` / `consumer_dependent`), and
  in-CWE false positives cluster on sibling parser helpers (e.g., `6` `FieldParser` expression helpers
  in `cron-utils` alongside the `2` vulnerable message-interpolation hits).
- **In-flight large repositories showed the same abstention drop at stop time:** On disk when the
  batch was halted, P2 `flow` abstentions stood at **`5.5%` (`20 / 364` completed P2 cases, `204`
  already refuted)** on `DependencyCheck`, **`16.9%` (`25 / 148`, down from `70.7%` unisolated)** on
  `xstream`, and **`22.6%` (`12 / 53`)** on `spring-security-oauth`.
- **Stage-1 re-enumeration variance on small repos:** Because the `7` cohort re-runs executed fresh
  `R1-v2` synthesis rather than reusing Stage-1 outputs, small repositories show minor candidate-set
  shifts (`json-sanitizer` enumerated `12` candidates vs. `7` earlier, adding `1` non-oracle `EvalMinifier`
  `needs_human` case alongside `4` `JsonSanitizer` True-CVE hits; `perfecto-plugin` went `6 -> 8`
  all-class alerts while holding `1 : 0` in `CWE-78`).

---

## 4. Diagnostic Unisolated Baseline (`19` Completed of `20` Repositories)

For full auditability, [`data/unisolated-diagnostic-cohort20.csv`](data/unisolated-diagnostic-cohort20.csv)
records the initial **unisolated-harness diagnostic pass** across all `20` cohort projects (`19`
completed; `asf__cxf` [`46,752` methods, `155` candidates] stalled in P4 with `144 / 155` already in
`needs_human` due to the same cross-project lookup exhaustion).

| Diagnostic Metric (Unisolated Verifier Harness — Artifact Baseline) | Value |
|---|---|
| **Completed repositories** | **19 / 20** (`1,585` candidates; `asf__cxf` stalled in P4) |
| **Candidate outcomes across `1,585` candidates** | `683` refuted (`43.1%`) · `86` omitted `status=None` (`5.4%`) · **`816` survivors (`51.5%`)** |
| **Verdict-tier split of `816` survivors** | **`62` asserted (`7.6%`)** vs. **`754` `needs_human` abstentions (`92.4%`; `12.2 : 1` ratio)** |
| **Surviving alert volume per repository** | **Median `29` all-class** (mean `42.9`) · **Median `3` target-CWE** (`203` total target-CWE alerts) |
| **Audited True-CVE survival (`19` completed repos)** | **12 / 19 (63.2%)** *(see reconciliation below)* |
| **Audited strict deduplicated macro FDR / F1 (`18` exact repos; `19`-repo bound)** | **0.644 AvgFDR · 0.346 AvgF1** *(19-repo interval incl. `shiro`: **`[0.610, 0.645]` FDR · `[0.354, 0.380]` F1**)* |

*Note: `56` of the `62` asserted alerts across the entire `19`-repo pass came from a single `578`-candidate outlier (`jeremylong__DependencyCheck`), leaving just `6` asserted alerts vs. `642` `needs_human` abstentions (`107 : 1`) across the other `18` repositories.*

### Reconciling all 20 cohort outcomes with canonical `RESULTS.md`
Of the `20` cohort projects, `RESULTS.md` (`N = 104`) records **`15` verified hits** and **`5` misses**:
- **`5` canonical misses (`struts`, `xwiki-37908`, `docker-commons-plugin`, `xstream`, `curekit`):**
  All `5` score **`TP = 0`** here under strict CWE-consistent True-CVE rules (`docker-commons-plugin`
  and `xstream` had collateral non-`CWE-78` findings on patched files that are excluded from `CWE-78`
  `TP`; `curekit`'s location overlap was refuted in P4).
- **`12` recalled hits in the unisolated pass (including the `2` documented upstream oracle fixes):**
  `10` matched the upstream CWE-Bench-Java manifest directly, and `2` hit the true CVE methods omitted
  by upstream metadata — **`spring-security-oauth` `CVE-2018-1260`** (`c0031–c0033` hitting
  `SpelView` / `WhitelabelApprovalEndpoint`; `3 / 3` `CWE-94` alerts are True-CVE hits, `FDR = 0.000`)
  and **`keycloak` `CVE-2014-3656`** (`c0034` hitting `RealmsResource#getLoginStatusIframe`; `1 / 1`
  `CWE-79` alert is a True-CVE hit, `FDR = 0.000`). *(Under raw unedited manifest scoring without
  those two upstream oracle fixes, `18`-repo macro deduplicated FDR / F1 is `0.755` / `0.235`.)*
- **`3` canonical hits not credited in the unisolated cohort pass:**
  1. `asf__cxf` (`CVE-2016-6812`): stalled in P4 under the unisolated harness before P5 report output.
  2. `wildfly` (`CVE-2018-1047`): fresh stochastic Stage-1 re-enumeration in this cohort pass emitted
     `75` candidates without the lower-ranked `c0081` hit captured in the canonical `N = 104` run.
  3. `xwiki-rendering` (`CVE-2023-32070`): Stage 1 **did** recall the target file (`c0033`, `c0034`),
     and neither candidate was refuted, but both exited P2/P3 with `status = None` on structural
     `r1.*` specs and were omitted by P5 prior to the status-transition fix below.

---

## 5. Toolchain Auto-JDK Recovery & Follow-On Verifier Upgrades

1. **Per-project JDK auto-detection (build robustness):** Four JDK-8-era cohort projects
   (`sling-xss`, `xstream`, `mina-sshd`, `cxf`) initially failed bytecode indexing when pinned to
   JDK 11 due to removed JAXB/scripting plugins (`maven-scr-plugin`, `cxf-xjc`). Allowing the build
   harness to auto-detect each repository's target bytecode level (`JDK 8` auto-selection) recovered
   clean full-module compilation across all four (`183 / 183` source sets on `cxf`) without detector
   changes.
2. **Verifier engineering follow-ups:** Although workspace isolation eliminated cross-project lookup
   wandering, **45% speculative symbol-lookup waste** and **`7 / 191` `status = None` omissions**
   remained in this study's snapshot, keeping `needs_human` routing at `38.7%` (`74 / 191`). Those
   exact failure modes directly motivated five subsequent `P2 -> P5` engine improvements: (i) soft
   closing-turn synthesis when an episode reaches its tool-call cap so P2/P3 emit grounded verdicts
   instead of raw budget timeouts, (ii) `r1.*` public-API `api_entry` contract wiring for standalone
   libraries, (iii) constructor-sink feasibility gating, (iv) preserving flow-confirmed verdicts
   when P4 challenge exhausts budget without constructing a concrete refutation, and (v) normalizing
   `app`-mode `consumer_dependent` deployment gates to `requires_nondefault_config` (`conditional`)
   while preventing redundant P4 `entry-not-attacker-facing` / `precondition-false` `unresolved`
   checks from demoting clean P3 `conditional` verdicts on framework starters/plugins (which resolves
   `spring-cloud-gateway` `c0023` cleanly to `conditional` with `0` false-positive promotions across
   all `69` `app` candidates).

---

## 6. Data Provenance, Limitations, and File Guide

### Provenance transparency
- **Complete case-level proof for all `8` isolated-verifier runs (`191` candidates):** Every number in
  §2 and §3 is reproducible directly from [`data/isolated-verifier-verdicts.csv`](data/isolated-verifier-verdicts.csv)
  (`slug`, `case_id`, `sink_class`, `mapped_cwe`, `verdict_tier`, `matches_true_cve`) and
  [`data/isolated-verifier-8repos.csv`](data/isolated-verifier-8repos.csv). Internal synthesis prompts
  and LLM reasoning traces are omitted.
- **Summary-level provenance for the `19`-repo unisolated diagnostic pass:** When the shared cohort
  working directory was reset to launch the isolated re-run, raw per-case directories from the initial
  unisolated pass were overwritten. Fourteen of the `19` completed unisolated repositories retain
  complete per-alert state snapshots (`provenance_source = state_snapshot`), while `5` (`Graylog2`,
  `mina-sshd`, `shiro`, `sling-xss`, `xstream`) survive from run-completion summary records
  (`provenance_source = run_summary`). On `apache__shiro`, the summary log recorded `29` total alerts,
  `3` `CWE-22` alerts, and `oracle_survived = true` without recording whether `0`, `1`, or `2` of the
  other two `CWE-22` alerts were false positives; we therefore report its exact mathematical interval
  (`FDR ∈ [0.000, 0.667]`, `F1 ∈ [0.500, 1.000]`) rather than guessing a point value.

### Limitations to keep in mind
- **Partial isolated re-run (`8` completed repos, not `20 / 20`):** The directional effect of
  isolation (alert volume cut in half, refutations restored, True-CVE recall preserved) is validated
  both under controlled same-candidate conditions (`mina-sshd`) and across `7` re-runs, but a full
  `20`-project isolated macro average requires completing the large multi-hundred-candidate outliers
  (`DependencyCheck`, `xstream`, `cxf`).
- **Single-CVE benchmark oracle is a conservative upper bound on FDR:** CWE-Bench-Java labels only one
  historical CVE per tag; genuine latent vulnerabilities in the same CWE elsewhere in the repository
  are conservatively penalized as false positives unless separately adjudicated.

### Published data files (`data/`)

| File | Rows | Description |
|---|---:|---|
| [`data/mina-controlled-ablation.csv`](data/mina-controlled-ablation.csv) | 9 | Controlled same-candidate (`N = 63`) unisolated vs. isolated verifier ablation on `apache__mina-sshd` (`CVE-2023-35887`) |
| [`data/isolated-verifier-8repos.csv`](data/isolated-verifier-8repos.csv) | 8 | Per-repository `P2 -> P5` counts, verdict tiers, True-CVE recall, alert-level FDR, and strict deduplicated FDR/F1 |
| [`data/isolated-verifier-verdicts.csv`](data/isolated-verifier-verdicts.csv) | 191 | Stripped per-candidate `P5` verdict ledger across all `8` completed isolated-verifier repositories |
| [`data/unisolated-diagnostic-cohort20.csv`](data/unisolated-diagnostic-cohort20.csv) | 20 | Full `20`-project diagnostic ledger from the initial unisolated harness pass, reconciled with `RESULTS.md` and tagged by provenance source |

_Engine: Decypher R1-v2 (zero-seed autonomous) · Stages: R1-v2 enumerate -> P2 flow -> P3 conditions -> P4 challenge -> P5 report (uncapped, full-pool judging)._

