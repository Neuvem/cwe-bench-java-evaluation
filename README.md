# Decypher R1-v2 on CWE-Bench-Java — Benchmark Evaluation

Reproducible benchmark evaluation for **Decypher R1-v2**, a zero-seed autonomous neuro-symbolic
vulnerability-detection engine, measured on the public **CWE-Bench-Java** corpus of real-world
Java CVEs.

## Headline verified results

On the **104 scorable projects** (`60` deployable applications + `44` standalone libraries; uncapped
candidate evaluation, production-code oracle with two verified upstream metadata corrections, and
oracle-candidate forensic verification):

| Metric | Verified Result |
|---|---|
| **Verified file-level recall (`confirmed / conditional + needs_human`)** | **63.5%** (66 / 104) |
| **Verified exact-method recall (`confirmed / conditional + needs_human`)** | **56.7%** (59 / 104) |
| ↳ *Deployable applications (`60` projects, `confirmed / conditional` tier)* | **60.0%** file (36 / 60) · **51.7%** method (31 / 60) |
| ↳ *Standalone libraries (`44` projects, `needs_human` caller-context tier)* | **68.2%** file (30 / 44) · **63.6%** method (28 / 44) |
| **Projected `confirmed / conditional` FPR (applications)** | **5% – 8%** *(projected estimate; see note)* |
| **Projected `needs_human` analyst-review routing (applications)** | **4% – 28%** *(libraries route public-API hits to `needs_human`)* |

- **Verified True-CVE recall (`66 / 104` file, `59 / 104` exact-method):** a project counts as a hit
  **only** when a candidate implicates the official fixed production code (**file-level** = fixed
  `.java` file; **exact-method** = exact fixed method), matches the actual CVE vulnerability class
  and mechanism, and survives verification checks. Collateral bugs found in the same file (`10`) and
  refuted/wrong-mechanism overlaps (`7`) are conservatively excluded and counted as misses (`38`
  total misses).
- **Consistent operating-point split (`confirmed / conditional` vs. `needs_human`):** deployable
  applications (`60` projects) have concrete entry surfaces and resolve to **`confirmed /
  conditional`** (`36 / 60 = 60.0%` file, `31 / 60 = 51.7%` method; `34.6%` / `29.8%` of all `104`
  projects). Standalone reusable libraries (`44` projects) have no attached server or caller
  wiring inside the repo, so surviving public-API findings route by design to **`needs_human`** for
  consumer-context sign-off (`30 / 44 = 68.2%` file, `28 / 44 = 63.6%` method; `28.8%` / `26.9%` of
  all `104` projects).
- **FPR and `needs_human` provenance (projected vs. measured on disk):** full-pool `P2 -> P5` LLM
  judging was **not** executed across all `18,576` background Stage-1 leads in CWE-Bench-Java
  (`results/raw/<slug>/verified_verdicts.jsonl` ships audited verdicts for oracle-relevant
  candidates). The **5% – 8%** `confirmed / conditional` FPR and **4% – 28%** application
  `needs_human` routing range are **projected estimates** anchored to executed full-pool `P2 -> P5`
  runs (`44 / 1,192 = 3.7%` `confirmed / conditional` FPR and `44 / 1,193 = 3.7%` `needs_human`
  across `1,193` full-application dataflow episodes; `30 / 59 = 50.8%` refuted and `25 / 59 = 42.4%`
  `needs_human` on an uncalibrated `59`-candidate R1-v2 framework hunt — full integer breakdown in
  [`APPENDIX.md`](APPENDIX.md)). In addition, [`p2p5-fdr-study/`](p2p5-fdr-study/README.md) reports
  end-to-end uncapped `P2 -> P5` judging on `8` smaller-first CWE-Bench-Java repositories (`191`
  candidates: `99 / 191 = 51.8%` refuted, `7 / 191 = 3.7%` omitted unresolved, `11 / 191 = 5.8%`
  library `consumer_dependent` [`5` True-CVE + `1` FP in target CWEs + `5` out-of-CWE], `0 / 69`
  standalone `confirmed` on the `3` `mode = "app"` repos [two embeddable Jenkins `.hpi` plugins +
  the `spring-cloud-gateway` starter JAR, where external host/Actuator exposure routed flow-confirmed
  hits to `needs_human`], and `74 / 191 = 38.7%` `needs_human`,
  cutting median alerts/repo in half from `16.0 -> 8.0` under workspace isolation).

### Controlled head-to-head vs. prior static-pack engine (`N = 88`)

On the **88 matched projects** evaluated by both engines under the identical verified protocol
(see [`COMPARISON.md`](COMPARISON.md)):

| Metric (`N = 88` matched set) | Decypher R1-v2 | Prior static-pack engine | Advantage |
|---|---|---|---|
| **Verified file-level recall** | **62.5%** (55 / 88) | 45.5% (40 / 88) | **+17.0 pts** |
| **Verified exact-method recall** | **56.8%** (50 / 88) | 42.0% (37 / 88) | **+14.8 pts** |
| **Avg. candidates per project** | **185.1** | 530.9 | **2.9x fewer candidates** |

## Scope and denominator accounting

- **Benchmark denominator = scorable projects (`N = 104` of `120`):** projects that built and
  produced an enumeration output against a *production-code* fix oracle, following standard practice
  for recall evaluation on this corpus.
- **Excluded and itemized** in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md): **9** non-scorable projects
  (upstream oracle lists only test files or no fix files), **5** build/toolchain failures prior to
  analysis, and **2** deferred extreme-scale monorepos.
- **Conservative sensitivity check (`N = 109`):** if the 5 build/toolchain failures are instead
  counted in the denominator as misses, verified recall is **60.6% file-level (66 / 109)** and
  **54.1% exact-method (59 / 109)**.
- **All-production-oracle sensitivity check (`N = 111`):** if **both** the 5 build/toolchain
  failures **and** the 2 deferred monorepos are counted as misses (covering every project in
  CWE-Bench-Java with a production-code fix oracle), verified recall is **59.5% file-level
  (66 / 111)** and **53.2% exact-method (59 / 111)**.

## Honest caveats (please read before citing)

1. **One benchmark, one language.** These figures cover Java projects in CWE-Bench-Java only; no
   cross-language generalization claim is made from this dataset alone.
2. **Build robustness on massive monorepos remains an active engineering gap.** Extreme-scale
   repositories (`nifi`, `flink`, `aws-sdk-java`, `hapifhir`) can fail or degrade during bytecode
   extraction or exceed standard exploration budgets — documented openly in
   [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md).
3. **Clean separation of final vs. intermediate pipeline metrics.** Main documents report only final
   verified numbers. Intermediate pipeline stages (raw Stage-1 candidate sweeps, capped vs. uncapped
   pools, analyst triage queues, and test-harness fixes) are documented in plain English in
   [`APPENDIX.md`](APPENDIX.md) so technical auditors can reconcile every raw file in `results/raw/`.

## Repository layout

| Path | Contents |
|---|---|
| [`METHODOLOGY.md`](METHODOLOGY.md) | Engine architecture, multi-stage verification protocol, oracle audit, and reproduction steps |
| [`RESULTS.md`](RESULTS.md) | Complete 104-project verified results table (`case ID`, `class`, `best rank`, and miss dispositions) |
| [`COMPARISON.md`](COMPARISON.md) | Controlled 88-project verified comparison vs. our prior static-pack engine |
| [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | Excluded projects, monorepo build-robustness gaps, and root-cause breakdown of the 38 misses |
| [`APPENDIX.md`](APPENDIX.md) | Plain-English due-diligence guide to intermediate pipeline numbers, Stage-1 reconciliation, empirical FPR/`needs_human` fractions, and harness fixes |
| [`p2p5-fdr-study/`](p2p5-fdr-study/README.md) | Companion end-to-end `P2 -> P5` verification cohort study (CWE-filtered FDR, F1, verdict-tier split, alert volume, and workspace-isolation ablation) |
| `results/summary.json` | Machine-readable summary of verified recall (split by verdict tier), FPR provenance, sensitivity checks, and baseline comparison |
| `results/per-project.csv` | One row per scorable project (`slug`, `cve`, `cwe`, `project_mode`, `result`, `verdict_tier`, `best_rank`, `matched_case_id`, `vuln_class`, `outcome_category`, `note`) |
| `results/raw/<slug>/` | Raw Stage-1 detector artifacts (`candidates.jsonl`, `candidates.dropped.jsonl`, `recall.json`, `enumerate_summary.json`, `index_status.json`) plus stripped `verified_verdicts.jsonl` |

> `results/raw/` preserves the underlying candidate outputs so every row in `RESULTS.md` and
> `results/per-project.csv` can be audited directly by `case_id` and rank. Internal synthesis
> prompts and LLM reasoning traces are omitted (proprietary). Local paths and contact metadata have
> been sanitized.

## About the engine

Decypher R1-v2 is **zero-seed and pack-free**: instead of relying on hand-written sink/source
signature packs or historical CVE templates, the engine autonomously maps each repository's *own*
trust boundaries, security invariants, and sensitive operations, compiles them into a
**deterministic, 0-LLM bytecode graph enumeration**, and filters candidates through **multi-stage
verification**. See [`METHODOLOGY.md`](METHODOLOGY.md).

_Engine: Decypher R1-v2 · Benchmark: CWE-Bench-Java · Protocol: cap-off + path, oracle-verified, multi-stage verified._
