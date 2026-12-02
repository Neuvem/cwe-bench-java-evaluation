# Appendix: Plain-English Guide to Pipeline Stages & Intermediate Metrics

Main benchmark documents ([`README.md`](README.md), [`RESULTS.md`](RESULTS.md),
[`COMPARISON.md`](COMPARISON.md)) report **final verified results only** so headlines reflect what a
security team actually receives after verification. Because this repository also publishes the raw
Stage-1 detector artifacts under `results/raw/<project>/` for independent technical due diligence,
this appendix explains every intermediate metric in plain English and shows the exact arithmetic
connecting raw files to the final headline numbers.

---

## 1. Plain-English Overview: How Multi-Stage Detection Works

Think of modern automated vulnerability discovery like **airport security screening followed by
secondary inspection** (or a **medical screening scan followed by a lab biopsy**):

1. **Stage 1 — Autonomous Radar Sweep (`enumerate` -> `candidates.jsonl`):**
   - The engine scans the entire compiled codebase, maps where external inputs enter and where
     sensitive operations occur, and generates **candidate leads** (`178.6` leads per project on
     average across the 104 projects).
   - At this early stage, the goal is **high coverage**: avoid missing subtle bugs, even if many
     initial leads turn out to be harmless once surrounding code is inspected closely.
2. **Stages 2 to 5 — Forensic Verification (`P2 -> P5`):**
   - Each candidate lead is put through a multi-step investigation:
     - *Does untrusted data actually travel from the entry point to the sensitive operation without
       being sanitized along the way?*
     - *Is there a security guard, permission check, or hardcoded safe setting protecting the call?*
     - *Can an adversarial critic disprove the exploit hypothesis using the rest of the codebase?*
   - Over **90%** of harmless classic dataflow leads are automatically cleared here (`92.5%` across
     `1,193` full-application dataflow episodes; on mixed R1-v2 invariant/library pools prior to
     caller-context tuning, `~51%–52%` are formally refuted while `~39%–42%` route to a
     `needs_human` analyst-review queue — see Section 3B).

**Why intermediate Stage-1 numbers do not belong in main headlines:**
If a Stage-1 lead merely touches the same file that a developer later patched — either by coincidence
on a safe code path, or because it spotted a *different* minor bug in that same file — counting that
raw touch as "finding the CVE" would inflate performance. Our main data counts **only** hits that
match the real CVE mechanism and survive verification.

---

## 2. Reconciling Raw Stage-1 `recall.json` Files to Verified Recall

Each folder in `results/raw/<project>/` includes a `recall.json` file generated immediately after
Stage 1 (`recall_score.py`), before checking CVE-mechanism match or multi-stage verification. Under
uncapped path-aware Stage-1 location matching across all 104 projects, raw location overlaps total
**81 file overlaps (77.9%)** and **71 method overlaps (68.3%)**.

Here is the exact project-by-project bridge from those raw Stage-1 location counts to our final
**Verified True-CVE Recall (`66 / 104 = 63.5%` file-level; `59 / 104 = 56.7%` exact-method)**:

| Step | File-Level Count | Exact-Method Count | Plain-English Explanation |
|---|---:|---:|---|
| **Raw Stage-1 location overlaps (`cap-off + path`)** | **81 / 104** (77.9%) | **71 / 104** (68.3%) | Any Stage-1 lead whose path touched the patched file or method, before checking whether it found the actual CVE. |
| **Less: Collateral bugs in the same file/method** | **-10** | **-8** | The engine found a *different* security issue in the same file/method (e.g., an open redirect or zip-bomb DoS instead of the target XSS or Zip-Slip). Useful in real life, but conservatively counted as a **miss** for recalling the benchmark CVE. |
| **Less: Filtered / refuted / wrong-mechanism overlaps** | **-7** | **-5** | A Stage-1 lead touched the patched file/method, but verification proved that specific lead was safe or wrong-mechanism (e.g., a Groovy `sandbox` flag hardcoded to `true`, a `new File(...)` inside a read-only boolean check, or `asf__tapestry-5` `c0051` flagging generic `URL.openStream` SSRF rather than backslash asset traversal). Counted as a **miss**. |
| **Reclassified from exact-method to file-only** | **0** | **-1** | On `apache__dolphinscheduler_CVE-2022-34662_2.0.9`, the raw method-level lead (`c0142`) stitched two separate requests through a shared data object, whereas `c0014` in the same service file is a clean, verified file-level hit. |
| **Plus: Upstream benchmark answer-key fixes** | **+2** | **+2** | Two projects (`spring-security-oauth` `CVE-2018-1260` and `keycloak` `CVE-2014-3656`) had incomplete or backport-mismatched method lists in CWE-Bench-Java's metadata. Checking the official CVE advisories and git tags confirmed Decypher R1-v2 hit the exact vulnerable methods (`c0094` and `c0061`). |
| **Final Verified True-CVE Recall (Main Headline)** | **66 / 104 (63.5%)** | **59 / 104 (56.7%)** | **Verified hits reported in `README.md`, `RESULTS.md`, `results/summary.json`, and `results/per-project.csv`.** |

*(Note: File-only hits reconcile as `10` raw file-only `- 2` collateral `- 2` filtered `+ 1`
reclassified from method `= 7` verified file-only hits; `59 + 7 = 66`.)*

Every single row in `results/per-project.csv` carries an `outcome_category` column
(`verified_method`, `verified_file`, `collateral_other_bug`, `filtered_location_overlap`, or
`no_candidate_overlap`) and `results/raw/<project>/verified_verdicts.jsonl` records the stripped
per-candidate verdict (`case_id`, `class`, `verdict`) so this table can be reproduced with a
one-line script.

---

## 3. False Positive Rate Provenance, Verdict Tiers (`confirmed` vs. `needs_human`), and Candidate Caps

During technical due diligence, three operational questions routinely come up around false-positive
provenance, `needs_human` operating-point consistency, and candidate caps. Here is the exact
accounting in plain English:

### A. Operating-Point Alignment: Splitting the `66` Recalled Hits by Verdict Tier
In plain English, `CWE-Bench-Java` mixes two fundamentally different kinds of Java repositories:
1. **Deployable applications and services (`60` of `104` projects, `mode = "app"`):** web servers,
   admin consoles, and plugins with concrete HTTP/RPC entry points inside the repository. Surviving
   findings resolve to **`confirmed_or_conditional`** alerts.
2. **Standalone reusable libraries (`44` of `104` projects, `mode = "library"`):** utility JARs
   (such as HTML sanitizers, archive helpers, or parsers) with **no web server attached**. Because
   whether untrusted input reaches a public library method depends on *how a downstream application
   calls it*, Decypher routes verified library findings to **`needs_human`** (analyst consumer-boundary
   sign-off) rather than claiming standalone remote exploitability.

To ensure recall and triage burden are never measured at mismatched thresholds, here are both
operating points side by side:

| Operating Point | Scope | Verified File-Level Recall | Verified Exact-Method Recall |
|---|---|---|---|
| **1. `confirmed_or_conditional` only** (`needs_human` excluded) | `60` deployable `app` projects (`104` total) | **36 / 60 = 60.0%** (`36 / 104 = 34.6%` of all 104) | **31 / 60 = 51.7%** (`31 / 104 = 29.8%` of all 104) |
| **2. `needs_human` library-boundary tier** | `44` standalone `library` projects (`104` total) | **30 / 44 = 68.2%** (`30 / 104 = 28.8%` of all 104) | **28 / 44 = 63.6%** (`28 / 104 = 26.9%` of all 104) |
| **Combined Verified Recall (`1 + 2`)** | **All `104` scorable projects** | **66 / 104 = 63.5%** | **59 / 104 = 56.7%** |

### B. Exact Integer Provenance Behind the Projected `5% – 8%` FPR and `needs_human` Routing Rate
- **What ran on disk for CWE-Bench-Java (`18,576` Stage-1 leads):**
  Stage-1 deterministic enumeration (`0 LLM` per candidate) produced `18,576` candidate leads across
  the `104` projects (`178.6` avg/project). Oracle-relevant candidates across all `83` overlapping
  or oracle-corrected projects were forensically verified (`verified_verdicts.jsonl`), whereas full
  automated `P2 -> P5` LLM episodes were **not** executed across all `18,576` background leads.
- **Executed full-pool `P2 -> P5` calibration runs (exact integer fractions):**
  To measure how Stages `P2 -> P5` filter full, uncensored candidate pools end-to-end, we look at
  the exact integer outcomes from our executed full-pool `P2 -> P5` runs:

| Executed Full-Pool `P2 -> P5` Run | Candidates Judged | Refuted / By-Design | `confirmed / conditional` False Positives | Routed to `needs_human` | Total Analyst Triage (`FP + needs_human`) |
|---|---:|---:|---:|---:|---:|
| **3 Full Web Applications (`OpenRemote` 393 + `GeoNetwork` 400 + `DSpace` 400; `port_dataflow`)** | `1,193` (`1,192` benign + `1` true CVE) | **1,104 / 1,193 (92.5%)** | **44 / 1,192 (3.7%)** (`0/393`, `44/399`, `0/400`) | **44 / 1,193 (3.7%)** (`11/393`, `17/400`, `16/400`) | **88 / 1,192 (7.4%)** |
| **Uncalibrated R1-v2 Blind Framework Hunt (`Quarkus`; `59.4%` invariant/authz/state rules)** | `59` (`55` completed P4, `4` in progress) | **30 / 59 (50.8%)** (`23` P2 + `7` P4) | **0 / 55 completed** (`<= 4 / 59 = 6.8%` in P4) | **25 / 59 (42.4%)** (`18` P2 budget/origin + `7` P4 unresolved) | **25 – 29 / 59 (42.4% – 49.2%)** |

- **How this maps to CWE-Bench-Java (explicitly labeled as a projected estimate):**
  Across CWE-Bench-Java's `18,576` Stage-1 candidates, **56.8%** (`10,559`) are classic
  `port_dataflow` taint paths and **43.2%** (`8,017`) are non-dataflow invariant/authz/state leads:
  - **Projected `confirmed / conditional` FPR on applications (`5% – 8%`):** anchored at `3.7%`
    (`44 / 1,192`) on `port_dataflow` leads and adjusted upward to `5% – 8%` to account for R1-v2's
    `43.2%` invariant/authz share.
  - **Projected `needs_human` routing rate (`4% – 28%` on applications; higher on standalone
    libraries):** `port_dataflow` web applications route only `3.7%` (`44 / 1,193`) to
    `needs_human`, whereas newly synthesized invariant/framework hypotheses hit P2 tool-call caps or
    unresolved deployment assumptions at up to `42.4%` (`25 / 59`) before caller-context tuning —
    implying a blended application `needs_human` queue of roughly `15% – 28%` (and combined analyst
    review load of `~20% – 35%` when `needs_human` is triaged alongside `confirmed / conditional`).
    Shrinking `needs_human` abstentions via higher P2 budgets and caller-context synthesis is an
    active product engineering milestone.
  - **Companion CWE-Bench-Java full-pool `P2 -> P5` cohort study ([`p2p5-fdr-study/`](p2p5-fdr-study/README.md)):**
    Uncapped (`--max-candidates 0`) full-pool `P2 -> P5` verification on `8` completed
    CWE-Bench-Java repositories under workspace isolation (`191` candidates, averaging `23.9`
    candidates/repo vs. `178.6` corpus-wide because the batch scheduled smaller codebases first and
    halted while `203–633`-candidate repos were still in P2; `69` candidates across `3` `app` repos
    + `122` across `5` `library` repos) cut median alerts/repo from `16.0 -> 8.0` vs. unisolated
    verification and partitioned all `191` candidates as follows:
    - **`99 / 191` (`51.8%`) formally refuted** (`31 / 69` `app` + `68 / 122` `library`).
    - **`7 / 191` (`3.7%`) omitted unresolved** (`6 / 69` `app` + `1 / 122` `library` exiting
      pre-fix P2/P3 non-dataflow stages with `status = None`).
    - **`0 / 69` (`0.0%`) standalone `confirmed` on the `3` `mode = "app"` repos** (`0` TP, `0` FP —
      i.e., `0 / 0` standalone `confirmed` alerts). Because the queue ran smallest repositories first,
      none of the `3` completed `mode = "app"` repos is a standalone server: two are embeddable Jenkins
      `.hpi` plugins (`jenkinsci__perfecto-plugin`, `jenkinsci__docker-commons-plugin`) and the third
      is the `spring-cloud-gateway` framework starter JAR (auto-labeled `mode = "app"` due to
      `@PostMapping` / `@DataBoundConstructor` annotations, leaving `api_entry = null`). Neither
      recalled True-CVE hit a P2 tool-budget cap—both completed `wholepath = flows` (`0.85`–`0.90`
      confidence): across the `32` `app` `needs_human` cases, `4` clean-P3 flow-confirmed cases
      (including `spring-cloud-gateway` `c0023` `CVE-2022-22947`, where `5 / 6` P4 checks passed
      `resolved_in_favour`) were demoted from `conditional` to `needs_human` when P4 re-flagged
      Actuator/caller exposure as `entry-not-attacker-facing = unresolved`, `12` flow-confirmed cases
      (including `perfecto-plugin` `c0010` `CVE-2020-2261`) marked external Jenkins/OS host settings
      `unknown`, and `16` were pre-fix P2 unsubmitted (`13`) or `unclear` (`3`). *(Contrast: on actual
      standalone deployable web servers above — `OpenRemote` + `GeoNetwork` + `DSpace`, `1,193`
      candidates — `92.5%` refuted and `confirmed / conditional` fired normally at `3.7%` FPR.)*
    - **`11 / 122` (`9.0%` of library candidates; `5.8%` of `191`) `consumer_dependent` intra-library
      contract verdicts** (`0` on `app`; `11` on `library`: **`6` in target CWEs [`5` True-CVE + `1`
      FP = `83.3%` precision]** + **`5` out-of-target-CWE** [`3` DoS, `1` SSRF, `1`
      unsafe-deserialization]). *Terminology reconciliation with Section 3A:* in raw P5 SARIF output,
      libraries emit `consumer_dependent` when intra-library flow to a public API contract is proven
      and `needs_human` when unresolved; because a library JAR still has no attached caller,
      `RESULTS.md` and Section 3A conservatively group **both** library sub-tiers under the
      `needs_human` caller-context sign-off bucket (`30 / 30` verified library hits).
    - **`74 / 191` (`38.7%`) `needs_human`** (`32 / 69` `app` [`2` True-CVE + `3` target-CWE FP +
      `27` out-of-CWE] + `42 / 122` `library` [`10` True-CVE + `9` target-CWE FP + `23`
      out-of-CWE]).

### C. Uncapped (`CAP OFF`) vs. Top-60 Capped Candidate Pools
- **Plain-English meaning:** Early test runs capped Stage 1 at the top `60` ranked leads per project
  (`58.0` kept leads/project on average) to save compute time, moving lower-ranked leads (`12,543`
  across the corpus) into `candidates.dropped.jsonl`. Production security audits run **uncapped
  (`CAP OFF`, `178.6` leads/project)** so large applications with tens of thousands of methods are
  not cut off arbitrarily at lead #60.
- **Impact on verified recall:**
  - **Uncapped (`CAP OFF`, main protocol):** **66 / 104 (63.5%)** file-level, **59 / 104 (56.7%)**
    exact-method.
  - **If artificially truncated at rank 60:** **57 / 104 (54.8%)** by primary True-CVE candidate
    rank (`59 / 104 = 56.7%` if counting secondary file-level leads ranked `<= 60`), and **51 / 104
    (49.0%)** exact-method — demonstrating that nearly `90%` of verified hits already rank inside
    the top 60, while uncapped evaluation recovers the remaining hits on large codebases (`wildfly`,
    `jspwiki`, `rocketmq`, `cxf`, `keycloak`, `xwiki`, `DSpace`).

---

## 4. Stage-1 Raw Location Comparison on the Matched Set (`N = 88`)

In [`COMPARISON.md`](COMPARISON.md), Decypher R1-v2 is compared head-to-head against our prior
static-pack engine on the `88` matched projects using **Verified True-CVE Recall** (**62.5% vs.
45.5% file = +17.0 pts; 56.8% vs. 42.0% exact-method = +14.8 pts**).

For completeness, if someone compares the two engines purely on **raw Stage-1 unverified location
overlaps** before filtering out wrong-bug static hits:

| Intermediate Stage-1 Metric (`N = 88`) | Decypher R1-v2 | Prior static-pack engine | Raw Delta |
|---|---|---|---|
| Raw Stage-1 file overlap (unverified) | 80.7% (71 / 88) | 67.0% (59 / 88) | +13.6 pts |
| Raw Stage-1 exact-method overlap (unverified) | 71.6% (63 / 88) | 58.0% (51 / 88) | +13.6 pts |

**Plain-English takeaway:** Decypher R1-v2 wins decisively at *both* stages, and its file-level lead
**widens** after verification (`+13.6 pts -> +17.0 pts`) because the legacy static-pack engine
relied heavily on broad, noisy rules (such as flagging every `new File(...)` or generic XML call),
which frequently touched patched files for the wrong reason and failed verification.

---

## 5. Pre-Evaluation Harness & Scale-Budget Engineering Log (4 Harness/Scorer Fixes + 1 Scale-Budget Fix)

During initial benchmarking, we identified and fixed **four bugs in our test runner / scoring
script** (the "stopwatch and clipboard" used to execute and score the batch, *not* the detector)
plus **one general engine scale-budget setting** (scaling exploration clusters with codebase size,
with **zero** CVE-specific or benchmark-specific rules). Before those five fixes on the initial
batch, the raw Stage-1 location tally read **~59.8% method / 71.6% file** (compared to **68.3%
method / 77.9% file** raw Stage-1 location overlap across `N = 104` afterward, and **56.7% method /
63.5% file** after strict True-CVE verification).

We itemize all five fixes — explicitly separating test-harness fixes from the engine scale-budget
fix — for full engineering transparency:

| # | Category | Issue Identified | Plain-English Effect | Engineering Fix |
|---|---|---|---|---|
| 1 | **Test harness** | Sorting crash when grouping synthesized templates (`int` mixed with `None` in Python) | 5 healthy projects crashed with a Python `TypeError` and wrote `0` candidates even though bytecode indexing succeeded. | Use a null-safe deterministic sort key. |
| 2 | **Test harness** | `--force` flag was not forwarded into the `enumerate` subcommand | 2 re-tested projects reused an old cached template file instead of running fresh template synthesis. | Pass `--force` through to `enumerate`. |
| 3 | **Test harness** | Batch runner omitted `--max-candidates 0` | Candidate output was truncated at 60 items, hiding valid lower-ranked leads inside `candidates.dropped.jsonl`. | Run batch enumeration uncapped (`--max-candidates 0`). |
| 4 | **Engine scale budget** | Explorer cluster budget hardcoded to `8` regardless of repository size | Large multi-module repositories (`50k–500k+` methods) had only a tiny fraction of their boundary clusters explored. | Scale cluster count proportionally with bytecode graph size (general scaling law; zero CVE-specific rules). |
| 5 | **Scorer script** | Location scorer checked only start/end methods and ignored intermediate `path` steps | When a developer patched a middle helper method along a multi-step dataflow path, the scorer missed the match. | Credit intermediate dataflow `path` hops during location matching. |

None of these fixes added vulnerability-specific patterns, project-specific overrides, or benchmark
seeds, and every raw output artifact remains inspectable in `results/raw/`.
