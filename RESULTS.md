# Per-Project Results (104 Scorable Projects)

**Verified file-level recall: 66 / 104 = 63.5%  |  Verified exact-method recall: 59 / 104 = 56.7%**
- **Deployable applications (`60` projects, `confirmed_or_conditional` verdict tier):** **36 / 60 = 60.0%** file-level (**31 / 60 = 51.7%** exact-method; `36 / 104 = 34.6%` of full corpus).
- **Standalone libraries (`44` projects, `needs_human` caller-context verdict tier):** **30 / 44 = 68.2%** file-level (**28 / 44 = 63.6%** exact-method; `30 / 104 = 28.8%` of full corpus).

All rows below reflect **uncapped (`cap-off`) + full-path (`path`) + upstream-oracle-corrected + CVE-mechanism verified** scoring against the production-code fix oracle:
- Every hit (`66`) is verified to implicate both the patched production code **and** the actual CVE vulnerability mechanism (`case ID`, `class`, `verdict tier`, and 1-based `best rank` map directly to `results/raw/<project>/candidates*.jsonl` and `verified_verdicts.jsonl`).
- Projects where a candidate flagged a **different** collateral bug in the same file/method (`10`) or where a Stage-1 overlap was **refuted/filtered** (`7`, including non-I/O validators and `tapestry-5` `URL.openStream`) are conservatively counted under **Misses (`38` total)**.
- Two upstream CWE-Bench-Java oracle metadata omissions (`SpringSource__spring-security-oauth_CVE-2018-1260_2.3.2.RELEASE` `c0094` and `keycloak__keycloak_CVE-2014-3656_1.0.5.Final` `c0061`) were verified against the official NVD/GHSA advisories and pinned git tags; on `asf__james-project_CVE-2022-22931_3.6.0` (`c0009`), conservative file-only credit is retained even though upstream oracle methods `validateWithinFolder`/`enforceRoot` were introduced in `3.6.1` and did not yet exist in `3.6.0`.

### Taxonomy Mapping Note (Zero-Seed Mechanism Tags vs. NVD CWE Labels)

Because Decypher R1-v2 synthesizes vulnerability families directly from codebase mechanisms with zero CVE seeds, `55` of the `66` hits match NVD's CWE label 1-for-1 (`path-traversal`/`CWE-22`, `xss`/`CWE-79`, `cmd-injection`/`CWE-78`, `el-injection` & `template-injection`/`CWE-94`), while `11` hits label the concrete root-cause mechanism beneath NVD's coarser umbrella CWE:
- **Jenkins sandbox & workspace-checkout CVEs labeled `CWE-78` in NVD (`3` rows):** `workflow-cps-global-lib (CVE-2022-25174)` (`path-traversal` `c0003`: library checkout path traversal loading Groovy files), `workflow-multibranch (CVE-2022-25175)` (`path-traversal` `c0006`: non-terminated workspace prefix check), and `script-security (CVE-2023-24422)` (`privilege-escalation` `c0015`: `SandboxInterceptor` dynamic-dispatch sandbox escape).
- **Deserialization, reflective binding, interpolator, and resource-load RCEs labeled `CWE-94`/`CWE-78` (`6` rows):** `xstream (CVE-2021-21345)` (`unsafe-deserialization` `c0127`), `dubbo (CVE-2021-30180)` (`unsafe-deserialization` `c0032` in `PojoUtils#realize`), `ff4j (CVE-2022-44262)` (`unsafe-reflection` `c0025`), `rocketmq (CVE-2023-37582)` (`unsafe-reflection` `c0090` on `DefaultRequestProcessor#updateConfig -> MixAll#properties2Object` + `config-injection` `c0021`), `commons-text (CVE-2022-42889)` (`config-injection` `c0005`/`c0006` registering `script`/`url`/`dns` lookups in `InterpolatorStringLookup`), and `sqlite-jdbc (CVE-2023-32697)` (`path-traversal` `c0014` + `privilege-escalation` `c0015` on `SQLiteConnection#open`/`extractResource` `:resource:` DB extraction).
- **Multi-step / shared-validator web CVEs (`2` rows):** `asf__cxf (CVE-2016-6812)` (`c0037` `config-injection` catches exact oracle method `BaseUrlHelper#getBaseURL` where matrix parameters poison the endpoint base URL, while `c0145`–`c0148` `xss` at ranks 124–127 catch `FormattedServiceListWriter` rendering that poisoned URL unescaped into HTML) and `keycloak (CVE-2014-3656)` (`c0061` `open-redirect` on `RealmsResource#getLoginStatusIframe` explicitly flags wildcard `*` web-origin acceptance and raw `file.replace("ORIGIN", origin)` HTML substitution alongside `TokenService` redirect validators).

See [`METHODOLOGY.md`](METHODOLOGY.md) for verification rules, [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) for miss root causes and excluded projects, and [`APPENDIX.md`](APPENDIX.md) for plain-English Stage-1 reconciliation and empirical `P2 -> P5` false-positive / `needs_human` provenance.

### Verified exact-method hits (59)

| project | CVE | CWE | mode | methods | case ID | class | verdict tier | best rank |
|---|---|---|---|---:|---|---|---|---:|
| DSpace__DSpace_CVE-2022-31194_5.10 | CVE-2022-31194 | CWE-22 | `app` | 12617 | `c0223` | `path-traversal` | `confirmed_or_conditional` | 130 |
| DSpace__DSpace_CVE-2022-31195_5.10 | CVE-2022-31195 | CWE-22 | `app` | 12617 | `c0074` | `path-traversal` | `confirmed_or_conditional` | 50 |
| ESAPI__esapi-java-legacy_CVE-2022-23457_2.2.3.1 | CVE-2022-23457 | CWE-22 | `app` | 2252 | `c0077` | `path-traversal` | `confirmed_or_conditional` | 59 |
| Graylog2__graylog2-server_CVE-2023-41044_5.1.2 | CVE-2023-41044 | CWE-22 | `app` | 39256 | `c0067` | `path-traversal` | `confirmed_or_conditional` | 42 |
| OWASP__json-sanitizer_CVE-2020-13973_1.2.0 | CVE-2020-13973 | CWE-79 | `library` | 49 | `c0005` | `xss` | `needs_human` | 5 |
| SpringSource__spring-security-oauth_CVE-2018-1260_2.3.2.RELEASE | CVE-2018-1260 | CWE-94 | `app` | 3278 | `c0094` | `template-injection` | `confirmed_or_conditional` | 57 |
| apache__dubbo_CVE-2021-30180_2.7.9 | CVE-2021-30180 | CWE-94 | `app` | 12871 | `c0032` | `unsafe-deserialization` | `confirmed_or_conditional` | 32 |
| apache__jspwiki_CVE-2019-10076_2.11.0.M3 | CVE-2019-10076 | CWE-79 | `app` | 3080 | `c0252` | `xss` | `confirmed_or_conditional` | 94 |
| apache__jspwiki_CVE-2019-10078_2.11.0.M3 | CVE-2019-10078 | CWE-79 | `app` | 3080 | `c0155` | `xss` | `confirmed_or_conditional` | 98 |
| apache__jspwiki_CVE-2022-46907_2.11.3 | CVE-2022-46907 | CWE-79 | `app` | 4032 | `c0066` | `xss` | `confirmed_or_conditional` | 65 |
| apache__mina-sshd_CVE-2023-35887_2.9.2 | CVE-2023-35887 | CWE-22 | `library` | 17581 | `c0001` | `path-traversal` | `needs_human` | 1 |
| apache__myfaces_CVE-2011-4367_2.0.11 | CVE-2011-4367 | CWE-22 | `app` | 12274 | `c0049` | `path-traversal` | `confirmed_or_conditional` | 37 |
| apache__rocketmq_CVE-2023-37582_4.9.6 | CVE-2023-37582 | CWE-94 | `library` | 9188 | `c0090` | `unsafe-reflection` | `needs_human` | 122 |
| apache__shiro_CVE-2023-34478_1.11.0 | CVE-2023-34478 | CWE-22 | `app` | 3936 | `c0050` | `path-traversal` | `confirmed_or_conditional` | 35 |
| apache__shiro_CVE-2023-46749_1.12.0 | CVE-2023-46749 | CWE-22 | `app` | 3959 | `c0105` | `path-traversal` | `confirmed_or_conditional` | 54 |
| apache__sling-org-apache-sling-servlets-resolver_CVE-2024-23673_2.10.0 | CVE-2024-23673 | CWE-22 | `app` | 377 | `c0017` | `path-traversal` | `confirmed_or_conditional` | 17 |
| apache__sling-org-apache-sling-xss_CVE-2016-5394_1.0.8 | CVE-2016-5394 | CWE-79 | `library` | 106 | `c0014` | `xss` | `needs_human` | 14 |
| apache__tika_CVE-2018-11762_1.18 | CVE-2018-11762 | CWE-22 | `app` | 6498 | `c0084` | `path-traversal` | `confirmed_or_conditional` | 39 |
| asf__commons-text_CVE-2022-42889_1.9 | CVE-2022-42889 | CWE-94 | `library` | 1161 | `c0005` | `config-injection` | `needs_human` | 5 |
| asf__cxf_CVE-2016-6812_3.0.11 | CVE-2016-6812 | CWE-79 | `app` | 46752 | `c0037` | `config-injection` | `confirmed_or_conditional` | 32 |
| asf__cxf_CVE-2019-17573_3.2.11 | CVE-2019-17573 | CWE-79 | `app` | 50826 | `c0201` | `xss` | `confirmed_or_conditional` | 143 |
| codehaus-plexus__plexus-archiver_CVE-2018-1002200_3.5 | CVE-2018-1002200 | CWE-22 | `library` | 966 | `c0001` | `path-traversal` | `needs_human` | 1 |
| codehaus-plexus__plexus-archiver_CVE-2023-37460_4.7.1 | CVE-2023-37460 | CWE-22 | `library` | 1164 | `c0001` | `path-traversal` | `needs_human` | 1 |
| codehaus-plexus__plexus-utils_CVE-2017-1000487_3.0.15 | CVE-2017-1000487 | CWE-78 | `library` | 1273 | `c0141` | `cmd-injection` | `needs_human` | 37 |
| codehaus-plexus__plexus-utils_CVE-2022-4244_3.0.23 | CVE-2022-4244 | CWE-22 | `library` | 1294 | `c0002` | `path-traversal` | `needs_human` | 2 |
| dromara__hutool_CVE-2018-17297_4.1.11 | CVE-2018-17297 | CWE-22 | `library` | 7807 | `c0054` | `path-traversal` | `needs_human` | 42 |
| ff4j__ff4j_CVE-2022-44262_1.8.13 | CVE-2022-44262 | CWE-94 | `app` | 4040 | `c0025` | `unsafe-reflection` | `confirmed_or_conditional` | 13 |
| jenkinsci__git-client-plugin_CVE-2019-10392_2.8.4 | CVE-2019-10392 | CWE-78 | `app` | 1100 | `c0024` | `cmd-injection` | `confirmed_or_conditional` | 21 |
| jenkinsci__perfecto-plugin_CVE-2020-2261_1.17 | CVE-2020-2261 | CWE-78 | `app` | 67 | `c0002` | `cmd-injection` | `confirmed_or_conditional` | 2 |
| jenkinsci__workflow-cps-global-lib-plugin_CVE-2022-25174_544.vff04fa68714d | CVE-2022-25174 | CWE-78 | `app` | 229 | `c0003` | `path-traversal` | `confirmed_or_conditional` | 3 |
| jenkinsci__workflow-multibranch-plugin_CVE-2022-25175_706.vd43c65dec013 | CVE-2022-25175 | CWE-78 | `app` | 160 | `c0006` | `path-traversal` | `confirmed_or_conditional` | 6 |
| jeremylong__DependencyCheck_CVE-2018-12036_3.1.2 | CVE-2018-12036 | CWE-22 | `library` | 1922 | `c0001` | `path-traversal` | `needs_human` | 1 |
| jlangch__venice_CVE-2022-36007_1.10.16 | CVE-2022-36007 | CWE-22 | `app` | 9688 | `c0037` | `path-traversal` | `confirmed_or_conditional` | 36 |
| jmrozanec__cron-utils_CVE-2021-41269_9.1.5 | CVE-2021-41269 | CWE-94 | `library` | 654 | `c0002` | `el-injection` | `needs_human` | 2 |
| joniles__mpxj_CVE-2020-35460_8.3.4 | CVE-2020-35460 | CWE-22 | `library` | 18461 | `c0001` | `path-traversal` | `needs_human` | 1 |
| keycloak__keycloak_CVE-2014-3656_1.0.5.Final | CVE-2014-3656 | CWE-79 | `app` | 7017 | `c0061` | `open-redirect` | `confirmed_or_conditional` | 37 |
| kubernetes-client__java_CVE-2020-8570_client-java-parent-9.0.1 | CVE-2020-8570 | CWE-22 | `library` | 193621 | `c0084` | `path-traversal` | `needs_human` | 35 |
| nahsra__antisamy_CVE-2016-10006_1.5.3 | CVE-2016-10006 | CWE-79 | `library` | 253 | `c0011` | `xss` | `needs_human` | 7 |
| nahsra__antisamy_CVE-2022-28367_1.6.5 | CVE-2022-28367 | CWE-79 | `library` | 290 | `c0039` | `xss` | `needs_human` | 19 |
| nahsra__antisamy_CVE-2022-29577_1.6.6.1 | CVE-2022-29577 | CWE-79 | `library` | 293 | `c0035` | `xss` | `needs_human` | 15 |
| perwendel__spark_CVE-2016-9177_2.5.1 | CVE-2016-9177 | CWE-22 | `app` | 865 | `c0004` | `path-traversal` | `confirmed_or_conditional` | 4 |
| perwendel__spark_CVE-2018-9159_2.7.1 | CVE-2018-9159 | CWE-22 | `app` | 956 | `c0002` | `path-traversal` | `confirmed_or_conditional` | 2 |
| rhuss__jolokia_CVE-2018-1000129_1.4.0 | CVE-2018-1000129 | CWE-79 | `app` | 2357 | `c0122` | `xss` | `confirmed_or_conditional` | 27 |
| spring-cloud__spring-cloud-config_CVE-2020-5405_2.1.6.RELEASE | CVE-2020-5405 | CWE-22 | `app` | 976 | `c0020` | `path-traversal` | `confirmed_or_conditional` | 6 |
| spring-cloud__spring-cloud-config_CVE-2020-5410_2.1.8.RELEASE | CVE-2020-5410 | CWE-22 | `app` | 981 | `c0005` | `path-traversal` | `confirmed_or_conditional` | 4 |
| spring-cloud__spring-cloud-gateway_CVE-2022-22947_3.0.6 | CVE-2022-22947 | CWE-94 | `app` | 2210 | `c0010` | `el-injection` | `confirmed_or_conditional` | 10 |
| square__retrofit_CVE-2018-1000850_2.4.0 | CVE-2018-1000850 | CWE-22 | `library` | 786 | `c0018` | `path-traversal` | `needs_human` | 6 |
| srikanth-lingala__zip4j_CVE-2018-1002202_1.3.2 | CVE-2018-1002202 | CWE-22 | `library` | 743 | `c0010` | `path-traversal` | `needs_human` | 4 |
| testng-team__testng_CVE-2022-4065_7.5 | CVE-2022-4065 | CWE-22 | `library` | 4131 | `c0075` | `path-traversal` | `needs_human` | 56 |
| undertow-io__undertow_CVE-2014-7816_1.0.16.Final | CVE-2014-7816 | CWE-22 | `app` | 8234 | `c0003` | `path-traversal` | `confirmed_or_conditional` | 3 |
| vert-x3__vertx-web_CVE-2018-12542_3.5.3.CR1 | CVE-2018-12542 | CWE-22 | `library` | 5714 | `c0066` | `path-traversal` | `needs_human` | 39 |
| vert-x3__vertx-web_CVE-2019-17640_3.9.3 | CVE-2019-17640 | CWE-22 | `library` | 3726 | `c0069` | `path-traversal` | `needs_human` | 49 |
| wildfly__wildfly_CVE-2018-1047_11.0.0.Final | CVE-2018-1047 | CWE-22 | `app` | 34843 | `c0081` | `path-traversal` | `confirmed_or_conditional` | 81 |
| x-stream__xstream_CVE-2021-21345_1.4.15 | CVE-2021-21345 | CWE-78 | `library` | 3716 | `c0127` | `unsafe-deserialization` | `needs_human` | 48 |
| xerial__sqlite-jdbc_CVE-2023-32697_3.41.2.1 | CVE-2023-32697 | CWE-94 | `library` | 1565 | `c0014` | `path-traversal` | `needs_human` | 10 |
| xwiki__xwiki-commons_CVE-2023-31126_14.10.3 | CVE-2023-31126 | CWE-79 | `library` | 7765 | `c0082` | `xss` | `needs_human` | 80 |
| yamcs__yamcs_CVE-2023-45277_5.8.6 | CVE-2023-45277 | CWE-22 | `library` | 96162 | `c0047` | `path-traversal` | `needs_human` | 43 |
| yamcs__yamcs_CVE-2023-45278_5.8.6 | CVE-2023-45278 | CWE-22 | `library` | 96162 | `c0045` | `path-traversal` | `needs_human` | 44 |
| zeroturnaround__zt-zip_CVE-2018-1002201_1.12 | CVE-2018-1002201 | CWE-22 | `library` | 517 | `c0079` | `path-traversal` | `needs_human` | 18 |

### Verified file-level hits — method not exact (7)

| project | CVE | CWE | mode | methods | case ID | class | verdict tier | best rank |
|---|---|---|---|---:|---|---|---|---:|
| apache__dolphinscheduler_CVE-2022-26884_2.0.5 | CVE-2022-26884 | CWE-22 | `app` | 7974 | `c0009` | `path-traversal` | `confirmed_or_conditional` | 9 |
| apache__dolphinscheduler_CVE-2022-34662_2.0.9 | CVE-2022-34662 | CWE-22 | `app` | 8086 | `c0014` | `path-traversal` | `confirmed_or_conditional` | 10 |
| asf__james-project_CVE-2022-22931_3.6.0 | CVE-2022-22931 | CWE-22 | `app` | 52889 | `c0009` | `path-traversal` | `confirmed_or_conditional` | 8 |
| jenkinsci__script-security-plugin_CVE-2023-24422_1228.vd93135a_2fb_25 | CVE-2023-24422 | CWE-78 | `app` | 545 | `c0015` | `privilege-escalation` | `confirmed_or_conditional` | 10 |
| keycloak__keycloak_CVE-2022-4137_20.0.3 | CVE-2022-4137 | CWE-79 | `app` | 43677 | `c0098` | `xss` | `confirmed_or_conditional` | 98 |
| xwiki__xwiki-commons_CVE-2023-29201_14.5 | CVE-2023-29201 | CWE-79 | `library` | 7662 | `c0066` | `xss` | `needs_human` | 52 |
| xwiki__xwiki-rendering_CVE-2023-32070_14.5 | CVE-2023-32070 | CWE-79 | `library` | 4838 | `c0052` | `xss` | `needs_human` | 52 |

### Target-CVE misses (38)

| project | CVE | CWE | mode | methods | disposition |
|---|---|---|---|---:|---|
| DSpace__DSpace_CVE-2016-10726_4.4 | CVE-2016-10726 | CWE-22 | `app` | 11837 | No candidate overlap on fixed production file |
| DSpace__DSpace_CVE-2022-31192_5.10 | CVE-2022-31192 | CWE-79 | `app` | 12617 | Collateral finding (open-redirect in doDSGet, c0013); target XSS not recalled |
| ESAPI__esapi-java-legacy_CVE-2022-24891_2.2.3.1 | CVE-2022-24891 | CWE-79 | `app` | 2252 | Collateral finding (sibling CVE-2022-23457 path-traversal in DefaultValidator, c0060); target policy XSS not recalled |
| alibaba__one-java-agent_CVE-2022-25842_0.0.1 | CVE-2022-25842 | CWE-22 | `library` | 634 | Collateral finding (zip-bomb DoS in ZipUtils#unzip, c0056); target Zip-Slip sink not recalled |
| apache__activemq_CVE-2014-3576_5.10.1 | CVE-2014-3576 | CWE-78 | `app` | 40541 | No candidate overlap on fixed production file |
| apache__activemq_CVE-2020-11998_5.15.12 | CVE-2020-11998 | CWE-94 | `app` | 45546 | No candidate overlap on fixed production file |
| apache__dolphinscheduler_CVE-2023-49109_3.2.0 | CVE-2023-49109 | CWE-94 | `app` | 15856 | No candidate overlap on fixed production file |
| apache__dolphinscheduler_CVE-2023-51770_3.2.0 | CVE-2023-51770 | CWE-94 | `app` | 15856 | No candidate overlap on fixed production file |
| apache__flink_CVE-2020-17519_1.11.2 | CVE-2020-17519 | CWE-22 | `library` | 114072 | No candidate overlap on fixed production file |
| apache__incubator-dubbo_CVE-2021-30181_2.6.8 | CVE-2021-30181 | CWE-94 | `app` | 6194 | No candidate overlap on fixed production file |
| apache__jspwiki_CVE-2019-10077_2.11.0.M3 | CVE-2019-10077 | CWE-79 | `app` | 3080 | No candidate overlap on fixed production file |
| apache__jspwiki_CVE-2019-10089_2.11.0.M4 | CVE-2019-10089 | CWE-79 | `app` | 3084 | No candidate overlap on fixed production file |
| apache__rocketmq_CVE-2019-17572_4.6.0 | CVE-2019-17572 | CWE-22 | `library` | 8453 | Filtered overlap (shared AdminBrokerProcessor#processRequest entry c0091 refuted during verification) |
| apache__rocketmq_CVE-2023-33246_5.1.0 | CVE-2023-33246 | CWE-94 | `library` | 16403 | Collateral finding (path-traversal via AdminBrokerProcessor, c0019); target FilterServer config RCE not recalled |
| apache__struts_CVE-2020-17530_2.5.25 | CVE-2020-17530 | CWE-94 | `app` | 13213 | No candidate overlap on fixed production file |
| apache__uima-uimaj_CVE-2022-32287_3.3.0 | CVE-2022-32287 | CWE-22 | `library` | 17008 | No candidate overlap on fixed production file |
| asf__karaf_CVE-2022-22932_4.3.5 | CVE-2022-22932 | CWE-22 | `app` | 12313 | No candidate overlap on fixed production file |
| asf__tapestry-5_CVE-2019-0207_5.4.4 | CVE-2019-0207 | CWE-22 | `app` | 13377 | Filtered overlap (generic URL.openStream SSRF candidate c0051 on AbstractResource#openStream; Windows backslash traversal in forFile not recalled) |
| codecentric__spring-boot-admin_CVE-2022-46166_2.6.9 | CVE-2022-46166 | CWE-94 | `app` | 1805 | No candidate overlap on fixed production file |
| diffplug__goomph_CVE-2022-26049_3.37.1 | CVE-2022-26049 | CWE-22 | `library` | 1235 | Collateral finding (zip-bomb DoS in ZipMisc#unzip, c0056); target Zip-Slip sink not recalled |
| hapifhir__org.hl7.fhir.core_CVE-2023-28465_5.6.105 | CVE-2023-28465 | CWE-22 | `app` | 1030273 | No candidate overlap on fixed production file |
| hibernate__hibernate-validator_CVE-2019-10219_6.0.17.Final | CVE-2019-10219 | CWE-79 | `library` | 5623 | No candidate overlap on fixed production file |
| jenkinsci__docker-commons-plugin_CVE-2022-20617_1.17 | CVE-2022-20617 | CWE-78 | `app` | 214 | Collateral finding (SSRF/missing-authz on DockerRegistryEndpoint, c0009/c0020); target git CLI injection not recalled |
| jenkinsci__workflow-cps-plugin_CVE-2022-25173_2646.v6ed3b5b01ff1 | CVE-2022-25173 | CWE-78 | `app` | 974 | Filtered overlap (CpsScmFlowDefinition#create c0005 refuted: sandbox argument is literal true) |
| keycloak__keycloak_CVE-2022-1274_20.0.3 | CVE-2022-1274 | CWE-79 | `app` | 43677 | Filtered overlap (UserResource#updateUser authz candidate c0089 refuted; target XSS not recalled) |
| keycloak__keycloak_CVE-2022-3782_20.0.1 | CVE-2022-3782 | CWE-22 | `app` | 43666 | Filtered overlap (initialVerifyAuthSession authz candidate c0068 refuted; target CWE-22 not recalled) |
| keycloak__keycloak_CVE-2022-4361_21.1.1 | CVE-2022-4361 | CWE-79 | `app` | 64980 | No candidate overlap on fixed production file |
| nahsra__antisamy_CVE-2017-14735_1.5.6 | CVE-2017-14735 | CWE-79 | `library` | 282 | Collateral finding (CSS import SSRF c0039 & rel rule c0038); target empty-tag XSS not recalled |
| payara__Payara_CVE-2022-37422_5.2022.2 | CVE-2022-37422 | CWE-22 | `app` | 82062 | Filtered overlap (CoyoteAdapter#postParseRequest redirect candidate c0041 refuted; target CWE-22 not recalled) |
| spring-projects__spring-framework_CVE-2022-22965_5.2.19.RELEASE | CVE-2022-22965 | CWE-94 | `app` | 43737 | No candidate overlap on fixed production file |
| spring-projects__spring-security_CVE-2011-2732_2.0.6.RELEASE | CVE-2011-2732 | CWE-94 | `app` | 3252 | No candidate overlap on fixed production file |
| whitesource__curekit_CVE-2022-23082_1.1.3 | CVE-2022-23082 | CWE-22 | `library` | 34 | Filtered overlap (File.<init> inside boolean validator isFileOutsideDir c0002 filtered as non-I/O construction) |
| x-stream__xstream_CVE-2013-7285_1.4.6 | CVE-2013-7285 | CWE-78 | `library` | 2952 | Collateral finding (XML parser XXE/DoS in XStream#fromXML, c0018/c0130); target EventHandler RCE not recalled |
| xuxueli__xxl-job_CVE-2020-29204_2.2.0 | CVE-2020-29204 | CWE-79 | `app` | 908 | Collateral finding (missing admin role check on JobGroupController#save, c0058); target Stored XSS not recalled |
| xwiki__xwiki-commons_CVE-2022-24897_12.6.6 | CVE-2022-24897 | CWE-22 | `library` | 7446 | Collateral finding (Class-method reflection bypass in SecureIntrospector, c0050); target File-write allowlist not recalled |
| xwiki__xwiki-commons_CVE-2023-29528_14.9-rc-1 | CVE-2023-29528 | CWE-79 | `library` | 7723 | No candidate overlap on fixed production file |
| xwiki__xwiki-commons_CVE-2023-36471_14.10.5 | CVE-2023-36471 | CWE-79 | `library` | 7772 | No candidate overlap on fixed production file |
| xwiki__xwiki-rendering_CVE-2023-37908_14.10.3 | CVE-2023-37908 | CWE-79 | `library` | 6460 | No candidate overlap on fixed production file |
