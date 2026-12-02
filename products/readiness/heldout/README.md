# Held-out evaluation of Readiness

Protocol: [PROTOCOL.md](PROTOCOL.md), written and committed before the first run on the real set. Result file: `results/owasp-1.2-readiness-1.1.1.json` (Readiness 1.1.1, OWASP Benchmark for Java v1.2 at
commit `f40c618c5a709afce350ef06ed2899c85cf586e9`). Rerun: check out BenchmarkJava, then
`python -m acxelin_readiness.heldout --benchmark PATH --out results/owasp-1.2-readiness-<version>.json`. The set is GPL-2.0 and is not copied here.

This was run **once** on this detector version. No detector was changed because of it.

## Readiness 2.0.0: property resolution, and a second evaluation (2026-12-02)

Readiness 2.0.0 resolves a Java algorithm name read from a `.properties` file or Spring application YAML inside the scanned folder (`detectors/properties.py`), built from hand-written cases
(`bench/corpus/javacfg`), not from this set. The protocol registers a second evaluation, **whole checkout**: the same 482 tests, labels, rules and layouts, with the checkout's
configuration files added to the scan (here `benchmark.properties`, `ESAPI.properties`, `log4j.properties`, `thing.properties`, `validation.properties` from `src/main/resources`) and nothing else.
Every run below was made once, as registered, on benchmark commit `f40c618`. The current code is the `-fix` pair (commit cedba7b, detectors of 9d42ffa).

| run | result file | evaluation | strict tp/fp/fn/tn | broad tp/fp/fn/tn |
|---|---|---|---|---|
| 1.1.1 (kept as it was) | `owasp-1.2-readiness-1.1.1.json` | tests only | 219/27/40/196 (neutral) | 219/27/40/196 |
| 2.0.0 before the property detector (ffe4bb8) | `...-2.0.0-ffe4bb8.json` | tests only | 219/27/40/196 | 219/27/40/196 |
| 2.0.0 before the property detector (ffe4bb8) | `...-2.0.0-ffe4bb8-checkout.json` | whole checkout | 219/27/40/196 | 219/27/40/196 |
| 2.0.0 with it (24c918a) | `...-2.0.0.json` | tests only | 219/27/40/196 | 219/27/40/196 |
| 2.0.0 with it (24c918a) | `...-2.0.0-checkout.json` | whole checkout | 259/0/0/223 | 259/27/0/196 |
| 2.0.0, current (cedba7b) | `...-2.0.0-fix.json` | tests only | 219/27/40/196 | 219/27/40/196 |
| 2.0.0, current (cedba7b) | `...-2.0.0-fix-checkout.json` | whole checkout | 259/0/0/223 | 259/27/0/196 |

Both layouts give the same counts in every 2.0.0 run (the `original` layout's strict rule no longer loses its critical findings, since `testcode` is no longer test code).
The tests-only numbers are unchanged by the property detector: without the properties file there is nothing to resolve.

**Current, whole checkout, neutral layout (95% Wilson intervals; the original layout is identical).**

`strict` (critical only):

| | tp | fp | fn | tn | precision | recall | accuracy |
|---|---|---|---|---|---|---|---|
| overall | 259 | 0 | 0 | 223 | 1.000 [0.985, 1.000] | 1.000 [0.985, 1.000] | 1.000 [0.992, 1.000] |
| `crypto` (246) | 130 | 0 | 0 | 116 | 1.000 [0.971, 1.000] | 1.000 [0.971, 1.000] | 1.000 [0.985, 1.000] |
| `hash` (236) | 129 | 0 | 0 | 107 | 1.000 [0.971, 1.000] | 1.000 [0.971, 1.000] | 1.000 [0.984, 1.000] |

`broad` (critical or high):

| | tp | fp | fn | tn | precision | recall | accuracy |
|---|---|---|---|---|---|---|---|
| overall | 259 | 27 | 0 | 196 | 0.906 [0.866, 0.934] | 1.000 [0.985, 1.000] | 0.944 [0.920, 0.961] |
| `crypto` (246) | 130 | 27 | 0 | 89 | 0.828 [0.761, 0.879] | 1.000 [0.971, 1.000] | 0.890 [0.845, 0.923] |
| `hash` (236) | 129 | 0 | 0 | 107 | 1.000 [0.971, 1.000] | 1.000 [0.971, 1.000] | 1.000 [0.984, 1.000] |

**What changed, and what it does not mean.**
- The 40 missed `hash` tests are found once `benchmark.properties` is in the scan (recall 0.690 [0.606, 0.763] to 1.000 [0.971, 1.000] for `hash`), and nothing new is falsely flagged by the
  resolution itself. That is the whole of the recall gain, and it needs the configuration file in the scanned folder; the tests-only evaluation is where it was.
- **The strict rule's 27 fewer false alarms are not a detection improvement.** In those 27 `crypto` tests the code holds an `AES/ECB/PKCS5Padding` literal and a call with a bare `"AES"`, and
  reads its real cipher from the properties file (AES/CCM, which the label calls safe). Tests only, the bare `AES` call joins the file's one AES variant (ECB) and makes it critical. With the
  configured AES-CCM resolved, the file has two AES variants, the bare call no longer joins ECB, and the ECB literal alone ranks high (a string, not a call). The ECB literal is still reported:
  the broad rule still counts these 27 as false alarms. Ranking rules were not changed for this; it is how the existing grouping behaves when the file holds a second variant.
- The registered `24c918a` checkout run exposed a real defect on hand-written code (a `getProperty` default on the same line as the configured value was merged into it and lost its mode).
  It was fixed in 9d42ffa from a hand-written test and the registered addendum run confirmed the same counts: in this set the default and the configured value are never on one line,
  so the defect did not affect these numbers. The results commit (72e46f8) said otherwise; that explanation was wrong, and the ranking effect above is the actual cause.
- The 133 property-sourced tests now have 0 errors under strict (after the fact, descriptive: `heldout.algorithm_source`). Here the keys sit in a properties file inside the checkout,
  which is the easy case: real projects also choose values with profiles, environment variables, `-D` flags or configuration servers, which Readiness does not read.
- Everything said about the first result still holds: one synthetic Java servlet benchmark, weakness labels only, nothing about other languages, live endpoints or quantum exposure.
  Do not quote 1.000 as Readiness's recall or precision.

## Result (registered rates, 482 tests: 246 `crypto`, 236 `hash`; 95% Wilson intervals)

Neutral file names (primary). The `strict` rule (critical only) and the `broad` rule (critical or high) give identical counts: Readiness never reports "high" for these tests.

| | tp | fp | fn | tn | precision | recall | accuracy |
|---|---|---|---|---|---|---|---|
| overall | 219 | 27 | 40 | 196 | 0.890 [0.845, 0.923] | 0.846 [0.797, 0.884] | 0.861 [0.827, 0.889] |
| `crypto` (246) | 130 | 27 | 0 | 89 | 0.828 [0.761, 0.879] | 1.000 [0.971, 1.000] | 0.890 [0.845, 0.923] |
| `hash` (236) | 89 | 0 | 40 | 107 | 1.000 [0.959, 1.000] | 0.690 [0.606, 0.763] | 0.831 [0.777, 0.873] |

Original file names (the files left under `.../testcode/BenchmarkTestNNNNN.java`): the `broad` rule gives the same table; the `strict` rule gives tp = 0, because every critical finding is reported one tier lower.

## What the numbers mean, and do not mean

- **After the fact, descriptive, not a registered rate:** the 349 tests that name the algorithm in the code have 0 errors (349/349, 95% interval [0.989, 1.000]); all 67 errors are among the 133 tests that
  read the algorithm name from `benchmark.properties` (66/133 right, [0.413, 0.580]). My split is a text match on `getProperty` and `benchmark.properties`; it is in `heldout.algorithm_source`.
  Only the test sources were scanned: the properties file was not part of the scanned folder, so a scan of the whole checkout might do better. That is a different evaluation, to be registered and labelled as one,
  not run here to improve this one.
- **Do not quote 0.846 as "Readiness's recall".** It is its recall on this synthetic Java servlet benchmark, for weakness labels, with 28% of the tests unknowable to a one-file static scan.
- **Since changed:** only folders named test, tests, __tests__ and spec now count as test code by themselves (the owner's decision; customers add others with `test_paths`). The result below was recorded under the old rule and is kept as it was.
- **The test-code rule demotes these files.** With the original names every critical finding is reported as `high`. That is `rank.py` lowering a test-only finding by one tier (`test_only` assets) because
  `is_test` treats the directory `testcode` as test code (I did not isolate which clause of `is_test` matched). For a repository whose production code lives under a folder with "test" in its name this would hide
  critical findings from the priority list; whether that needs a change is the owner's decision, and any change must be driven by a hand-written case, not by these files.
- The benchmark labels *weakness*. Readiness's tiers also express quantum exposure, which this set cannot assess.
- Java only. Nothing here says anything about Python, Go, JavaScript, C, certificates, keystores or live endpoints.

## Next evaluation sets, not done

Held-out sets for Python and for live-endpoint grading need independent labels that I could not find ready-made; building them means labelling by someone other than the person who writes the detectors.
