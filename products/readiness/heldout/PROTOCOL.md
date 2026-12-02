# Held-out evaluation of Readiness: protocol (written before the first run)

**Why.** `products/readiness/bench/` (84 files, 179 labelled pairs) is the quality gate. Its own header says it is tuned on by construction, so its scores of 1.0 are a regression floor,
not evidence about code the detectors have never seen. This evaluation uses labels Acxelin did not write, on code Acxelin did not write, and is run so that it cannot be tuned on.

**The set.** OWASP Benchmark for Java v1.2 (OWASP-Benchmark/BenchmarkJava, GPL-2.0, so it is read from a checkout at run time and never copied into this repository). Ground truth is its own
`expectedresults-1.2.csv`. Population: every test of the categories `crypto` (CWE-327: 130 vulnerable, 116 safe) and `hash` (CWE-328: 129 vulnerable, 107 safe), 482 tests.
`weakrand` is left out: Readiness inventories algorithms, it does not judge the quality of a random number generator.

**What counts as a prediction (fixed now).** A test is predicted *positive* when Readiness reports at least one asset located in that test's file whose priority tier is
- `strict`: `critical`; or
- `broad`: `critical` or `high`.
Both rules are reported; no other rule will be added after seeing the results. The tier is the one Readiness reports (its own treatment of test code included).

**Two layouts.** (`neutral`, primary) every test is copied to `src/case_NNNNN.java`, so file and folder names cannot trigger any test-code heuristic. (`original`) the files stay under
`src/main/java/org/owasp/benchmark/testcode/BenchmarkTestNNNNN.java`. The difference between the two is itself a finding about path heuristics.

**Reported.** Per category and overall, per rule and layout: the confusion matrix, precision, recall, F1 and accuracy, each rate with a 95% Wilson score interval. Nothing else is selected after the fact.

**Rules that keep it held out.**
1. The detectors are not changed to improve these numbers. If the results expose a defect, the fix is made from a case written by hand for it (added to the tuned corpus through a `truth:` commit the owner
   approves), never from these files, and the next run of this evaluation says which detector version it measured.
2. A result file records the Readiness version and git commit, the benchmark commit, the layout and the rules. A number without that is not quoted.
3. If this set is ever used to tune anything, it stops being held out and the README of this folder says so.

**What it can show.** How Readiness's weak-algorithm findings agree with an independent label on 482 realistic-looking Java servlets.
**What it cannot show.** Anything about languages other than Java, about code that is not a servlet benchmark, about the quantum-vulnerability side of the tiers (the benchmark labels weakness, not quantum exposure),
or about live endpoints. In many of its tests the algorithm is read from a properties file at run time, which no static scan can know; those tests lower recall for every static tool and say nothing about this one in particular.

## Second evaluation: whole checkout (registered 2026-12-02, before it was run)

**Why.** The first evaluation scanned the test files alone, so the 133 tests that read the algorithm name from `benchmark.properties` could not be resolved. Readiness 2.0.0 resolves a name
read from a properties file (or Spring's application YAML) inside the scanned folder (`detectors/properties.py`). That detector was built from cases written by hand (`bench/corpus/javacfg`,
commit 09c655d), never from these files. This evaluation asks what it does when the benchmark's own configuration is part of the scan, as it is in a real checkout.

**Unchanged from the first evaluation.** The set and its commit (`f40c618c5a709afce350ef06ed2899c85cf586e9`), the labels (`expectedresults-1.2.csv`), the population (482 tests of `crypto` and `hash`),
the prediction rules (`strict`, `broad`), the two layouts (`neutral` primary, `original`), and everything reported (confusion matrix, precision, recall, F1, accuracy, 95% Wilson intervals).

**The only difference: what is scanned.** The same 482 test files in the same layout, plus every `.properties` file and every Spring `application*`/`bootstrap*` `.yml`/`.yaml` file under the
checkout's `src/`, each copied at its path relative to the checkout (`python -m acxelin_readiness.heldout --with-config`). No other file of the checkout is added (helpers, other categories, build files),
so the configuration is the only new input; "whole checkout" means the tests with the configuration a checkout gives them, not every file in it.

**Runs, fixed now.** On this registration's commit, whose detectors are those of 6ba3a9a (the commit that adds the property detector), with no change after it:
1. the first evaluation, rerun on Readiness 2.0.0: `results/owasp-1.2-readiness-2.0.0.json`;
2. this evaluation: `results/owasp-1.2-readiness-2.0.0-checkout.json`;
3. for attribution only, both evaluations on commit ffe4bb8 (2.0.0 before the property detector):
   `results/owasp-1.2-readiness-2.0.0-ffe4bb8.json` and `results/owasp-1.2-readiness-2.0.0-ffe4bb8-checkout.json`. These separate the effect of the property detector from the other changes since 1.1.1
   (the test-folder rule among them).
The 1.1.1 result stays as it was. Each run happens once; the after-the-fact split by algorithm source is reported as before, as descriptive only.

**Rules that keep it held out.** As for the first evaluation. A defect these runs expose is fixed only from a hand-written case, and a later run names its detector version.
These files are not read to choose patterns, property keys or file names: the detector resolves any key in any properties file, and nothing in it names the benchmark.

**Addendum (registered 2026-12-02, after the runs above and before the next one).** The checkout run exposed a defect: where the configured value and the `getProperty` default
written on the same line name the same algorithm, the scan merged the two detections and the default's mode was lost (an `AES/ECB` default beside a configured AES-CCM was no longer reported).
It is fixed from a hand-written test (`tests/test_properties.py`, a weak default beside a configured value on one line), not from these files. One more run of each evaluation, once, on the
commit that registers this addendum (detectors of the fix commit 9d42ffa; main merged since changed no detector): `results/owasp-1.2-readiness-2.0.0-fix.json` and `results/owasp-1.2-readiness-2.0.0-fix-checkout.json`.
The runs above stay as recorded; the README reports all of them and says which one describes the current code.

**What it cannot show.** Everything the first evaluation cannot, and also: how often real projects keep algorithm names in a properties file the scan can see, rather than in environment
variables, `-D` flags, a configuration server or a file outside the repository, none of which Readiness reads.
