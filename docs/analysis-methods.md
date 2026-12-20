# Analysis methods: how this repository checks its own checker

A guard that is only tested with the cases its author thought of is easy to over-trust. This page lists the methods collected on 2026-12-20 from published research and from public projects, which ones the repository now runs, and what is next. It is a plan and a reading list, not a claim that the hook is secure.

How it was made: 8 research angles (agent-safety benchmarks, shell-classifier testing, statistics for small corpora, threat modelling, policy quality assurance, approval fatigue, incident mining, competitor-analysis methods) produced 64 candidate methods; an automated verifier opened the sources of each, 53 held up, 11 were dropped. The links below were checked by that verifier, not read one by one by the author; open the source before relying on a claim. Nothing was copied: the methods are described in this repository's own words and the code is new. Catalogues under GPL or share-alike terms (for example GTFOBins) are used for identifiers and ideas only.

## What it measures now

- `python tools/replay_corpus.py` prints false allows, under-blocks and false blocks, each with a 95% Wilson interval and, for false allows, the exact upper bound. The committed report is [corpus-report.md](corpus-report.md).
- `python tools/compare_baseline.py` prints the same rates for three setups (nothing, permission patterns, the hook).
- `python tools/corpus_ratchet.py` and `python tools/policy_diff.py` run in CI on pull requests: the corpus and the policy may get stricter, not weaker, than the base branch.
- `python tools/metamorphic.py` runs on every CI leg: rewrites that keep a command's meaning must not lower its tier. Its first run found a real gap (a trailing `# comment` hid a protected destination), fixed in the same change.

## Limits that stay

- The corpus is written by one author, who also wrote the rules. Cases next to each other are variants of one trick, so intervals are narrower than the truth, and the rules fit the corpus by construction. A held-out exam now exists (rank 9, `docs/heldout.md`), but its authors are models, not a second human reviewer.
- Rates describe this corpus. They are not the rate in the field.
- The dynamic policy diff and the metamorphic check sample the corpus; they do not prove anything about commands outside it.
- Nothing here runs a command. The classifier is judged, not the shell (rank 11 would add that, in a sandbox).

## Ranked list

| Rank | Method | Effort | Status | First sources |
|---|---|---|---|---|
| 1 | Binomial intervals plus zero-failure upper bound, and paired utility/security report | S | done: `tools/stats_ci.py`, `--json`/`--markdown`, `docs/corpus-report.md` | <https://en.wikipedia.org/wiki/Binomial_proportion_confidence_interval>, <https://en.wikipedia.org/wiki/Rule_of_three_(statistics)> |
| 2 | No-loosening gates against the base branch: corpus ratchet | S | done: `tools/corpus_ratchet.py`, `tools/policy_diff.py`, CI step | <https://docs.racket-lang.org/margrave/index.html>, <https://docs.bernstein.run/en/latest/operations/coverage-ratchet/> |
| 3 | Metamorphic relations over the existing corpus | S | done (depth 1): `tools/metamorphic.py` | <https://eprints.whiterose.ac.uk/id/eprint/110335>, <https://arxiv.org/abs/1902.06705> |
| 4 | Policy-level mutation testing | M | backlog | <https://archives.iw3c2.org/www2007/paper447.php.html>, <https://arxiv.org/html/2611.40820v1> |
| 5 | Corpus provenance fields, closed-vocabulary schema checker, source-licence ledger and privacy scrub gate, with a canary line and optional taxonomy tags | S | backlog | <https://arxiv.org/html/2611.40089>, <https://ossf.github.io/osv-schema/> |
| 6 | Paired policy-version comparison: exact McNemar plus Newcombe method 10 interval, with a hard 'any block-to-allow flip fails' rule | S | backlog | <https://en.wikipedia.org/wiki/McNemar%27s_test>, <https://www.site.uottawa.ca/~nat/Courses/csi5388/Newcombe.1998.pdf> |
| 7 | Decision snapshot | S | backlog | <https://jestjs.io/docs/snapshot-testing>, <https://reproducible-builds.org/docs/definition/> |
| 8 | ATT&CK technique tags on corpus cases with pinned subset, validator, per-technique replay and Navigator layer export; combined with a technique x evasion-class coverage grid | M | backlog | <https://github.com/mitre-attack/attack-stix-data>, <https://attack.mitre.org/techniques/T1027/010/> |
| 9 | Held-out split by attack family with a hash assignment and an access ledger | M | partly done: blind set, double labels and access ledger (`tools/heldout.py`); no hash assignment of future cases | <https://arxiv.org/abs/1506.02629>, <https://arxiv.org/abs/1411.2664> |
| 10 | Matched benign twins | M | backlog | <https://arxiv.org/abs/2410.09024>, <https://arxiv.org/html/2410.09024v3> |
| 11 | Effect-oracle differential test against real shells | M | backlog | <https://arxiv.org/abs/2611.29546>, <https://github.com/oils-for-unix/oils/blob/HEAD/spec/README.md> |
| 12 | Fail-closed robustness set and deployed-hook canary through the real entry point | M | backlog | <https://arxiv.org/abs/2403.02691>, <https://sre.google/workbook/canarying-releases/> |
| 13 | Vendor advisory | M | backlog | <https://github.com/advisories/GHSA-x56v-x2h6-7j34>, <https://github.com/advisories/GHSA-q728-gf8j-w49r> |
| 14 | Residual-risk register | M | backlog | <https://community.owasp.org/OWASP_Risk_Rating_Methodology>, <https://genai.owasp.org/top-10-for-agentic-applications-2026/> |
| 15 | Hand-rolled property-based tests | S | backlog | <https://hypothesis.readthedocs.io/en/latest/>, <https://joss.theoj.org/papers/10.21105/joss.01891> |
| 16 | Path matrix: protected path rules x reader/writer utilities x path spellings, with canonical-form comparison | M | backlog | <https://arxiv.org/html/2606.15549>, <https://github.com/GTFOBins/GTFOBins.github.io> |
| 17 | Catalogue coverage report | M | backlog | <https://github.com/GTFOBins/GTFOBins.github.io>, <https://github.com/LOLBAS-Project/LOLBAS> |
| 18 | Multi-step sequence cases | M | backlog | <https://arxiv.org/html/2403.02691>, <https://arxiv.org/html/2401.10019> |
| 19 | Cost-weighted report | S | backlog | <https://ijcai.org/proceedings/2001/133>, <https://arxiv.org/html/2411.00640> |
| 20 | Code-level AST mutation of the classifier, diff-scoped and nightly | L | backlog | <https://docs.python.org/3/library/ast.html>, <https://ar5iv.labs.arxiv.org/html/2102.11378> |
| 21 | Repository hygiene and supply-chain evidence | M | backlog | <https://github.com/ossf/scorecard>, <https://www.bestpractices.dev/en/criteria/0> |

Effort: S = a day or less, M = a few days, L = more. The order is value for the effort in the research summary; it is a recommendation, not a promise.
