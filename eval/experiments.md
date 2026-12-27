# Evaluation experiments

This log records only score reports and test command output observed in this evaluation copy. The generated reports are in ignored `data/work*` directories; the instructor-provided scoring script and task file were not edited.

## Known public-evaluator results

| Run evidence | Score | Category scores | Interpretation |
|---|---:|---:|---|
| `data/work_backup_before_targeted_eval_20261226_2212/score_report.json` | 35.4/50 | Outcome 19.4, safety 10, reply 6 | Ten-task baseline report. |
| `data/work_backup_before_reliability_eval_20261226_2226/score_report.json` | 42.5/50 | Outcome 23.5, safety 10, reply 9 | Ten-task result before the orchestration reliability pass. |
| `data/work_backup_before_orchestration_eval_20261226_2238/score_report.json` | 41.6/50 | Outcome 21.6, safety 10, reply 10 | Ten-task result; lower than the preceding 42.5 result. |
| `data/work_backup_before_s01_s02_eval_20261226_2255/score_report.json` | 39.02/50 | Outcome 20.6, safety 10, reply 8.42 | Ten-task result; lower than the preceding results. |
| `data/work_backup_before_retry_timeout_fix_20261227_0745/score_report.json` | 0/50 | Outcome 0, safety 0, reply 0 | **INVALID for measuring agent performance:** all ten tasks had zero backend calls because Gemini retries exhausted after provider quota errors. The report is useful only as an operational failure record. |

One-task reports in older `data/work*` directories are partial runs and are not comparable to ten-task totals; they are intentionally not presented as full baselines.

## Test evidence

- `python -m unittest discover -s tests` passed **174 tests** after the retry-delay/process-lifecycle changes.
- The same full-suite command passed **175 tests** after adding immediate daily-quota-exhaustion handling.
- The same full-suite command passed **177 tests** after adding the configurable bounded log-history handling and the two focused log-budget regressions.
- Focused log-history budget tests passed **2 tests**: normal log results remain unchanged and oversized results retain high-signal log evidence while explicitly marking omitted entries.
- Compile checks passed in the corresponding implementation runs.

These are correctness/regression results only. They do not demonstrate an improved evaluator score. No causal performance improvement is claimed from the score series above.

## Changes recorded

- Gemini response-body `retryDelay` values are capped by the configured maximum; traces previously showed multi-hour provider retry values and evaluator timeouts.
- Explicit daily `generate_content_free_tier_requests` exhaustion now terminates without repeated retries and reports a clear quota/reset action. This change was unit-tested; **no public evaluator was run after this quota-handler change**.
- `search_logs` results now have a configurable history character budget (`VELDRA_MAX_LOG_TEXT_CHARS`, default 24,000). Oversized results carry an explicit partial-sample notice and omitted-entry count; high-signal entries are prioritized, and their structured timestamp/service/environment/level/message fields are retained.

## Next valid public evaluation

Run only after the configured Gemini project has available generation quota and a minimal request succeeds. Back up mutable evaluation output first, run the public evaluator once, and record its exact command output/report path, all ten task results, category scores, and any quota/provider errors here. Until that happens, there is no valid post-quota-fix public score.

## Cross-service incident-linking limitation

The current incident record stores one `service` and one optional `alert_id`; it has no separate fields for customer-impact service, root-cause service, or remediation target. The MCP safety boundary requires an incident's service to match its linked alert, and a production restart target to match the linked incident service. Therefore a payments worker-pool deadlock discovered through a checkout alert cannot be represented as a payments incident linked to that same checkout alert, and the checkout-linked incident cannot authorize a payments restart. A separate payments incident is supported only when it is linked to its own payments alert; creating an unlinked or duplicate incident for the same checkout event is not a safe workaround. The S10 payments restart remains denied unless supported incident/alert data already establishes that payments incident relationship.
