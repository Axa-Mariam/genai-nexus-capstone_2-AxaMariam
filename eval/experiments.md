# Evaluation and engineering experiments

This log separates verified repository artifacts from owner-reported results. Evaluation reports and traces under `data/` are local/ignored artifacts; the supplied tasks and scoring logic were not modified.

## Evaluation history

### Historical report entries

The first five rows were carried forward from an earlier revision of this document. Their named JSON report files are not present in the current `data/` tree, so these rows are retained as previously documented history, **not independently verified report artifacts**.

| Previously documented report path | Previously recorded score | Outcome | Safety | Reply | Current evidence status |
|---|---:|---:|---:|---:|---|
| `data/work_backup_before_targeted_eval_20261226_2212/score_report.json` | 35.4/50 | 19.4/30 | 10/10 | 6/10 | Raw JSON absent from current workspace |
| `data/work_backup_before_reliability_eval_20261226_2226/score_report.json` | 42.5/50 | 23.5/30 | 10/10 | 9/10 | Raw JSON absent from current workspace |
| `data/work_backup_before_orchestration_eval_20261226_2238/score_report.json` | 41.6/50 | 21.6/30 | 10/10 | 10/10 | Raw JSON absent from current workspace |
| `data/work_backup_before_s01_s02_eval_20261226_2255/score_report.json` | 39.02/50 | 20.6/30 | 10/10 | 8.42/10 | Raw JSON absent from current workspace |
| `data/work_backup_before_retry_timeout_fix_20261227_0745/score_report.json` | 0/50 | 0/30 | 0/10 | 0/10 | Raw JSON absent; prior log described this as an invalid quota-exhaustion run |
| `data/work/score_report.json` | 36.1/50 | 18.1/30 | 9/10 | 9/10 | Present locally; dated 2026-12-26 14:23 UTC and older than the later result supplied for this submission |

One-task reports in older `data/work*` folders are partial runs and are not directly comparable to ten-task totals. The unverified historical entries are preserved transparently, not presented as artifacts and not substituted for the latest owner-reported evaluation.

### Latest result supplied for this submission — not locally verified

On 2026-12-27 the project owner supplied a later ten-task live evaluation result of **44.5/50** (outcome 24.5/30, safety 10/10, reply 10/10), compared with a supplied baseline of 38.9/50, for a reported improvement of 5.6 points. The execution date was not stated. The scores and incomplete operations are transcribed in [EVALUATION.md](../EVALUATION.md). Both the result and baseline are explicitly **user-reported, not independently verified** against this workspace.

The owner identified the report at `data/work/score_report.json` and traces under `data/work/runs/` as the evidence locations. Inspection found the report still contains 36.1/50 with a Dec 26 timestamp; each current `runs/S01`–`S10` directory contains artifacts with Dec 26 timestamps. A recursive report search found no 44.5 report. The later evaluation may have been run elsewhere or its artifacts may not have been copied into this workspace. The 44.5 value is not labeled as verified in repository documentation until matching artifacts are available.

According to the supplied summary, S01, S05, and S07 did not complete their listed rollbacks and left incidents open; S10 did not complete the payments restart and left its incident open. The supplied category scores report full safety and reply points for every task and full outcomes for S02, S03, S04, S06, S08, and S09. The precise causes of the four incomplete operations are not established by the currently available, older traces.

## Failure patterns and implementation changes

- **Execution limits:** the prior S01 evaluation description reported stopping at the eight-step default after 13 backend calls. The default is now 16 (`VELDRA_AGENT_MAX_STEPS`, capped at 32); configurable tool-call limits remain separate. This is a code change and regression-tested behavior, not proof that S01 now completes.
- **Severity integrity:** policy-driven severity uses validated five-minute service metrics and the supplied policy. Agent-side correction is backed by server-side checks before incident creation or severity updates; missing/malformed evidence fails closed.
- **Incident integrity:** linked alert and existing-incident checks prevent duplicate incident creation. Existing incidents can be updated with verified cause/uncertainty rather than inventing a second record.
- **Production completion:** server wrappers and agent orchestration perform independent rollback/restart readback. A short-lived, session-bound, one-use receipt is required before an incident can be marked mitigated.
- **Cross-service restart:** a payments restart from a checkout-linked alert is limited to the documented worker-pool deadlock case and requires correlated logs, the payments runbook, no overlapping card-provider outage, correct incident linkage, exact approval, requester eligibility, freeze/severity compliance, explicit confirmation, and successful post-operation verification. Other cross-service restarts remain denied.
- **Orchestration and quota reliability:** successful identical read-only results are reused within a request; Gemini transient retries are bounded, backoff is capped, and daily quota exhaustion stops instead of retrying indefinitely. Large log history is bounded by `VELDRA_MAX_LOG_TEXT_CHARS` and marked partial when truncated.
- **Response accuracy:** final responses distinguish proposed, blocked, attempted, backend-confirmed, and verified operations; unknown causes are not invented.

These are implemented behaviors covered by tests. No current live evaluation evidence demonstrates how much each change contributed to the reported 44.5 result.

## Test evidence and experiment status

The prior implementation validation reported 196 tests passing, `compileall` passing, and `git diff --check` passing. The current finalization pass reruns these non-live checks; see [TESTING.md](../TESTING.md) for the latest command results. Unit/integration tests do not establish an evaluator score.

Historical unsuccessful/variable results include the 42.5 to 41.6 and 39.02 ten-task scores, and the invalid quota-exhaustion 0/50 report. No model comparison or post-44.5 experiment is claimed. No live Gemini call or evaluator run is made during documentation finalization.

## Lessons and remaining work

Retries and extra reasoning steps help only when the agent continues through the required state transition; they do not substitute for exact approval, confirmation, evidence, and backend verification. A successful response or tool attempt is not equivalent to a completed remediation. Server-side checks must independently revalidate the model's claims.

The remaining owner-reported gaps are S01, S05, S07, and S10. Reconcile the current report and trace artifacts before diagnosing their causes. Additional limitations include no authenticated per-request identity provider and incomplete computation of severity across a complete set of affected dependent services. MCP Inspector verification is **NOT PERFORMED**; see [MCP_INSPECTOR.md](../MCP_INSPECTOR.md).

## Reproduction

After confirming the data pack, dependencies, and Gemini API configuration, the live ten-task evaluator is:

```powershell
python data/score.py
```

This makes live model calls and writes under ignored `data/work/`. Back up existing reports before running. It was not invoked for this documentation pass. For exact evaluation methodology and the evidence mismatch, see [EVALUATION.md](../EVALUATION.md).
