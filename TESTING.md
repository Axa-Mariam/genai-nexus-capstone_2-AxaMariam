# Testing and validation

## Commands

From the repository root:

```powershell
python -m unittest discover -s tests
python -m compileall -q agent server tests run_tasks.py
git diff --check
```

Use the repository virtual environment when present, for example `.\.venv\Scripts\python.exe` on Windows.

## Test design

`tests/test_core.py` covers orchestration, bounded steps, configurable caps, session behavior, confirmation matching, error handling, severity correction, and post-mutation readback using mocked Gemini/MCP components. `tests/test_safety.py` covers server-side authorization decisions and fail-closed severity validation. `tests/test_production_safety_integration.py` exercises the MCP stdio server and mutation guards against temporary database copies. `tests/test_incident_evidence.py` exercises the cross-service evidence predicates. The tests patch Gemini clients and do not require live Gemini credentials or call the live evaluator.

The integration test writes to temporary copies and does not intentionally mutate the supplied source database. MCP stdio tests are not MCP Inspector testing.

## Verified on this working tree

- On 2026-12-27, `.\.venv\Scripts\python.exe -m unittest discover -s tests` passed all 196 tests.
- `python -m unittest discover -s tests -p test_core.py`: 111 passed.
- `python -m unittest discover -s tests -p test_safety.py`: 58 passed.
- `python -m unittest discover -s tests -p test_production_safety_integration.py`: 8 passed.
- The complete suite passed all 196 tests on the final run. An earlier run had a Windows file-lock `PermissionError` in the cross-process trace-writer test; that test passed when rerun alone and the subsequent full-suite run passed. This transient environment-sensitive failure is recorded rather than hidden.
- `python -m compileall -q agent server tests run_tasks.py`: passed.
- `git diff --check`: passed.

No Gemini request, MCP Inspector session, or public evaluator run was made as part of this validation. The separately reported 44.5/50 live evaluation is documented in [EVALUATION.md](EVALUATION.md) as user-provided and not verified by this test run.
