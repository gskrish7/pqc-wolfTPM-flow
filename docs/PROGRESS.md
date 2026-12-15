# Session handoff · 2026-12-15

## Current handoff

Documentation refresh only. Updated the project prompt, README and six
engineering documents to cover the validated trace, its limits and regression
steps. No runtime changes or new blockers. For a new request, start with
the resume checklist below. For trace work use the
[regression procedure](MILESTONES.md#demo-trace-regression).

Local links, README log filtering and Git whitespace checks passed.
No runtime tests rerun for the documentation refresh.

## Demo tracing · 20e1003

M0–M10 remain complete. Updated tests/run_demo.sh, tests/network_test.c,
include/pqc and src tracing and call sites, README and test report.
The first regression run failed during curl retry cleanup. After allowing
server shutdown and separating curl diagnostics, all 14 tests and the live
demo passed. No pending fix. To reproduce, run `./tests/run_demo.sh --tests`
and inspect the newest logs/*.log for paired calls by family and process.
External CLI internals remain outside trace coverage.

**M0 through M10 are implemented and validated locally.** No pending
implementation step or approval. No pushes. Use `git log --oneline` for
the checkpoints. M10 is 87a4fd4. The approved design
uses nanopb over TLS, a separate TPM-backed enrollment listener issued by
pki-root, and option A (distinct environment-provided authorization secrets).

| Checkpoint | Scope |
|---|---|
| M0 be5fb86 | Requirements, feasibility and plan |
| M1a 47ffbd3, M1b afe899e | Pinned C builds and bounded wire protocol |
| M2 ba58e41 | Isolated lifecycle, cleanup and reset |
| M3 2188189, M4 6b824d4 | TPM-backed root and CSR |
| M5a 381736e, M6 d506236, M5b df53307 | Policy, peer validation, online enrollment |
| M7 7a22902, M8 eed520e | Authenticated HTTPS, repeatability and curl |
| M9 97fe554 | Sanitizers, threat review and timing |
| M10 | README, presets, project index, ignore rules, evidence and handoff |

## Resume without rebuilding dependencies

1. Run git status -sb and git submodule status. Preserve user changes,
   editor recovery files and existing artifacts/fwtpm. Read [decisions](DECISIONS.md)
   and the affected [milestone](MILESTONES.md) before making changes.
2. Reuse build/lifecycle. If absent run cmake --preset isolated. Build with
   cmake --build --preset isolated and use ctest --preset isolated -L M7
   for HTTPS or substitute the active label. The complete run is
   ctest --preset isolated. It requires loopback and resets only the
   disposable fixture. Keep suites serial. See [README](../README.md)
   for manual CLI commands and other presets.
3. Update [test evidence](TEST_REPORT.md) and this file after further work.
   Stage explicit project files only. The sandbox can require separate
   permission for local Git metadata and sockets.

## Evidence and limitations

Debug and Release passed 3/3 each. Isolated and ASan/UBSan passed 14/14
each. Fresh local checkout reproduced Debug, Release and isolated results.
The standalone ML-KEM and P-256 reference handshakes both passed with
TPM ML-DSA-44. curl requires --curves MLKEM512 for standalone ML-KEM on
this host. Default group negotiation failed with curl exit 35. Binding
443 was denied, so the test used --connect-to with port 18444. Release
has an upstream nanopb unused-variable warning. Historical upstream branch
advertisements were unavailable. See [feasibility](../FEASIBILITY_REPORT.md)
and the [security review](ARCHITECTURE.md) for scope and residual risks.

## Post-M10 demo runner

Added tests/run_demo.sh and updated README, this handoff and TEST_REPORT.
Use ./tests/run_demo.sh for a live run or ./tests/run_demo.sh --tests for
the suite and demo. Both passed. Keep build/run-demo/state reserved for
the runner. Its disposable credentials cannot be recovered after exit.

The runner now lives in tests/ and the empty singular directory was removed.
README, .gitignore and test evidence reflect the new location. Each demo logs
verbose progress and public OpenSSL dumps in logs/<UTC timestamp>.log.
The relocated --tests run and transcript verification passed.
