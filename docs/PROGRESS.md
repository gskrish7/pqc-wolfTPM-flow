# Session handoff · 2026-12-14

**Completed** M0 validated. Protocol and bootstrap approved in DECISIONS. Next M1a.

**Baseline** main at a4e6e04. Existing staged .gitmodules and three gitlinks
are user work. Existing untracked root and src CMakeLists.txt, proto/enrollment.proto,
include/pqc/enrollment_wire.h and src/common/enrollment_wire.c are partial M1.
Preserve build/ and artifacts/fwtpm/ including NV and its secret companion key.
Do not stage generated files. No lifecycle helpers, policy, apps or tests yet.

**This session** Replaced .pqc-wolfTPM-flow.md with an index, carried the
technical contract into docs/REQUIREMENTS.md and added FEASIBILITY_REPORT.md,
docs/ARCHITECTURE.md, docs/MILESTONES.md, docs/DECISIONS.md,
docs/TEST_REPORT.md and this file. Generated diagnostic files in build/review/.
No application or dependency edits.

**Evidence** [Test report](TEST_REPORT.md) records passing local pin, syntax
and limited wire checks, failed default configuration and untested TPM/TLS.
See [feasibility](../FEASIBILITY_REPORT.md) for source paths and exact pins.
Do not repeat unchanged source review. Existing caches are not acceptance proof.

## Resume

1. Independent M1a work can use the existing pins regardless of bootstrap.
   Fix premature references in both CMake files, add tests/CMakeLists.txt
   and a real dependency smoke test. Protect build/ and artifacts/ from Git.
   Run [M1a commands](MILESTONES.md) in Debug and Release and build
   fwtpm_server. Record runtime results and regression outcome before commit.
2. Follow M1b then M2. Do not reset the original simulator state.
