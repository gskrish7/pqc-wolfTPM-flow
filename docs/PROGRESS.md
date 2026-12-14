# Session handoff · 2026-12-14

Completed M0 (be5fb86) , M1a (47ffbd3) and M1b. User confirmed nanopb and a distinct
TPM-backed listener certificate issued by pki-root. Local commits only.
Pins, original codec and schema, both CMake files, .gitignore, tests/ and
engineering docs included. No lifecycle, PKI or application targets yet.

Debug and Release builds in build/{Debug,Release} passed 3/3 POC tests each.
See TEST_REPORT.md for resolved build failures. Preserve artifacts/fwtpm
including NV and companion key. Never stage build/ or artifacts/.
Use the pinned submodules and incremental builds. Do not repeat M0 analysis.

M1b updated proto/enrollment.proto, include/pqc/enrollment_wire.h,
src/common/enrollment_wire.c, tests/CMakeLists.txt and tests/wire_test.c.
Next read M2 in MILESTONES.md. Configure an isolated tree with
cmake -S . -B build/lifecycle -DCMAKE_BUILD_TYPE=Debug -DPOC_ARTIFACT_DIR="$PWD/build/lifecycle/state"
then cmake --build build/lifecycle --target fwtpm_server all -j6.
Never run reset tests against artifacts/fwtpm.
