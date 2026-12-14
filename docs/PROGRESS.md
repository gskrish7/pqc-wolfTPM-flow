# Session handoff · 2026-12-14

Completed M0 be5fb86, M1a 47ffbd3, M1b afe899e, M2 ba58e41, M3 2188189, M4 6b824d4 and M5a.
User confirmed nanopb over TLS, a separate TPM-backed listener certificate
issued by pki-root and option A (environment-only parent and role secrets).
Local checkpoints only. Keep existing artifacts/fwtpm intact.

M5a added include/pqc/issuance.h, src/common/issuance.c and
tests/issuance_test.c. Updated root code, CMake and docs. Issuance and
negative policy tests pass. Isolated regressions 9/9, Debug and Release
3/3 each. No network code yet.

Next M6 requires trust, constraints, SAN and key checks on fresh M5a fixtures.
Reuse build/lifecycle. Run cmake --build build/lifecycle -j6 and
ctest --test-dir build/lifecycle -L M6 --no-tests=error --output-on-failure
then full CTest. Keep destructive tests in the isolated fixture. M5b follows.
