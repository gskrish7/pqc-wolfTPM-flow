# Session handoff · 2026-12-14

Completed M0 be5fb86, M1a 47ffbd3, M1b afe899e, M2 ba58e41, M3 2188189, M4 6b824d4 M5a 381736e M6 d506236 M5b df53307 and M7.
User confirmed nanopb over TLS, a separate TPM-backed listener certificate
issued by pki-root and option A (environment-only parent and role secrets).
Local checkpoints only. Keep existing artifacts/fwtpm intact.

M7 added src/https.c, www/index.html, tests/corrupt.c and updated TLS,
CMake, network tests and documentation. Both HTTPS groups and negative
tests passed. Isolated suite 12/12, Debug and Release 3/3. No curl run yet.
Next M8 tests repeatability, reprovisioning and installed curl. Port 443
may require privileges. Use an unprivileged port and curl --connect-to if
necessary. Reuse build/lifecycle. Run cmake --build build/lifecycle -j6
and ctest --test-dir build/lifecycle --output-on-failure --no-tests=error
with loopback access. Never run destructive tests on artifacts/fwtpm.
