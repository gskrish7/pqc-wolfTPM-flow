# Session handoff · 2026-12-14

Completed M0 be5fb86, M1a 47ffbd3, M1b afe899e, M2 ba58e41, M3 2188189, M4 6b824d4 M5a 381736e and M6.
User confirmed nanopb over TLS, a separate TPM-backed listener certificate
issued by pki-root and option A (environment-only parent and role secrets).
Local checkpoints only. Keep existing artifacts/fwtpm intact.

M6 added include/pqc/peer.h and src/common/peer.c and extended the issuance
fixture, CMake and docs. Targeted peers passed with real CA chains. Isolated
suite 10/10, Debug/Release 3/3. See TEST_REPORT for negative coverage.
No network handshake yet.

Next M5b requires a separate listener identity issued by pki-root and
trusted local root distribution. Keep the enrollment service DNS identity
distinct from the device's localhost/IP names. Verify the TLS peer before
sending credentials. Reuse the offline issuer and bounded codec. Run
cmake --build build/lifecycle -j6 and ctest --test-dir build/lifecycle
-L M5b --no-tests=error --output-on-failure then full CTest.
