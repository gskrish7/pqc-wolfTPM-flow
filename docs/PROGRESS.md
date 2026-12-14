# Session handoff · 2026-12-14

Completed M0 be5fb86, M1a 47ffbd3, M1b afe899e, M2 ba58e41, M3 2188189, M4 6b824d4 M5a 381736e M6 d506236 M5b df53307 M7 7a22902 and M8.
User confirmed nanopb over TLS, a separate TPM-backed listener certificate
issued by pki-root and option A (environment-only parent and role secrets).
Local checkpoints only. Keep existing artifacts/fwtpm intact.

M8 updated tests/network_test.c, tests/CMakeLists.txt and evidence. Repeated
fresh and warm scenarios passed. curl needs --curves MLKEM512 for standalone
ML-KEM. Port 443 denied, used --connect-to with 18444. Isolated 13/13,
Debug and Release 3/3. See TEST_REPORT.md.
Next M9 sanitizer, threat review and timing runs, then M10 reproduction.
Keep build/lifecycle for isolated tests and use a separate build/sanitize
tree with POC_ARTIFACT_DIR="$PWD/build/sanitize/state". Never reset artifacts/fwtpm.
