# Session handoff · 2026-12-14

Completed M0 be5fb86, M1a 47ffbd3, M1b afe899e, M2 ba58e41 and M3.
User confirmed nanopb over TLS, a separate TPM-backed listener certificate
issued by pki-root and option A (environment-only parent and role secrets).
Local checkpoints only. Keep existing artifacts/fwtpm intact.

M3 added include/pqc/{identity,root}.h, src/common/{identity,root}.c,
src/pki-root/main.c and tests/provision_test.c. Updated lifecycle, tests,
CMake and documentation. Persistent real fwTPM root verified independently.
Isolated suite passed 6/6 and Debug/Release 3/3 each. See TEST_REPORT.md.
Listener issuance, device CSR, enrollment and HTTPS pending.

Next read M4 in MILESTONES.md. Reuse the role store and callback with
PQC_DEVICE_AUTH. Enable WOLFSSL_ALT_NAMES consistently across the ABI.
Run cmake --build build/lifecycle -j6 then ctest --test-dir build/lifecycle
-L M4 --no-tests=error --output-on-failure and again without -L M4.
Never run the destructive suite outside its dedicated binary-tree fixture.
