# Session handoff · 2026-12-14

Completed M0 be5fb86, M1a 47ffbd3, M1b afe899e, M2 ba58e41 M3 2188189 and M4.
User confirmed nanopb over TLS, a separate TPM-backed listener certificate
issued by pki-root and option A (environment-only parent and role secrets).
Local checkpoints only. Keep existing artifacts/fwtpm intact.

M4 updated CMake, include/pqc/{root,identity,wolf_options}.h, shared root,
identity and lifecycle code, pki-root, tests and engineering docs. Added
src/enrollment-client/main.c --csr-only. M4 passed 2/2, isolated suite
8/8 and Debug/Release 3/3 each. See TEST_REPORT.md for upstream warning.
No issuance or network code yet.

Next read M5a in MILESTONES.md. Reuse M3 root signing and M4 CSR validation.
Enforce explicit account policy and reconstruct subject and leaf extensions.
Run cmake --build build/lifecycle -j6 and ctest --test-dir build/lifecycle
-L M5a --no-tests=error --output-on-failure then repeat without -L M5a.
Keep destructive tests in the isolated fixture. M6 follows before networking.
