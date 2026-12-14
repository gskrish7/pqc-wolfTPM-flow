# Session handoff · 2026-12-14

Completed M0 be5fb86, M1a 47ffbd3, M1b afe899e and M2 (see git log -1).
Approved nanopb/TLS and a distinct listener certificate issued by pki-root.
All checkpoints local. Scope and assumptions in DECISIONS.md. No PKI,
enrollment applications or HTTPS yet.

M2 added include/pqc/lifecycle.h, src/common/lifecycle.c, src/environment.c,
tests/lifecycle_test.c, src and tests CMake rules and updated engineering
docs. Debug/Release passed 3/3 each. build/lifecycle passed 4/4 including
real fwTPM restart and destructive reset. See TEST_REPORT for resolved
failures. Never run destructive tests on artifacts/fwtpm or commit secrets.

## Next

1. Run git status -sb and git log -4 --oneline. Reuse build/lifecycle and
   pinned submodules. Read M3 in MILESTONES.md. Confirm authorization secret
   source before persisting keys. M4 shares this decision. No software CA.
2. Reuse the authorized child creation pattern in tests/lifecycle_test.c.
   Separate parent and role secrets, persist only protected blobs, verify
   reload and public key association. Probe wc_MakeCert_ex and wc_SignCert_ex
   through T src/tpm2_cryptocb.c with only public material in wolfCrypt.
   Verify actual TPM signing and failure when the signer is unavailable.
3. Run cmake --build build/lifecycle -j6 and
   ctest --test-dir build/lifecycle --output-on-failure --no-tests=error.
   Add and run M3 targeted tests before checkpoint. Follow M4 next.
