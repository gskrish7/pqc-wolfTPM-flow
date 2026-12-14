# M0 feasibility at the local pins

SUPPORTED means the pinned implementation provides the named primitive.
PARTIALLY SUPPORTED means the pieces exist but their composition needs proof.
NOT VERIFIED means evidence is missing. Reserve NOT SUPPORTED for a confirmed
absence. Application results live in [the test log](docs/TEST_REPORT.md).

## Build inputs

All three are shallow master checkouts. For each, the original clone reflog
SHA equals HEAD, local origin/master, origin/HEAD and the staged gitlink.
This is local evidence at clone time. No saved remote advertisement proves
main was absent or that the initial depth argument was exactly one. Preserve
the pins. Record any fresh branch comparison separately from historical evidence.

| Path | Upstream | SHA |
|---|---|---|
| external/wolfTPM | https://github.com/wolfSSL/wolfTPM.git | 76faa72229365544a4a6d9f905b7db18ea8cd641 |
| external/wolfssl | https://github.com/wolfSSL/wolfssl.git | 5b22a5be765db771593078c4edec8427dde07235 |
| external/nanopb | https://github.com/nanopb/nanopb.git | afd19b7e94f1bbccdfb0643c49e79659b6bf7a91 |

Run from the project root. Compare advertised refs only at dependency resolution.
Use gitlinks for normal rebuilds. Initialize missing pins with
`git submodule update --init --depth 1` once committed.

```sh
git ls-files -s external
git submodule foreach 'git remote get-url origin && git rev-parse --is-shallow-repository HEAD origin/master origin/HEAD && git reflog --format="%H %gs" | tail -1'
git submodule foreach 'git ls-remote --heads origin main master'
```

## Capability review

Paths below are relative to the corresponding external repository.
T = wolfTPM, S = wolfssl, N = nanopb. See T examples/pqc/README.md and
docs/fwtpm/usage.md, S README.md and CMakeLists.txt, N README.md and src/pb_*.c.

| Requirement | Status | Evidence and remaining proof |
|---|---|---|
| 1. TPM ML-DSA-44 creation | SUPPORTED | T examples/pqc/{mldsa_sign,pqc_ctrl}.c and examples/tls/tls_server.c use wolfTPM2_GetKeyTemplate_MLDSA and TPM_MLDSA_44. Exercise authorized objects under WOLFTPM_V185 and WOLFTPM_FWTPM. |
| 2. Root self-sign | SUPPORTED | T examples/pqc/gen_pqc_certs.c uses a software CA. S wolfcrypt/src/asn.c wc_MakeCert_ex and wc_SignCert_ex accept ML_DSA_44_TYPE. M3 root_callback verified real TPM signing with public material only in wolfCrypt. M3 pki-root persistence and OpenSSL verification passed. |
| 3. CSR construction | SUPPORTED | S wolfcrypt/src/asn.c wc_MakeCertReq_ex handles ML_DSA_44_TYPE under certificate request support. Verify SAN encoding. |
| 4. CSR signing | SUPPORTED | S asn.c calls wc_MlDsaKey_Sign or SignCtx. T src/tpm2_cryptocb.c PQC signing rejects prehash and streams SignSequenceStart/Update/Complete. M4 csr_callback verifies exact request bytes and fails without the loaded key. |
| 5. Enrollment pair | PARTIALLY SUPPORTED | N pb_encode_tag and pb_decode_tag work in the codec. TLS endpoints missing. |
| 6. Framing | PARTIALLY SUPPORTED | src/common/enrollment_wire.c passed limited fixtures. Test partial reads, duplicate fields and omitted proto3 defaults. |
| 7. Account policy | PARTIALLY SUPPORTED | proto/enrollment.proto has credentials. M5a offline policy tested. TLS bootstrap pending. |
| 8. CA issuance | SUPPORTED | T gen_pqc_certs.c separates leaf and issuer. M5a verifies issued leaves with distinct subject and issuer keys. |
| 9. TPM CertificateVerify | PARTIALLY SUPPORTED | T examples/tls/tls_server.c uses wolfSSL_CTX_use_PrivateKey_Id and crypto callbacks. Prove authorized key loading and correlate handshake to TPM activity. |
| 10. ML-DSA TLS | SUPPORTED | T examples/tls/tls_server.c selects -mldsa=44 with TLS 1.3. Test actual negotiated signature and peer validation. |
| 11. Standalone ML-KEM-512 | SUPPORTED | S wolfssl/ssl.h WOLFSSL_ML_KEM_512 = 512, src/tls.c and T examples/tls/tls_client.c. Set WOLFSSL_TLS_NO_MLKEM_STANDALONE=no. T mlkem_encap.c alone cannot prove TLS. |
| 12. ECDHE | SUPPORTED | S src/tls.c WOLFSSL_ECC_SECP256R1. Force one group per run. |
| 13. curl | NOT VERIFIED | Local curl -V identifies OpenSSL. Require M8 connection evidence for each mode. |
| 14. CMake | PARTIALLY SUPPORTED | CMake cache enables CERTGEN, CERTREQ, CERTEXT, CRYPTOCB, TLS13, MLDSA and MLKEM under WOLFSSL_ prefix. Baseline configure failure fixed in M1a. Debug and Release smoke tests pass. Verify linked features and private key IDs at runtime. |

T examples/keygen/{keygen,keyload}.c show CreateKey and LoadKey patterns.
Test ML-DSA child support before relying on these patterns. A deterministic
primary with empty auth cannot establish distinct protected identities.
See [decision register](docs/DECISIONS.md) for consequences and approvals.
