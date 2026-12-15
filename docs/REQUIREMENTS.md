# Project: wolfTPM + wolfSSL — ML-DSA-44 PKI with Nanopb Enrollment and PQC TLS 1.3

This is the original technical contract. Section 15 records the approved refinements and takes precedence over earlier process gates. Use [MILESTONES](MILESTONES.md) for implementation order and [DECISIONS](DECISIONS.md) for open questions. Requirements describe targets, not test results.

# 1. Objective

Build an end-to-end post-quantum PKI and HTTPS demonstration using:

- wolfTPM and fwTPM software TPM.
- wolfSSL and wolfCrypt.
- ML-DSA-44 for PKI signatures and TLS server authentication.
- ML-KEM-512 or ECDHE for TLS key exchange.
- A project-specific certificate enrollment protocol using nanopb and the Protocol Buffers wire format over TLS.
- C applications.
- CMake build system.

All application code must be written in C.

All project-generated TPM state and related artifacts must remain inside the project workspace.

The demonstration must show actual TPM-backed ML-DSA-44 signing, not a software-only approximation.

# 2. TPM environment and reset requirements

Use wolfTPM with its fwTPM software implementation.

This is not intended to use a physical TPM.

Understand the distinction:

- wolfTPM is the TPM client library.
- fwTPM is the software TPM implementation.
- wolfCrypt provides cryptographic functionality used by the software TPM.

Manage every third-party source repository used by the project as a Git submodule under `external/<repository>`; do not use ad hoc clones or system-installed copies as the project dependency source. Required repositories include:

| Repository | Upstream | Submodule path | Purpose |
|---|---|---|---|
| wolfTPM | `https://github.com/wolfSSL/wolfTPM.git` | `external/wolfTPM` | TPM client and fwTPM sources |
| wolfSSL | `https://github.com/wolfSSL/wolfssl.git` | `external/wolfssl` | TLS and wolfCrypt |
| nanopb | `https://github.com/nanopb/nanopb.git` | `external/nanopb` | C protobuf wire-format runtime |

For each repository, shallow-clone depth 1 from its upstream `main` branch, or `master` if that repository has no `main` branch. Verify that the checked-out commit matches the commit advertised by the selected upstream branch at dependency resolution time. Record the repository URL, selected branch, commit SHA, and verification method in the feasibility report and build documentation. Pin submodule gitlinks to those commit SHAs so later branch movement does not change an existing checkout. Do not substitute a release tag for the requested branch checkout.

Use only C application code and C libraries. Do not add or build C++ frameworks or compilers. Keep the `.proto` schema as the wire-format contract and implement its bounded request/response codec against nanopb's C runtime; test the resulting bytes against fixed protobuf wire-format fixtures.

Investigate wolfSSL dependency management and choose a reproducible build from the pinned submodule commits compatible with wolfTPM.

## Reset behavior

This is a proof-of-concept demonstration. Every demonstration run should be capable of starting with a fresh environment, including destructive removal of project-generated keys and TPM state.

Implement two explicit operations:

1. `--clean-artifacts`
   - Remove generated project certificates, keys, CSRs, blobs, metadata, and logs.
   - Preserve source code, submodules, build dependencies, and configuration.

2. `--reset-fwtpm`
   - Stop the project-owned fwTPM process.
   - Reinitialize its project-local state, including destroying all project-owned TPM objects and simulator state.
   - Start a fresh software TPM instance.
   - Ensure all simulator state files remain inside the project workspace.

The reset must not affect other TPM simulators or unrelated user files.

Do not perform a physical TPM clear.

Document which files and TPM objects are removed by each operation.

# 3. Proposed project structure

```text
pqc-tpm-https/
│
├── CMakeLists.txt
├── CMakePresets.json
├── README.md
├── DESIGN.md
├── FEASIBILITY_REPORT.md
│
├── external/
│   └── wolfTPM/
│
├── src/
│   ├── common/
│   ├── pki-root/
│   ├── enrollment-server/
│   ├── enrollment-client/
│   ├── https-server/
│   └── https-client/
│
├── include/
│
├── scripts/
│
├── build/
│
├── artifacts/
│   ├── fwtpm/
│   ├── pki-root/
│   ├── enrollment-server/
│   ├── enrollment-client/
│   ├── server/
│   └── logs/
│
└── www/
    └── index.html
```

Refine the structure if necessary.

All TPM state, keys, key blobs, certificates, CSRs, and related metadata must be isolated under this project.

# 4. PKI-Root application

Create a C application called `pki-root`.

Its responsibility is to initialize a fresh PKI and create an ML-DSA-44 root CA.

Expected workflow:

1. Clean project-generated artifacts.
2. Reset the isolated fwTPM state when explicitly requested.
3. Initialize wolfTPM communication with fwTPM.
4. Verify TPM ML-DSA-44 capabilities.
5. Generate the ML-DSA-44 root CA key using wolfTPM.
6. Keep the root private key TPM-protected.
7. Obtain the corresponding public key.
8. Generate a self-signed X.509 root CA certificate.
9. Sign the root certificate using the TPM-backed ML-DSA-44 private key.
10. Store the public root certificate and required TPM metadata under `artifacts/pki-root/`.

Use wolfSSL certificate-generation APIs and wolfTPM signing integration.

Investigate whether wolfSSL certificate-generation APIs can use the wolfTPM ML-DSA signing callback for self-signing.

Do not export the root private key into PEM.

If a required API is missing, report the precise limitation and propose an alternative before implementing a workaround.

# 5. Nanopb enrollment server application

pki-root shall issue a distinct TPM-backed ML-DSA-44 enrollment listener certificate. Install the public root locally through trusted setup before enrollment.

Implement a project-specific enrollment server in C using wolfSSL and nanopb. This is not EST and must not claim RFC 7030 compatibility. Use the protobuf wire format defined by the `.proto` schema and a bounded codec implemented against nanopb's C runtime. Do not use `protoc`, protobuf-c, gRPC, or C++ libraries.

Use TLS for the transport and wolfSSL for TLS and certificate operations. Use a four-byte big-endian length prefix followed by one protobuf-wire-format request and response over each TLS connection. Define protocol versioning, maximum message sizes, error codes, and connection behavior. Do not add HTTP or gRPC.

Define at least these protobuf messages:

- `EnrollmentRequest`: protocol version, DER-encoded PKCS#10 CSR, and demo authentication credentials.
- `EnrollmentResponse`: protocol version, result/error code, diagnostic text safe for clients, and DER-encoded issued X.509 certificate on success.

Expected behavior:

1. Start a TLS listener.
2. Authenticate enrollment clients using configurable demo username/password credentials inside the TLS-protected protobuf exchange.
3. Accept and parse the DER-encoded PKCS#10 CSR.
4. Verify the CSR signature; reject invalid signatures. Treat this as proof of possession of the CSR private key, not as client authorization.
5. Verify the public key algorithm is ML-DSA-44.
6. Authorize the requested subject and SAN against an explicit issuance policy associated with the authenticated demo account.
7. Sign the issued certificate using the ML-DSA-44 TPM-backed root CA key.
8. Return the issued certificate in the protobuf response.
9. Record successful and rejected enrollment requests without logging credentials or private material.

Use a configurable default username and password for the demonstration. Allow overriding them through environment variables or command-line options. Never transmit credentials outside TLS, do not print passwords in logs, and identify the defaults as demo-only.

The server must authenticate to the client through TLS. The client must validate the server certificate chain and identity before sending credentials or a CSR. Define how the enrollment server obtains its TLS certificate and how the client bootstraps trust without a circular provisioning dependency.

# 6. Nanopb enrollment client application

Implement a nanopb enrollment client in C using wolfSSL and the nanopb C runtime.

Its responsibilities:

1. Initialize wolfTPM.
2. Generate an ML-DSA-44 private/public key pair using wolfTPM.
3. Keep the private key TPM-protected.
4. Generate an X.509 PKCS#10 CSR.
5. Sign the CSR using the TPM-backed ML-DSA-44 key.
6. Encode the CSR as DER in the protobuf enrollment request.
7. Connect to the enrollment server over TLS.
8. Verify the server's certificate chain and identity.
9. Authenticate using the configured demo credentials inside the TLS-protected protobuf exchange.
10. Submit the enrollment request using the documented protobuf framing and schema.
11. Receive and decode the protobuf response containing the issued certificate.
12. Parse and validate the issued certificate.
13. Verify that its public key corresponds to the generated TPM key.
14. Save the certificate and associated TPM metadata under `artifacts/enrollment-client/`.

Use an identity such as:

```text
CN=server-01
SAN=IP:127.0.0.1
SAN=DNS:localhost
```

The server must apply its own certificate issuance policy rather than blindly accepting arbitrary CSR attributes.

# 7. HTTPS server application

Develop a C HTTPS server using wolfSSL.

The server must use the identity generated by nanopb enrollment.

Expected startup workflow:

1. Initialize wolfTPM.
2. Check whether the server identity and certificate exist.
3. If absent or invalid, invoke the enrollment client provisioning workflow.
4. Load the issued ML-DSA-44 certificate.
5. Associate it with the corresponding TPM-protected private key.
6. Start the TLS 1.3 HTTPS listener.
7. Serve `www/index.html`.

The server's TLS CertificateVerify signature must be generated using the TPM-backed ML-DSA-44 key through the wolfTPM integration.

Do not export the server private key into PEM.

Do not claim TPM-backed signing unless the actual TLS handshake invokes the TPM.

# 8. TLS 1.3 authentication and key exchange

The TLS server must support:

**Authentication**

- ML-DSA-44.

**Key exchange**

- Option A: ML-KEM-512.
- Option B: ECDHE.

Implement the two key-exchange modes independently.

Example configuration:

```bash
./https-server --key-exchange ml-kem-512
```

```bash
./https-server --key-exchange ecdhe
```

For ECDHE, document the selected group.

For ML-KEM, investigate wolfSSL's standalone ML-KEM TLS support and required build options.

Verify that the exact ML-KEM-512 group is available in the selected wolfSSL version.

Do not confuse standalone ML-KEM with hybrid ECDHE + ML-KEM.

If the selected version supports hybrid groups but not standalone ML-KEM, report that difference and ask me before changing the requirement.

## TLS authentication verification

The client must perform all of the following:

1. Validate the root CA trust chain.
2. Validate the server certificate validity and constraints.
3. Verify the server's SAN against the requested hostname/IP.
4. Extract the ML-DSA-44 public key from the validated leaf certificate.
5. Verify the TLS CertificateVerify signature using that public key.
6. Confirm that the corresponding private-key signing operation occurred through wolfTPM.

Explain the distinction between certificate-chain validation and TLS CertificateVerify verification.

# 9. HTTPS client and curl interoperability

Create a wolfSSL-based C HTTPS client as the reference client.

It must:

- Trust the generated root CA certificate.
- Connect to `https://127.0.0.1/index.html`.
- Enforce TLS 1.3.
- Verify the certificate chain.
- Verify IP SAN.
- Verify ML-DSA-44 server authentication.
- Report the negotiated key-exchange group.
- Report the negotiated cipher suite.
- Report TLS version and signature algorithm.

Also test curl:

```bash
curl -v \
    --cacert artifacts/pki-root/root-ca.crt.pem \
    https://127.0.0.1/index.html
```

Investigate curl's actual TLS backend.

If the installed curl cannot negotiate ML-DSA-44 authentication or ML-KEM-512:

- Explain the precise limitation.
- Determine whether a wolfSSL-backed curl build is feasible.
- Do not report a conventional TLS handshake as a successful PQC handshake.
- Keep the wolfSSL C client as the reference interoperability test.

The final report must clearly distinguish:

- Successful certificate parsing.
- Successful certificate-chain verification.
- Successful TLS 1.3 negotiation.
- Successful ML-DSA-44 CertificateVerify.
- Successful ML-KEM-512 or ECDHE key exchange.

# 10. Build configuration

Use CMake for all project applications.

Provide independent CMake targets:

- `pki-root`
- `enrollment-server`
- `enrollment-client`
- `https-server`
- `https-client`

Include:

- Common wolfSSL utility library.
- wolfTPM integration library.
- CMake options for TPM integration.
- Debug and Release configurations.
- Compiler warnings.
- Reproducible dependency versions and configuration.
- A documented build sequence.

The wolfSSL configuration must include the features required for:

- ML-DSA.
- ML-KEM.
- TLS 1.3.
- wolfTPM integration.
- PKI certificate generation.
- Private-key callbacks.
- Standalone ML-KEM TLS groups, if required.

## POC integration scope

Keep the five required CMake targets (`pki-root`, `enrollment-server`, `enrollment-client`, `https-server`, `https-client`), but implement shared TPM, X.509, nanopb, and TLS behavior in common C libraries. The application targets should remain thin entry points around that shared code.

The custom enrollment protocol is a single request and response per TLS connection, with a four-byte length prefix, protobuf wire format encoded and decoded using nanopb's C runtime, bounded message size, and documented error codes. Do not build a general RPC framework, HTTP layer, gRPC service, retries, or protocol negotiation beyond a version field.

Build only the wolfSSL, wolfTPM, fwTPM, and nanopb C runtime needed by these targets. Do not make the POC build depend on the upstream projects' full example or test suites or on C++ tools.

Tests should focus on this POC's protocol framing and validation, issuance policy, certificate/key association, and the end-to-end TLS/enrollment path. For curl, report the installed backend and result; do not expand scope to build a custom curl unless separately approved.

Inspect the wolfTPM and wolfSSL documentation and examples before selecting build flags.

Do not assume that installing wolfSSL with default configuration is sufficient.

# 11. Existing wolfTPM examples to investigate

Before designing custom functionality, inspect these examples:

- `examples/pqc/gen_pqc_certs`
- `examples/pqc/pqc_ctrl`
- `examples/pqc/mldsa_sign`
- `examples/pqc/mlkem_encap`
- `examples/tls/tls_server`
- `examples/tls/tls_client`
- `examples/keygen/keygen`
- `examples/keygen/keyload`

Investigate the documented PQC TLS 1.3 implementation:

- TPM-backed ML-DSA CertificateVerify signing.
- ML-KEM TLS key exchange.
- wolfSSL crypto callback.
- TPM key identity and loading.
- Certificate-to-TPM-key association.

Reuse supported interfaces where practical.

Do not copy example code blindly. Understand its assumptions, particularly deterministic primary keys, empty authorization values, and software-generated CA keys.

The final implementation should use project-managed TPM objects and controlled authorization rather than relying on reproducible unauthenticated primary keys.

# 12. Technical review and feasibility gate

Before implementation, produce `FEASIBILITY_REPORT.md`.

Assess:

1. TPM-backed ML-DSA-44 root key generation.
2. TPM-backed ML-DSA-44 root certificate self-signing.
3. TPM-backed ML-DSA-44 CSR generation.
4. TPM-backed CSR proof-of-possession signing.
5. Nanopb enrollment server/client feasibility using wolfSSL and the C runtime.
6. Message framing, schema compatibility, and malformed-message handling.
7. Demo credential authentication and authorization over TLS, including account-to-SAN issuance policy.
8. TPM-backed root CA certificate issuance.
9. TPM-backed TLS server CertificateVerify signing.
10. ML-DSA-44 TLS 1.3 authentication.
11. ML-KEM-512 standalone TLS key exchange.
12. ECDHE TLS key exchange.
13. curl interoperability.
14. CMake integration and reproducibility.

Use the following statuses:

- SUPPORTED
- PARTIALLY SUPPORTED
- NOT SUPPORTED
- NOT VERIFIED

For every status, provide source references, API names, build options, or test evidence.

Identify any requirement that cannot be met by the selected, pinned wolfSSL/wolfTPM/nanopb versions.

Do not assume that the documented example automatically supports every feature in this proposed architecture.

# 13. Requirement refinement gate

Review the entire architecture critically.

Identify:

- Incorrect technical assumptions.
- Missing custom nanopb protocol details.
- Trust bootstrap issues.
- Authentication and authorization gaps.
- Certificate issuance policy requirements.
- Root CA signing integration limitations.
- TPM object lifecycle issues.
- TLS interoperability risks.
- Missing test cases.
- Security weaknesses in default demo credentials.

For every issue, explain:

1. Original requirement.
2. Technical concern.
3. Consequence.
4. Recommended correction.
5. Whether my approval is needed.

Ask only questions that cannot be answered by inspecting source code or testing the environment.

Stop before implementation if a major architectural decision remains unresolved.

# 14. Demonstration sequence (runtime only)

The intended workflow is:

```text
1. Reset project artifacts and fwTPM state
                  |
                  v
2. Start fwTPM
                  |
                  v
3. Run PKI-Root
   Generate TPM-backed ML-DSA-44 root CA
                  |
                  v
4. Start Enrollment Server
   TLS + nanopb authentication and enrollment
                  |
                  v
5. Start HTTPS Server
   If its identity is missing, it invokes the enrollment client workflow
                  |
                  v
6. Enrollment Client provisions the server identity
   Generate TPM-backed ML-DSA-44 key
   Generate CSR
   Submit via the nanopb enrollment protocol
                  |
                  v
7. Enrollment Server validates CSR
   Signs certificate using root CA
                  |
                  v
8. Enrollment Client receives certificate
   Validates certificate and TPM key association
                  |
                  v
9. HTTPS Server starts TLS 1.3
   ML-DSA-44 authentication
                  |
                  v
10. curl / wolfSSL client connects
    Verify root CA and server identity
    Test ML-KEM-512
    Test ECDHE
                  |
                  v
11. Capture verbose handshake results
```

Review and correct this flow where necessary.

# 15. Feasibility-adjusted acceptance criteria

The feasibility report must classify every proposed capability using the statuses above. Revise any unsupported item to a specific feasible alternative and do not claim unsupported capability as delivered. The user has authorized implementation with the explicit revisions in the conversation: custom nanopb protocol instead of EST, verify the CSR signature, C-only dependencies/frameworks, and POC-only destructive reset. Continue implementation under those constraints rather than blocking on the superseded approval gate.

After that approval, the project is accepted only when it meets the revised criteria, including:

- All applications are implemented in C.
- CMake builds all targets.
- wolfTPM is a shallow Git submodule.
- wolfTPM, wolfSSL, and nanopb are Git submodules under `external/`, shallow-cloned from their upstream main/master branches, with verified commit SHAs recorded and pinned as submodule gitlinks.
- fwTPM state is isolated inside the project.
- The explicit destructive reset removes and recreates project-owned fwTPM state and objects; cleanup scope is documented.
- Root CA ML-DSA-44 private key is TPM-backed.
- Root CA certificate is self-signed through the TPM-backed key.
- Enrollment uses the documented project-specific nanopb protocol over TLS; it makes no EST/RFC 7030 compatibility claim.
- The client authenticates the enrollment server before sending demo credentials, and the server enforces account-bound subject/SAN policy.
- Client CSR is signed by a TPM-backed ML-DSA-44 key.
- Enrollment server issues an ML-DSA-44 certificate.
- HTTPS server uses the issued certificate and TPM-backed key.
- TLS 1.3 CertificateVerify uses ML-DSA-44.
- Client validates the chain and server identity.
- ML-KEM-512 and ECDHE are tested independently.
- curl interoperability is accurately reported.
- All generated project artifacts remain inside the workspace.

A software-only root CA or server key does not satisfy any retained TPM-backed acceptance criterion. If feasibility demonstrates that such a criterion cannot be met, revise it through the gate above rather than silently substituting software signing.

A successful TLS handshake using a conventional authentication algorithm does not satisfy the ML-DSA-44 requirement.

A successful ML-DSA certificate verification does not prove ML-DSA TLS authentication.

**Implementation is authorized after the requirement refinements above. Continue with feasibility review, revise acceptance criteria as needed, and implement the C-only POC.**

## Authorization refinement (approved option A)

Require separate environment-provided storage parent and role secrets.
Fail closed on missing credentials. Never persist those inputs in project
files or log them. See [authorization contract](DECISIONS.md).

## Demo observability after M10

Keep the runner at `tests/run_demo.sh`. Write a private timestamped log in
`logs/` with phase progress, public key, CSR and certificate text, and final
status. Suppress successful build output. Retain failure diagnostics.
Identify each observed application crypto call by API family and operation
and record its request and result. Include native TPM command and response
metadata. Keep payloads, private keys and authorization data out of traces.
Label external tools at the CLI boundary. Document any coverage gaps.
