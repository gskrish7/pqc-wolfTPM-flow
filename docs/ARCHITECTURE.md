# Target architecture

M1a builds the dependencies and codec. Application roles remain pending. The following describes the
approved nanopb baseline with approved local bootstrap.

1. CMake builds pinned wolfSSL including wolfCrypt, wolfTPM, the separate
   fwTPM process and nanopb C runtime. Shared C code owns TPM sessions,
   identities, certificate handling, framing, policy and TLS. Five thin
   executables select roles. Never connect to a physical TPM.
2. pki-root creates a protected ML-DSA-44 CA through wolfTPM over project
   TIS shared memory. Approved bootstrap uses a separate CA-issued listener
   key and certificate. Install the public root through trusted local setup
   before any connection. Never learn trust from an enrollment response.
3. enrollment-server needs separate listener and CA signing contexts.
   enrollment-client generates a device key and signed CSR. Authenticate
   the listener chain and SAN before sending credentials and CSR. Authenticate
   the account separately from CSR proof and enforce its identity policy.
4. Under proto/enrollment.proto v1 a four-byte big-endian length precedes
   each protobuf payload. One request and one response then close. Limit
   payload to 32768 bytes, CSR to 8192, certificate to 16384, username to
   64, password to 128 and diagnostic to 256. See proto/enrollment.proto for result codes and
   default-field semantics. Fail closed on malformed input.
5. Validate the issued leaf and match its public key to the TPM object
   before publishing the pair. https-server reuses this provisioning code
   if identity is absent or invalid. https-client trusts the installed root
   and checks IP SAN. TLS verifies the transcript signature using the leaf
   key. Correlate each full handshake with a successful TPM signing operation
   on the server. A remote client alone cannot establish key residence.

## State ownership

Keep NV journal, companion key, temporary journal and shared memory under
artifacts/fwtpm. Protect state and authorization material against other local
users. A software TPM offers no hardware isolation. Never log secrets.
The proposed cleanup manifest covers generated certificates, blobs, CSRs,
metadata and logs under the role directories in requirements §3. Preserve
source, configuration, build tree, dependencies, unrelated files and live NV.
Reset separately verifies ownership, stops only this simulator, recreates its
state and checks readiness. Old blobs become unusable. Reject paths outside
the workspace and isolate semaphore names per instance before enabling reset.
