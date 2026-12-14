# Decision register

[Requirements §15](REQUIREMENTS.md) records earlier approvals. Pending
recommendations authorize no changes.

| Requirement and status | Concern and consequence | Action and approval |
|---|---|---|
| Enrollment, agreed | Suggested M5 says EST. Existing §§5 and 15 explicitly rule out HTTP and EST. Wire contracts differ. | User confirmed nanopb over TLS. EST is excluded. |
| Listener trust, agreed | Enrolling its own first certificate creates a cycle. Unverified TLS exposes credentials. | User approved pki-root issuing a distinct TPM listener identity and trusted local root installation. |
| C-only build, agreed | Missing test and future source paths break configuration. | Add targets with their real sources. Keep CMake, C runtime and fixed fixtures. No approval. |
| TPM lifecycle, agreed | Fixed semaphore names can collide across checkouts. Arbitrary cache paths risk data loss. | Scope IPC to workspace and enforce path and ownership checks. No hardware clear. No approval. |
| Protected signing, required | Example CA is software and primary recreation risks identity reuse. Wrong callback may bypass TPM. | Test protected, authorized per-role objects and fail closed. Ask before any workaround. |
| Enrollment policy, required | A valid CSR can request somebody else's SAN. Demo credentials may be known. | Restrict accounts to allowed names, reject escalation, override demo secrets via environment and redact logs. No approval. |
| Bounded protobuf, pending codec tests | Decoder requires explicit zero result and empty diagnostic even though proto3 encoders may omit defaults. Failure responses can carry certificate bytes. | Specify presence rules and reject contradictory results. Test both encodings before claiming interoperability. No protocol expansion. |
| Independent exchanges, required | Hybrid negotiation or an ordinary certificate can create false positives. | Test standalone group 512 and ECDHE separately with ML-DSA-44. P-256 proposed for ECDHE. Algorithm changes require approval. |
| Installed curl, agreed | Backend capability and trust errors can differ. | Capture actual errors and use wolfSSL client as reference. Custom curl needs approval. |
