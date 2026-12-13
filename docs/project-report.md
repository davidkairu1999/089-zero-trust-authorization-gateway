# Project 089 — Zero-Trust Authorization Gateway

Implemented a local gateway protecting independent fictional documents and
metrics services. It uses maintained Ed25519 JWT validation, explicit issuer and
audience roles, bounded lifetimes, strict claims, fixed resource routing and
tenant/scope policy. Backends independently validate narrow gateway delegations;
network location and caller identity headers grant no resource access.

The first real multiprocess run passed its 27 HTTP observations, including valid
requests, cryptographic and policy denials, unauthorized direct-backend requests,
spoofed headers, exact policy restoration and backend restart recovery. All owned
resources and disposable keys were cleaned up. [Verification](verification.md)
links the actual receipt and distinguishes unit doubles from separate processes.

The implementation uses Python, FastAPI, HTTPX, PyJWT and cryptography. Keys and
tokens use private owned files; public artifacts contain fingerprints and sanitized
decisions. The gateway creates fresh forwarding headers and validates upstream
identity/correlation before returning a response. Policy failures deny before data
access, and no arbitrary upstream or remote key lookup is supported.

Limits remain explicit: no TLS, external identity provider, key rotation, durable
audit service, bearer replay prevention, revocation or production availability
guarantee. Native OpenSSL provenance is recorded separately from the Python
dependency audit's narrower scope. The local operator/filesystem remain trusted.

Résumé draft, subject to personal review: Built a local authorization gateway with
separate Ed25519 access and delegation credentials, independent backend enforcement
and fixed tenant/resource policy; verified cryptographic denials, spoofed-header
handling and recovery through actual multi-process HTTP scenarios.

Personal review, walkthrough and independent change remain **Pending**. The scoped
revocation challenge remains **unimplemented**. Publication and downstream portfolio
or master-index state are established by actual parent release receipts, not
inferred from this implementation report.

## Recorded full authoring gate

The final local gate passed 84 tests with zero failures, errors or skips, Ruff, dependency consistency and source/wheel builds. Statement coverage was 493/553 (89.15%), branch coverage 141/182 (77.47%) and combined coverage 86.26%. The hash-locked Python dependency audit checked 57 distributions with zero returned known findings; native OpenSSL and host security are outside that scan.

The final direct run passed in 5.43646 seconds; the separate clean installed-wheel run passed in 12.441204 seconds. Each verified all seven scenarios and all six owned-cleanup conditions. These synthetic durations are observations, not performance benchmarks. The first run remains separately preserved. Exact-commit hosted CI and shared publication are recorded by the batch release checkpoint. All personal learning remains pending.
