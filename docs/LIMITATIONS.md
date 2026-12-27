# LIMITATIONS & Future Improvements

## Honest Limitations (as built)

1. **Local filesystem trust:** `evidence_vault/originals` is write-once by application convention (exclusive create, no endpoint writes existing files) but not protected by OS-level read-only attributes or a hardware write-blocker. A user with direct filesystem access can alter vault files; SHA-256 verification will detect this as `TAMPERED`.
2. **Single-node SQLite concurrency:** suitable for local training and single-operator usage; no clustering, replication, or multi-tenant isolation.
3. **Ephemeral default signing key:** if `FORENSICS_SECRET_KEY` is unset, a random key is generated at startup and sessions invalidate when the process restarts. Persistent production-style operation requires configuring the key.
4. **No HTTPS / reverse-proxy layer:** intended for `127.0.0.1` local use; TLS termination is left to an external proxy if ever deployed beyond localhost.
5. **No user self-service or password rotation UI:** accounts are created via CLI or admin API (`POST /api/users`); deactivation endpoint not yet implemented.
6. **No digital signatures or timestamp authority:** integrity checks are SHA-256 comparisons stored in an append-only SQLite table, not RFC 3161 timestamps or cryptographic signatures; there is no external WORM storage.
7. **No file-type magic validation:** uploads are bounded and filename-sanitised but not parsed for MIME/magic bytes; acceptable for synthetic text/CSV/log training evidence only.
8. **Symlink test platform mechanics:** creating file symlinks on Windows requires Developer Mode or admin rights (`WinError 1314` otherwise). The escape test therefore tries a real symlink first and falls back to an unprivileged NTFS directory junction (`mklink /J`), exercising the identical `Path.resolve()` confinement assertion; on Linux CI the real symlink path executes. The test skips only if both mechanisms are unavailable (45 passed, 0 skipped locally and in CI after the final-completion fix).
9. **No container execution:** Docker daemon was not running in the build environment, so container builds/scans were not executed.
10. **No independent QA review yet:** QA is performed by a separate agent after handoff; no QA approval is claimed here.

## Planned Improvements

- OS-level read-only flags or immutable storage backend for originals; optional hash-chain / Merkle log for the audit trail.
- Token-based evidence access expiry and per-case role assignments.
- Structured JSON logging export and SIEM webhook for integrity failures.
- RFC 3161 timestamping integration for high-assurance deployments.
- Multi-format evidence viewers (hex preview, CSV table) and annotated working-copy diffs.
