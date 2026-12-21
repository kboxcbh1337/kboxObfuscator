# NextGen20261220 — SECURITY EVALUATION

- KJV4 is an obfuscation integrity container (CRC32), not AEAD; no cryptographic non-repudiation or key-secrecy claim.
- Crypto primitives retained: RFC 5869 HKDF-SHA256 (`Hkdf`), ChaCha20-Poly1305 container (`KbnlCodec`), AES-GCM key wrap; nonce/key rotation policies require continued review.
- JNIC native entry-point failure handling is fail-safe (leave Java body) when pack/compile fails; no partial native marking without a blob.
- VMP/JNIC protection strength depends on runtime keys and dynamic analysis; client-embedded secrets must not be described as extractable-proof.
- Protection Evaluation Lab remains bounded; no “unbreakable” or “commercial strongest” conclusion is supported by evidence.