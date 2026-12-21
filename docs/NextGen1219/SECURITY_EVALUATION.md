# NextGen1219 SECURITY EVALUATION

Scope: what the artifact actually protects, and what it does not.

## Protected (evidence-backed)

| Control | Mechanism | Status |
|---|---|---|
| String literals | AES-256-CTR, per-build key domain | UNIT_TESTED |
| Names | rename with keep rules | UNIT_TESTED |
| Control flow | flattening + opaque predicates, verified rollback | UNIT_TESTED |
| Selected methods | VMP, per-method key and encrypted stream | UNIT_TESTED |
| Native blobs | ChaCha20-Poly1305 authenticated container | UNIT_TESTED |
| Jar integrity | SHA-256 manifest, optional signature link | IMPLEMENTED |
| PE binaries | kboXShield packer | IMPLEMENTED |

## Honest limits

1. A program running on an attacker-controlled machine can be observed. No client-side scheme provides confidentiality against the device owner.
2. The build seed is embedded (META-INF/kbox/seed.bin). It separates builds and keeps keys out of the constant pool; it is not a secret.
3. AES-CTR strings carry no integrity tag; the authenticated layer is the native container.
4. The VMP is one interpreter with per-method data permutations. Recovering the handler table reveals the ISA.
5. Anti-debug and integrity checks raise cost; they are not proof of strength.
6. ARM64/Android native paths are not implemented or tested here; BLOCKED.

## Threat-model summary

| Attacker | Expected outcome |
|---|---|
| Automated unpack + decompile | Structure partly recoverable; strings/VMP need per-build work |
| Reuse one extracted key across builds | Defeated by per-build seed and per-method keys |
| Runtime instrumentation | Partly detectable; not preventable in principle |
| Server-side license forgery | Out of scope; needs signed server response |

## Not claimed

- Unbreakable, mathematically irreversible, or impossible to reverse engineer.
- Hardware-backed key secrecy on the client.
- Any strength score not produced by a reproducible measurement in this repo.
