# Changelog for micro-rsa-dsa-dh

## 0.5.0 (unreleased)

- Massively simplify types. **Requires typescript 5.7+.** All input and return types
  have dropped temporary TArg / TRet wrappers, which ensured work on older typescript 5.6.
- Upgrade noble-ciphers and noble-hashes to 2.5.0
- Hardened DH, DSA, and primality testing:
  - Upgraded `lucas()` to the Strong Lucas test (fixing small-prime edge cases `5` and `11`), made `jacobi()` iterative with modulus validation, and added deterministic base-2 Miller-Rabin to `isProbablePrime()`
  - Increased Miller-Rabin round counts for validating untrusted imported DH/DSA domain parameters to worst-case adversarial bounds (`40`/`56`/`64` rounds)
  - Retained subgroup validation and `[2, q - 2]` private keys on `LegacyDHGroups`, rejected trivial DH shared secrets (`<= 1n`), and added exponent blinding to `DH`
  - Added exponent blinding, inverse blinding, fault-attack self-checks, and optional hedged RFC 6979 `extraEntropy` to `DSA().sign()`; enforced `hash.outputLen * 8 >= N` in `genDSAParams()`
  - Hardened `DER` signature parsing and serialization against long-form length confusion (`>= 0x80`), non-positive values, oversized payloads, and invalid input types

## 0.4.0 (2026-08-29)

- Hardened all algorithms: stricter parameter and type validation across RSA, DSA, DH, ElGamal and primality testing
- Made custom DH groups require validated `{ p, q, g }` parameters with a prime-order subgroup; moved obsolete modp1 / modp2 / modp5 groups to `LegacyDHGroups`, which need an explicit `allowUnsafeLegacy` opt-in
- Made ElGamal encryption operate on byte plaintexts via a hashed KEM (XChaCha20-Poly1305); textbook encryption and raw signatures now require explicit unsafe compatibility options
- Restricted DSA to approved FIPS size pairs; updated docs and examples from SHA-1 / 1024-bit to SHA-2 / 2048-bit parameters
- Added RSA modulus and exponent bounds checks, and verification of private-key operations against the public key to resist fault attacks
- Added a custom `randFn` parameter to `genElGamalParams()`

## 0.3.0 (2026-04-28)

- **April 2026 self-audit** (all files): no major issues found
  - Audited for spec compliance and security
  - Hardened all the minor bits
- Fix all Byte Array types, to ensure proper work in both TypeScript 5.6 & TypeScript 5.9+
  - TS 5.6 has `Uint8Array`, while TS 5.9+ made it generic `Uint8Array<ArrayBuffer>`
  - This creates incompatibility of code between versions
  - Previously, it was hard to use and constantly emitted errors similar to `TS2345`
  - See [typescript#62240](https://github.com/microsoft/TypeScript/issues/62240) for more context
- Fix compilation issues on TypeScript v6
- Add documentation comments everywhere

## 0.2.3 (2025-09-18)

- Add back export maps for text editor autocompletion

## 0.2.2 (2025-08-25)

- Upgrade to stable noble v2

## 0.2.1 (2025-08-20)

- Fixes failed JSR publish for 0.2.0: https://github.com/paulmillr/micro-rsa-dsa-dh/releases/tag/0.2.0

## 0.2.0 (2025-08-20)

- The package is now pure ESM and requires node.js v20.19+ (which supports loading ESM from CJS)
- Bump dependencies to noble v2-beta
- Publish to JSR.io

## 0.1.0 (2024-07-04)

Initial release
