# fortcrypt

Hashes, encryption and signatures in Fortran, without C and without foreign libraries. Certificates and a TLS client follow.

> **Nobody outside this project has reviewed fortcrypt.** Use it as a client for public pages, where an error costs little.
> Do not protect secrets with it.

| Module | Contents | Source |
|---|---|---|
| `fortcrypt_sha2` | SHA-256, SHA-384, SHA-512 | FIPS 180-4 |
| `fortcrypt_hmac` | HMAC, HKDF, the key function of TLS 1.2 | RFC 2104, 5869, 5246 |
| `fortcrypt_chacha` | ChaCha20-Poly1305 | RFC 8439 |
| `fortcrypt_aes`, `fortcrypt_gcm` | AES-GCM with keys of 128 and 256 bits | FIPS 197, SP 800-38D |
| `fortcrypt_x25519` | exchange of a secret with X25519 | RFC 7748 |
| `fortcrypt_ed25519` | Ed25519, signing and checking | RFC 8032 |
| `fortcrypt_curves` | P-256 and P-384: exchange of a secret (ECDH), check of ECDSA signatures | SP 800-186, FIPS 186-5 |
| `fortcrypt_rsa` | check of RSA signatures, PKCS#1 v1.5 and PSS, 1024 to 4096 bits | RFC 8017 |
| `fortcrypt_slhdsa` | SLH-DSA-SHA2-128s, signing and checking. It rests on SHA-256 alone and holds against quantum computers | FIPS 205 |

Bytes are texts. Numbers have their highest byte first, except for X25519 and Ed25519, whose standards say otherwise.

```fortran
use fortcrypt
character(len=32) :: secret, open, digest
character(len=64) :: signature
character(len=16) :: tag

call sha2_hash(256, text, digest)
call ed25519_public(secret, open)                       ! secret: 32 random bytes, see random_bytes in fortstd
call ed25519_sign(secret, text, signature)
if (.not. ed25519_verify(open, text, signature)) stop 'forged'
call chacha_seal(key, nonce, header, text, tag)         ! in place. A nonce is used once with a key
if (.not. chacha_open(key, nonce, header, text, tag)) stop 'changed'
```

## Time and secrets

Branches and addresses do not depend on secrets. AES reads no table, and curves read a whole table for each step.
`test/timing/run` checks this with valgrind: the secrets are memory that nobody has written, and valgrind reports every branch and address
that depends on it. Checks of signatures work on public data and take a time that depends on them.
A compiler may still turn code without branches into code with branches, so the check holds for the compiler and options it ran with.

## Speed

One core of a Ryzen 9 5950X, gfortran 16 `-O3 -march=x86-64-v2`, records of 16 KiB:

| Data | MB/s | | Operation | Time, µs |
|---|---|---|---|---|
| SHA-256 | 189 | | X25519 | 51 |
| SHA-384 | 347 | | exchange with P-256, P-384 | 516, 1068 |
| ChaCha20-Poly1305 | 693 | | Ed25519, sign and check | 146, 145 |
| AES-128-GCM | 116 | | ECDSA check, P-256 and P-384 | 699, 1459 |
| AES-256-GCM | 105 | | RSA-2048 check, with its key | 71 |
| | | | SLH-DSA, sign and check | 879000, 894 |

`fpm run --example benchmark --profile release` measures it.

## Tests

```sh
fo test                 # or: fpm test
test/published/run      # 8644 vectors of Project Wycheproof and NIST, fetched when it runs
test/timing/run         # needs valgrind
```

The library needs a compiler with integers of 128 bits, such as gfortran and LLVM Flang.

fortcrypt is MIT licensed ([LICENSE](LICENSE)).
