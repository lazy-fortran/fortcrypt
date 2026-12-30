# fortcrypt

Hashes, encryption, signatures, certificates and a TLS client in Fortran, without C and without foreign libraries.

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
| `fortcrypt_double` | both signatures under one text, of which both must be right, for releases | |
| `fortcrypt_x509`, `fortcrypt_names` | reading of certificates, names of hosts, limits of authorities | RFC 5280, 9525 |
| `fortcrypt_trust` | authorities of the system, and the chain from a certificate to them | RFC 5280 |
| `fortcrypt_tls` | client for TLS 1.3 and 1.2, bytes in and bytes out | RFC 8446, 5246 |
| `fortcrypt_connection` | the same on a connection of fortstd, for programs that wait | |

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

## Certificates

```fortran
type(trust_t) :: trust
call trust_system(trust, status)                        ! or trust_add_file, trust_add_text, trust_add_certificate
call certificate_read(bytes, chain(1), is_valid)        ! in DER, as TLS sends them
call chain_check(trust, chain, 'example.org', seconds, problem)
if (problem /= CHAIN_GOOD) print *, chain_message(problem)
```

`trust_system` reads the file named by the variable `SSL_CERT_FILE`, or else the file of the system on Linux and macOS and the certificate
store on Windows. Checked are the signatures, dates, names, constraints on names, path length, and allowed uses of the keys. A chain has at most 10 certificates
of at most 64 KiB, and at most 30 signatures are checked for it.

- Not checked: whether an authority has withdrawn a certificate, and the public logs of issued ones.
- Refused: SHA-1, RSA below 2048 bits, curves other than P-256, P-384 and Ed25519, and hosts that stand in the common name only.
- On macOS, authorities that a user has added to the keychain are not known. A new Windows has only a few authorities in its store and
  adds others when its own programs need them, so chains may fail there.

## TLS

```fortran
type(secure_t) :: secure
call secure_connect(secure, 'example.org', 443, trust, status, 'http/1.1')     ! the last one is offered with ALPN
call secure_send(secure, request, status)
call secure_receive(secure, text, status)               ! empty with a good status: the server has finished
call secure_close(secure, status)
```

A program with many connections waits for them itself. It moves the bytes, and `tls_t` never waits:

```fortran
type(tls_t) :: tls
call tls_start(tls, 'example.org', status, 'http/1.1')
call tls_output(tls, bytes)                             ! to be sent now, also after each tls_receive and tls_write
call tls_receive(tls, bytes, trust)                     ! what has arrived, in pieces of any size
if (tls%state == TLS_READY) call tls_write(tls, request)    ! or still TLS_HANDSHAKE, or TLS_CLOSED, or TLS_FAILED
call tls_read(tls, text)                                ! what the server has said
call tls_ended(tls)                                     ! the connection has ended. TLS_FAILED if that was not announced
print *, tls%message                                    ! why it failed
```

- TLS 1.3 with ChaCha20-Poly1305 and AES-GCM. TLS 1.2 only with these ciphers and ECDHE. Secrets are exchanged with X25519, P-256 or P-384.
- Answered: requests for another hello, for new keys and for a certificate of the client, which has none.
- Missing: resumed connections, early data, renewed handshakes, and all of a server.
- An end that the server has not announced is an error, since something may have been cut off. Many web servers end like this. Whoever
  knows the length of an answer may accept it.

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

`fpm run --example benchmark --profile release` measures it. A handshake takes 2.7 ms of the client's core, most of it for
the signatures of the server (ECDSA P-256) and of two authorities (RSA-2048, ECDSA P-384). Data then arrive with 491 MB/s if the server takes ChaCha20-Poly1305 and with about
100 MB/s if it takes AES-GCM.

## Tests

```sh
fo test                 # or: fpm test. Needs python3 and openssl
test/published/run      # 8644 vectors of Project Wycheproof and NIST, fetched when it runs
test/timing/run         # needs valgrind
```

60 chains made by OpenSSL are judged as OpenSSL judges them, except for two in which fortcrypt is stricter: a key without the right to sign, and
a certificate for `*.a.b` from an authority that may not certify `c.a.b`. Each bit of a certificate is changed once, and none of the results is
accepted.

The TLS client talks to the servers of OpenSSL and of Python: both versions, all ciphers and groups, new keys, 300 KB in each direction.
It refuses expired, foreign and wrongly named certificates, and handshakes with one changed bit. A server
in memory leaves out, repeats and reorders messages, signs with the wrong key, and sends 8000 damaged ones.

The library needs a compiler with integers of 128 bits, such as gfortran and LLVM Flang.

fortcrypt is MIT licensed ([LICENSE](LICENSE)).
