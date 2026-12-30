module fortcrypt
    !! All parts of the library under one name.
    use fortcrypt_aes, only: aes_t, aes_start, aes_encrypt, AES_BATCH
    use fortcrypt_bytes, only: same, wipe
    use fortcrypt_chacha, only: chacha_seal, chacha_open, chacha_change, poly1305
    use fortcrypt_connection, only: secure_t, secure_connect, secure_start, secure_send, secure_receive, secure_close
    use fortcrypt_curves, only: curve_t, curve_start, curve_public, curve_shared, ecdsa_verify, unhex
    use fortcrypt_double, only: double_public, double_sign, double_verify, DOUBLE_RANDOM, DOUBLE_SECRET, DOUBLE_OPEN, &
        DOUBLE_SIGNATURE
    use fortcrypt_ed25519, only: ed25519_public, ed25519_sign, ed25519_verify
    use fortcrypt_gcm, only: gcm_t, gcm_start, gcm_seal, gcm_open
    use fortcrypt_hmac, only: hmac_t, hmac_start, hmac_add, hmac_end, hmac, hkdf_extract, hkdf_expand
    use fortcrypt_rsa, only: rsa_t, rsa_start, rsa_verify, rsa_verify_pss
    use fortcrypt_sha2, only: sha2_t, sha2_start, sha2_add, sha2_end, sha2_hash, LONGEST_HASH
    use fortcrypt_slhdsa, only: slhdsa_public, slhdsa_sign, slhdsa_verify, SLHDSA_SIGNATURE
    use fortcrypt_tls, only: tls_t, tls_start, tls_receive, tls_output, tls_write, tls_read, tls_finish, tls_ended, &
        TLS_NEW, TLS_HANDSHAKE, TLS_READY, TLS_CLOSED, TLS_FAILED
    use fortcrypt_trust, only: trust_t, trust_system, trust_add_file, trust_add_text, trust_add_certificate, chain_check, &
        chain_message, CHAIN_GOOD, CHAIN_DAMAGED, CHAIN_WRONG_HOST, CHAIN_NOT_YET, CHAIN_EXPIRED, CHAIN_UNKNOWN, &
        CHAIN_NOT_ALLOWED, CHAIN_TOO_LONG
    use fortcrypt_x509, only: certificate_t, certificate_read
    use fortcrypt_x25519, only: x25519, x25519_public
    implicit none
    public
end module fortcrypt
