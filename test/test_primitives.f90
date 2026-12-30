module reference_values
    !! P-256 and P-384: RFC 6979, A.2.5 and A.2.6, with the exchange computed by OpenSSL 4.1. RSA: made by OpenSSL 4.1.
    implicit none
    public
    character(len=*), parameter :: P256_SECRET = &
        'c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721'
    character(len=*), parameter :: P256_OPEN = &
        '0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2'// &
        'f1b20c2d7e9f5177a3c294d4462299'
    character(len=*), parameter :: P256_R256 = &
        'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716'
    character(len=*), parameter :: P256_S256 = &
        'f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8'
    character(len=*), parameter :: P256_R384 = &
        '0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef7719'
    character(len=*), parameter :: P256_S384 = &
        '4861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954'
    character(len=*), parameter :: P256_OTHER = &
        '042b68a03907aec4d4000b37f25b3ff39f0f719860a790efcd55003829ea2ffac44949e7facf9fcd7a812f99309c9c8ae0d6'// &
        '8cca3d3e16d4caca76623188fb0393'
    character(len=*), parameter :: P256_SHARED = &
        '63f4d4d7a4384cf0e94ee69a424268b7cdd3a64971bb2ecde1525b7e8181d362'
    character(len=*), parameter :: P384_SECRET = &
        '6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5'
    character(len=*), parameter :: P384_OPEN = &
        '04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc1380'// &
        '15d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720'
    character(len=*), parameter :: P384_R256 = &
        '21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd'
    character(len=*), parameter :: P384_S256 = &
        'f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0'
    character(len=*), parameter :: P384_R384 = &
        '94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46'
    character(len=*), parameter :: P384_S384 = &
        '99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8'
    character(len=*), parameter :: P384_OTHER = &
        '048cfd9e9144b6fcece93fae5199fe828c2a221081fe86b3baa47a1823e489c08123aef60d63e892601bfa12dd56c1a93a98'// &
        '0dc5189b64bc521bc0ac645ed3aa92003b4c37a472d650ad9882625aad8238ebee16fc15374826fc7c10bb6b77d02e'
    character(len=*), parameter :: P384_SHARED = &
        'a111ab050e513a6236c461d28431e42eff6ee083cb7479f5418418fd327f332c0960dcc668d5337eb121862371165f34'
    character(len=*), parameter :: RSA_MODULUS = &
        'c5c72d9d3db02c5a7323afdcf01c9326b54204d722032a386734f80e4c1885304db780890563d9d30ad49f084af7306117d7'// &
        'f4a739950a679ef95d5e1b40abe6c703af3a1271963ec61060413440fa63753afb6f1fe179f8923e76ce5e1abe55de701754'// &
        '28bbd1505cc92c3747a9bea9da3a13596f3e3c50dc3941ac35b0614836d5370e86fefc81715fbfc6fa138e3d6cc8e7c55dda'// &
        '234da9ca16f72d540cb1ebeb738075f49f642ea794cfc974a2c1565319e58f847514398950675f461854704846ceb5a7fd00'// &
        '0eedae5c85751f0eea1b1873d20753cdc2365b02a750513efe1aa9be4c084d1afb8ad2caa2d55e2964b4d64fdb0f41411a09'// &
        '5ed37b139947'
    character(len=*), parameter :: RSA_SIGNATURE = &
        '6bb1aeb563c5b3a610cd95241fe3284387683082732260f66adcdb6a8bc295dbbf817dc6d21a002249ddb74acceb8727a426'// &
        '8f0c8c07d7816d9245526f6dc42582a4e172a42061646094d75a550f5ff734cfeab93400a7e97e13a36534b7753d8742c8b8'// &
        '396c3b271bd2518d0f332c96a5c800ca62728d91898b1495ccf7f14de5375e3211f008eb9438a3fbbfcff821531baa947038'// &
        '870aca55d3268b937c2945362266cf7c9aca026d45e3b3695a683ebea5897fe6d64e22afcc4aa6257bb5f2231564d2e1f24c'// &
        'ee001941988498a75970df5490670242bbac38f0a5ea059e82aa92b99a54efccc27cb4720d3d64702b89d2b188c8a9f53adc'// &
        '06c1f92e60a6'
    character(len=*), parameter :: RSA_PSS = &
        '289dcf0e3075f2cf4573a330ef8efe05e1ee4394b470563089163d6aa28acdfd8ab744433c171f2f4f6ddea34ba9667a7660'// &
        'ebac236d11c5cfcf9fcd2a47d2ac2f9edc236e7dad26f6c439cbefe7398f11c8e12911d80d90e9521ba730bb97adadd65e7f'// &
        '6c3f5fb0444a934dc500293c146eb549ee163315ac2fa9ddaa484de1fe029f08e9af793b88389e7517902d571df79d82b1fc'// &
        'ee21436df701f061a3feb24ed4e40c594aa22307c46b1ca249095162dca6b9c9e0a0e20c137fe1fdba7333bdb0dd759796fc'// &
        '73390286a81542ad02aa3d52ab1acb0563185a9dfa3989aae6adfe212bc2b6c1ee189bcb161b8031869dc1deacdcf5b29c04'// &
        'ab8e6fcd827b'
end module reference_values

program test_primitives
    use fortcrypt
    use fortstd_test, only: test_suite_t, test_suite_init, test_assert, test_suite_summary, test_suite_exit
    use reference_values
    implicit none

    type(test_suite_t) :: suite
    character(len=1000) :: pattern
    integer :: i

    do i = 0, 999
        pattern(i + 1:i + 1) = char(modulo(7*i + i/256, 256))
    end do
    call test_suite_init(suite, 'primitives')
    call hashes()
    call keyed_hashes()
    call encryption()
    call x25519_exchange()
    call ed25519_signatures()
    call nist_curves(256, P256_SECRET, P256_OPEN, P256_OTHER, P256_SHARED, P256_R256, P256_S256, P256_R384, P256_S384)
    call nist_curves(384, P384_SECRET, P384_OPEN, P384_OTHER, P384_SHARED, P384_R256, P384_S256, P384_R384, P384_S384)
    call rsa_signatures()
    call hash_signatures()
    call test_suite_summary(suite)
    call test_suite_exit(suite)

contains

    subroutine check(condition, name)
        logical, intent(in) :: condition
        character(len=*), intent(in) :: name
        call test_assert(suite, condition, name)
    end subroutine check

    function digest(bits, text) result(r)
        integer, intent(in) :: bits
        character(len=*), intent(in) :: text
        character(len=bits/8) :: r
        call sha2_hash(bits, text, r)
    end function digest

    subroutine hashes()                 ! FIPS 180-4 examples, and values of Python's hashlib
        type(sha2_t) :: state
        character(len=64) :: r, whole
        integer :: k, step, bits
        integer, parameter :: LENGTHS(6) = [111, 112, 119, 120, 127, 128]       ! around the ends of blocks
        character(len=32), parameter :: LONG(6) = ['d2026b9857418e96d800f55017d1c156', '4dc754b8985c03b8015b1efd61af5c05', &
            '5f44e9790c0769086d75954f27060e0e', '34736c669f4ffd4cfd945fdc62e1d31c', '78de13cc28717e3ee7a3cb21b2ecac6d', &
            '6e7f10bc87eacc3e98014eaade39e273']
        character(len=32), parameter :: SHORT(6) = ['576a1bf8d4478657e6dc4af939854476', '9b20501dfd1d99161c257950f3444f3e', &
            '069eac3fb0ca0800e6027e942c95a798', '23ec6b50913d9fe89e78fe7d8821db43', '30b345906b493f06f69444b652111351', &
            'd8bc63b4fc1156e5e7d95a418b9bf54c']
        call check(digest(256, 'abc') == unhex('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'), 'SHA-256')
        call check(digest(256, '') == unhex('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'), 'SHA-256 of ""')
        call check(digest(384, 'abc') == unhex('cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163'// &
            '1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7'), 'SHA-384')
        call check(digest(512, 'abc') == unhex('ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'// &
            '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'), 'SHA-512')
        do k = 1, 6
            r = digest(512, pattern(1:LENGTHS(k)))
            call check(r(1:16) == unhex(LONG(k)), 'SHA-512 at the end of a block')
            r = digest(256, pattern(1:LENGTHS(k)/2))
            call check(r(1:16) == unhex(SHORT(k)), 'SHA-256 at the end of a block')
        end do
        do bits = 256, 512, 128
            whole = digest(bits, pattern)
            do step = 1, 300, 13
                call sha2_start(state, bits)
                do k = 1, 1000, step
                    call sha2_add(state, pattern(k:min(1000, k + step - 1)))
                end do
                call sha2_end(state, r)
                call check(r == whole, 'a hash of pieces')
            end do
        end do
        call check(digest(256, pattern) == unhex('c85a431e0fe575b2609289d3a4042414715f400612575a125d2ce5573d608732'), 'pattern')
    end subroutine hashes

    subroutine keyed_hashes()           ! RFC 4231 and RFC 5869, A.1
        character(len=64) :: tag
        character(len=42) :: output
        call hmac(256, 'Jefe', 'what do ya want for nothing?', tag)
        call check(tag(1:32) == unhex('5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'), 'HMAC-SHA-256')
        call hmac(256, repeat(char(170), 131), 'Test Using Larger Than Block-Size Key - Hash Key First', tag)
        call check(tag(1:32) == unhex('60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'), 'HMAC with a long key')
        call hmac(384, 'Jefe', 'what do ya want for nothing?', tag)
        call check(tag(1:48) == unhex('af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e'// &
            '8e2240ca5e69e2c78b3239ecfab21649'), 'HMAC-SHA-384')
        call hkdf_extract(256, unhex('000102030405060708090a0b0c'), repeat(char(11), 22), tag)
        call check(tag(1:32) == unhex('077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5'), 'HKDF, extract')
        call hkdf_expand(256, tag(1:32), unhex('f0f1f2f3f4f5f6f7f8f9'), output)
        call check(output == unhex('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'), &
            'HKDF, expand')
    end subroutine keyed_hashes

    subroutine encryption()             ! RFC 8439, 2.8.2, and values of OpenSSL 4.1 for 1000 bytes
        character(len=*), parameter :: SUN = 'Ladies and Gentlemen of the class of ''99: If I could offer you only one '// &
            'tip for the future, sunscreen would be it.'
        character(len=len(SUN)) :: text
        character(len=1000) :: long
        character(len=32) :: key
        character(len=16) :: tag
        character(len=12) :: nonce
        type(gcm_t) :: state
        integer :: k
        text = SUN
        call chacha_seal(unhex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'), &
            unhex('070000004041424344454647'), unhex('50515253c0c1c2c3c4c5c6c7'), text, tag)
        call check(tag == unhex('1ae10b594f09e26a7e902ecbd0600691'), 'tag of ChaCha20-Poly1305')
        call check(text(97:) == unhex('3ff4def08e4b7a9de576d26586cec64b6116'), 'text of ChaCha20-Poly1305')
        do k = 1, 32
            key(k:k) = char(k - 1)
        end do
        nonce = key(1:12)
        long = pattern
        call chacha_seal(key, nonce, pattern(1:21), long, tag)
        call check(digest(256, long//tag) == unhex('d5bd3803bb6d08f23a7948b40e6681e0b0d17f835a7f5262fe31357e0ea8f642'), 'ChaCha20')
        call check(.not. chacha_open(key, nonce, pattern(1:20), long, tag), 'ChaCha20 with another header')
        call check(chacha_open(key, nonce, pattern(1:21), long, tag) .and. long == pattern, 'ChaCha20 and back')
        call gcm_start(state, key)
        call gcm_seal(state, nonce, pattern(1:21), long, tag)
        call check(digest(256, long//tag) == unhex('5878733d7735f77eb523821a589e25710eda4ce97370edc6279767868a469d20'), 'AES-256')
        call check(.not. gcm_open(state, nonce, pattern(1:20), long, tag), 'AES-GCM with another header')
        call check(gcm_open(state, nonce, pattern(1:21), long, tag) .and. long == pattern, 'AES-GCM and back')
        call gcm_start(state, key(1:16))
        call gcm_seal(state, nonce, pattern(1:21), long, tag)
        call check(digest(256, long//tag) == unhex('48e97d9c772f0e5a6ef88c6890b0686e35e088b5dda0db9868ddaf58cebc9316'), 'AES-128')
    end subroutine encryption

    subroutine x25519_exchange()        ! RFC 7748, 5.2
        character(len=32) :: k, u, next
        logical :: is_valid
        integer :: round
        k = char(9)//repeat(achar(0), 31)
        u = k
        do round = 1, 1000
            call x25519(k, u, next, is_valid)
            u = k
            k = next
            if (round == 1) call check(k == unhex('422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079'), 'X25519')
        end do
        call check(k == unhex('684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51'), 'X25519, 1000 times')
        call x25519(k, repeat(achar(0), 32), next, is_valid)
        call check(.not. is_valid, 'X25519 with the value 0')
    end subroutine x25519_exchange

    subroutine ed25519_signatures()     ! RFC 8032, 7.1, test 3
        character(len=*), parameter :: RFC_8032_TEST_3 = 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7'
        character(len=32) :: open
        character(len=64) :: signature
        call ed25519_public(unhex(RFC_8032_TEST_3), open)
        call check(open == unhex('fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025'), 'key of Ed25519')
        call ed25519_sign(unhex(RFC_8032_TEST_3), unhex('af82'), signature)
        call check(signature == unhex('6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac'// &
            '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'), 'signature of Ed25519')
        call check(ed25519_verify(open, unhex('af82'), signature), 'check of Ed25519')
        call check(.not. ed25519_verify(open, unhex('af83'), signature), 'another message for Ed25519')
        signature(1:1) = char(ieor(iachar(signature(1:1)), 1))
        call check(.not. ed25519_verify(open, unhex('af82'), signature), 'another signature of Ed25519')
    end subroutine ed25519_signatures

    subroutine nist_curves(bits, secret, open, other, shared, r256, s256, r384, s384)
        integer, intent(in) :: bits
        character(len=*), intent(in) :: secret, open, other, shared, r256, s256, r384, s384
        type(curve_t) :: curve
        character(len=1 + bits/4) :: point
        character(len=bits/8) :: x
        logical :: is_valid
        call curve_start(curve, bits)
        call curve_public(curve, unhex(secret), point, is_valid)
        call check(is_valid .and. point == unhex(open), 'open value on a curve')
        call curve_shared(curve, unhex(secret), unhex(other), x, is_valid)
        call check(is_valid .and. x == unhex(shared), 'common secret on a curve')
        point(2:2) = char(ieor(iachar(point(2:2)), 1))
        call curve_shared(curve, unhex(secret), point, x, is_valid)
        call check(.not. is_valid, 'a point that is not on the curve')
        call curve_public(curve, repeat(char(255), bits/8), point, is_valid)
        call check(.not. is_valid, 'a secret above the order')
        call check(ecdsa_verify(curve, unhex(open), digest(256, 'sample'), unhex(r256), unhex(s256)), 'ECDSA with SHA-256')
        call check(ecdsa_verify(curve, unhex(open), digest(384, 'sample'), unhex(r384), unhex(s384)), 'ECDSA with SHA-384')
        call check(.not. ecdsa_verify(curve, unhex(open), digest(256, 'sampla'), unhex(r256), unhex(s256)), 'ECDSA, other text')
        call check(.not. ecdsa_verify(curve, unhex(open), digest(256, 'sample'), unhex(s256), unhex(r256)), 'ECDSA, swapped')
        call check(.not. ecdsa_verify(curve, unhex(open), digest(256, 'sample'), achar(0), achar(0)), 'ECDSA with 0')
    end subroutine nist_curves

    subroutine rsa_signatures()
        type(rsa_t) :: key
        logical :: is_valid
        call rsa_start(key, unhex(RSA_MODULUS), unhex('010001'), is_valid)
        call check(is_valid, 'key of RSA')
        call check(rsa_verify(key, 384, digest(384, 'sample'), unhex(RSA_SIGNATURE)), 'RSA, PKCS#1 v1.5')
        call check(.not. rsa_verify(key, 384, digest(384, 'sampla'), unhex(RSA_SIGNATURE)), 'RSA, other text')
        call check(rsa_verify_pss(key, 256, digest(256, 'sample'), unhex(RSA_PSS), 32), 'RSA, PSS')
        call check(.not. rsa_verify_pss(key, 256, digest(256, 'sampla'), unhex(RSA_PSS), 32), 'RSA, PSS, other text')
        call check(.not. rsa_verify_pss(key, 256, digest(256, 'sample'), unhex(RSA_PSS), 31), 'RSA, PSS, other salt')
        call rsa_start(key, unhex(RSA_MODULUS), achar(1), is_valid)
        call check(.not. is_valid, 'RSA with the exponent 1')
    end subroutine rsa_signatures

    subroutine hash_signatures()        ! NIST ACVP, SLH-DSA-sigGen-FIPS205, case 160. The signature is compared by its SHA-256
        character(len=*), parameter :: ACVP_CASE_160 = 'ca58593f2303fb6eaf4784ab999f13da13a87cae95364fb9a5d11bcfb9967396'// &
            'd4e33a6b717c95b9248fba2ecdda072ee8640389b0c5cc723bd07642f59f6357'
        character(len=*), parameter :: CONTEXT = 'ebee60c0e22046d478968a115c54ab447b1d8a9407d634da348b1b8659272d15'// &
            '02ae626c7f3a609e3a0072e3db9b8a7f38f5f053f200b14e5bdffa42bf80d4eb7a66ac'
        character(len=64) :: secret_bytes, made
        character(len=32) :: open
        character(len=SLHDSA_SIGNATURE) :: signature
        secret_bytes = unhex(ACVP_CASE_160)
        call slhdsa_public(secret_bytes(1:48), made, open)
        call check(made == secret_bytes .and. open == secret_bytes(33:64), 'key of SLH-DSA')
        call slhdsa_sign(secret_bytes, char(231), signature, context=unhex(CONTEXT))
        call check(digest(256, signature) == unhex('174d85454652fac6a43517dbc38012de37acf14ff603291ba754d46c4a0cc83a'), 'SLH-DSA')
        call check(slhdsa_verify(open, char(231), signature, unhex(CONTEXT)), 'check of SLH-DSA')
        call check(.not. slhdsa_verify(open, char(230), signature, unhex(CONTEXT)), 'SLH-DSA, other text')
        call check(.not. slhdsa_verify(open, char(231), signature), 'SLH-DSA without the context')
        signature(5000:5000) = char(ieor(iachar(signature(5000:5000)), 16))
        call check(.not. slhdsa_verify(open, char(231), signature, unhex(CONTEXT)), 'SLH-DSA, other signature')
    end subroutine hash_signatures

end program test_primitives
