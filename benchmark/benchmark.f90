program benchmark
    !! Bytes per second of the encryptions and hashes, and time of the operations with keys, on one core.
    use, intrinsic :: iso_fortran_env, only: int64, real64
    use fortcrypt
    use fortstd_system, only: time_steady
    implicit none
    integer, parameter :: SIZE = 16384                  ! a record of TLS
    character(len=SIZE) :: text
    character(len=32) :: secret, open, shared
    character(len=16) :: tag
    character(len=64) :: digest, signature, long
    character(len=65) :: point
    character(len=97) :: point384
    character(len=48) :: secret384, shared384
    character(len=SLHDSA_SIGNATURE), allocatable :: many
    character(len=256) :: modulus
    type(gcm_t) :: state
    type(curve_t) :: p256, p384
    type(rsa_t) :: key
    logical :: is_valid
    integer :: i, kind
    character(len=20), parameter :: NAMES(16) = [character(len=20) :: 'SHA-256', 'SHA-384', 'ChaCha20-Poly1305', 'AES-128-GCM', &
        'AES-256-GCM', 'X25519', 'P-256 exchange', 'P-384 exchange', 'Ed25519 sign', 'Ed25519 check', 'ECDSA P-256 check', &
        'ECDSA P-384 check', 'RSA-2048 check', 'RSA-2048 key', 'SLH-DSA sign', 'SLH-DSA check']

    text = repeat('fortcrypt ', SIZE/10)
    secret = repeat('k', 32)
    secret384 = repeat('k', 48)
    modulus = repeat(char(219), 256)
    allocate (many)
    call curve_start(p256, 256)
    call curve_start(p384, 384)
    call curve_public(p256, secret, point, is_valid)
    call curve_public(p384, secret384, point384, is_valid)
    call ed25519_public(secret, open)
    call ed25519_sign(secret, text(1:100), signature)
    call rsa_start(key, modulus, char(1)//char(0)//char(1), is_valid)
    call slhdsa_public(secret//secret(1:16), long, shared)
    do kind = 1, 16
        call measure(kind)
    end do

contains

    subroutine measure(kind)
        integer, intent(in) :: kind
        integer(int64) :: start, passed
        integer :: rounds
        rounds = 0
        start = time_steady()
        do
            call once(kind)
            rounds = rounds + 1
            passed = time_steady() - start
            if (passed > 700000000_int64) exit
        end do
        if (kind <= 5) then
            print '(a, f10.0, " MB/s")', NAMES(kind), real(rounds, real64)*SIZE*1e3_real64/passed
        else
            print '(a, f10.1, " us")', NAMES(kind), passed*1e-3_real64/rounds
        end if
    end subroutine measure

    subroutine once(kind)
        integer, intent(in) :: kind
        select case (kind)
        case (1)
            call sha2_hash(256, text, digest)
        case (2)
            call sha2_hash(384, text, digest)
        case (3)
            call chacha_seal(secret, secret(1:12), secret(1:5), text, tag)
        case (4, 5)
            call gcm_start(state, secret(1:16*(kind - 3)))
            call gcm_seal(state, secret(1:12), secret(1:5), text, tag)
        case (6)
            call x25519(secret, open, shared, is_valid)
        case (7)
            call curve_shared(p256, secret, point, shared, is_valid)
        case (8)
            call curve_shared(p384, secret384, point384, shared384, is_valid)
        case (9)
            call ed25519_sign(secret, text(1:100), signature)
        case (10)
            is_valid = ed25519_verify(open, text(1:100), signature)
        case (11)
            is_valid = ecdsa_verify(p256, point, secret, secret, secret)
        case (12)
            is_valid = ecdsa_verify(p384, point384, secret, secret, secret)
        case (13)
            is_valid = rsa_verify(key, 256, secret, modulus(1:255)//'a')
        case (14)
            call rsa_start(key, modulus, char(1)//char(0)//char(1), is_valid)
        case (15)
            call slhdsa_sign(long, text(1:100), many)
        case (16)
            is_valid = slhdsa_verify(open, text(1:100), many)
        end select
    end subroutine once

end program benchmark
