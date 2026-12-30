module fake_server
    !! A server of TLS 1.3 that can do everything wrong. It uses the keys of the library, which the tests against OpenSSL
    !! check, but writes its messages itself.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: be
    use fortcrypt_ed25519, only: ed25519_sign
    use fortcrypt_hmac, only: hkdf_extract, hmac
    use fortcrypt_sha2, only: sha2_hash
    use fortcrypt_tls_13, only: expand_label
    use fortcrypt_tls_records
    use fortcrypt_x25519, only: x25519, x25519_public
    implicit none
    private

    public :: fake_start, fake_message, fake_seal, message


    integer, parameter, public :: EXTENSIONS = 8, CERTIFICATE = 11, PROOF = 15, FINISHED = 20
    character(len=*), parameter, public :: SAID_BY_SERVER = 'TLS 1.3, server CertificateVerify'

    type, public :: fake_t
        character(len=:), allocatable :: certificate, secret    ! an Ed25519 key
        character(len=:), allocatable :: transcript             ! all messages so far
        character(len=32) :: server_secret = ''
        character(len=:), allocatable :: says                   ! what the signature is said to be for
        integer :: scheme = 2055
        type(cipher_t) :: writing
    end type fake_t

contains

    function message(kind, body) result(whole)
        integer, intent(in) :: kind
        character(len=*), intent(in) :: body
        character(len=len(body) + 4) :: whole
        whole = char(kind)//be(int(len(body), int64), 3)//body
    end function message

    subroutine fake_start(fake, hello, answer)
        !! Takes the first record of the client and gives the server hello, without the header of a record.
        type(fake_t), intent(inout) :: fake
        character(len=*), intent(in) :: hello
        character(len=:), allocatable, intent(out) :: answer
        character(len=32) :: own, open, shared, empty, stage, salt, key
        character(len=12) :: iv
        logical :: is_valid
        own = repeat('s', 32)
        call x25519_public(own, open)
        call x25519(own, hello(len(hello) - 31:), shared, is_valid)     ! the share is the last thing in the hello
        answer = message(2, char(3)//char(3)//repeat('r', 32)//char(32)//hello(45:76)//char(19)//char(3)//char(0) &
            //be(46_int64, 2)//be(43_int64, 2)//be(2_int64, 2)//char(3)//char(4) &
            //be(51_int64, 2)//be(36_int64, 2)//be(29_int64, 2)//be(32_int64, 2)//open)
        fake%transcript = hello(6:)//answer
        call sha2_hash(256, '', empty)
        call hkdf_extract(256, '', repeat(achar(0), 32), stage)
        call expand_label(256, stage, 'derived', empty, salt)
        call hkdf_extract(256, salt, shared, stage)
        call sha2_hash(256, fake%transcript, empty)
        call expand_label(256, stage, 's hs traffic', empty, fake%server_secret)
        call expand_label(256, fake%server_secret, 'key', '', key)
        call expand_label(256, fake%server_secret, 'iv', '', iv)
        call cipher_start(fake%writing, 13, .false., key, iv)
        if (.not. allocated(fake%says)) fake%says = SAID_BY_SERVER
    end subroutine fake_start

    subroutine fake_message(fake, kind, whole)
        !! The right message at this place, which is then part of the transcript.
        type(fake_t), intent(inout) :: fake
        integer, intent(in) :: kind
        character(len=:), allocatable, intent(out) :: whole
        character(len=32) :: digest, key, tag
        character(len=64) :: signature
        call sha2_hash(256, fake%transcript, digest)
        select case (kind)
        case (EXTENSIONS)
            whole = message(kind, be(0_int64, 2))
        case (CERTIFICATE)
            whole = message(kind, char(0)//be(int(len(fake%certificate) + 5, int64), 3) &
                //be(int(len(fake%certificate), int64), 3)//fake%certificate//be(0_int64, 2))
        case (PROOF)
            call ed25519_sign(fake%secret, repeat(' ', 64)//fake%says//achar(0)//digest, signature)
            whole = message(kind, be(int(fake%scheme, int64), 2)//be(64_int64, 2)//signature)
        case (FINISHED)
            call expand_label(256, fake%server_secret, 'finished', '', key)
            call hmac(256, key, digest, tag)
            whole = message(kind, tag)
        case default
            whole = message(kind, '')
        end select
        fake%transcript = fake%transcript//whole
    end subroutine fake_message

    subroutine fake_seal(fake, kind, text, bytes)
        type(fake_t), intent(inout) :: fake
        integer, intent(in) :: kind
        character(len=*), intent(in) :: text
        character(len=:), allocatable, intent(out) :: bytes
        type(buffer_t) :: buffer
        call cipher_seal(fake%writing, kind, text, buffer)
        call buffer_take(buffer, bytes)
    end subroutine fake_seal

end module fake_server
