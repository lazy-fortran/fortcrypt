program test_handshake
    !! The client of TLS against a server that does not keep to the rules, all in memory, and the keys of RFC 8448.
    use, intrinsic :: iso_fortran_env, only: int64, real64
    use fake_server
    use fortcrypt
    use fortcrypt_bytes, only: be
    use fortcrypt_curves, only: unhex
    use fortcrypt_tls_13, only: expand_label, handle_13
    use fortcrypt_tls_12, only: handle_12
    use fortcrypt_tls_state, only: start_transcript
    use fortstd_bytes, only: base64_decode
    use fortstd_status, only: status_t
    use fortstd_system, only: file_read_all, folder_remove
    use fortstd_test, only: test_suite_t, test_suite_init, test_assert, test_suite_summary, test_suite_exit
    use helpers, only: make_certificates, find_case, part_of
    implicit none

    integer, parameter :: USUAL(4) = [EXTENSIONS, CERTIFICATE, PROOF, FINISHED]
    type(test_suite_t) :: suite
    type(status_t) :: status
    type(trust_t) :: root
    character(len=:), allocatable :: folder, cases, line, name, certificate_text, secret

    call test_suite_init(suite, 'handshake')
    call make_certificates(folder, cases, root)
    call find_case(cases, 'key ed', line)
    call part_of(line, 3, name)
    call read_pem(folder//'/'//name, certificate_text)
    call read_pem(folder//'/ed.key', secret)
    secret = secret(len(secret) - 31:)
    call trust_issuer()
    call published()
    call orders()
    call signatures()
    call hellos()
    call old_orders()
    call changes()
    call records()
    call noise()
    call folder_remove(folder, status)
    deallocate (folder, cases, line, name, certificate_text, secret)
    call test_suite_summary(suite)
    call test_suite_exit(suite)

contains

    subroutine check(condition, name)
        logical, intent(in) :: condition
        character(len=*), intent(in) :: name
        call test_assert(suite, condition, name)
    end subroutine check

    subroutine read_pem(name, bytes)                ! the first block of the file
        character(len=*), intent(in) :: name
        character(len=:), allocatable, intent(out) :: bytes
        character(len=:), allocatable :: text, letters
        logical :: is_valid
        integer :: first, i, last
        call file_read_all(name, text, status)
        first = index(text, new_line('a')) + 1
        last = index(text, '-----END') - 1
        letters = ''
        do i = first, last
            if (text(i:i) /= new_line('a')) letters = letters//text(i:i)
        end do
        call base64_decode(letters, bytes, is_valid)
        if (.not. is_valid) error stop 'not a PEM file'
    end subroutine read_pem

    subroutine trust_issuer()                       ! so that the server needs to send its own certificate only
        type(trust_t) :: chain
        call trust_add_file(chain, folder//'/'//name, status)
        root%certificates = chain%certificates(2:2)
        root%n = 1
    end subroutine trust_issuer

    ! ------ Keys of RFC 8448, section 3

    subroutine published()
        character(len=32) :: output, stage, server
        character(len=*), parameter :: HASH = '860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8'
        stage = unhex('1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac')
        call expand_label(256, stage, 'c hs traffic', unhex(HASH), output)
        call check(output == unhex('b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21'), 'secret of the client')
        call expand_label(256, stage, 's hs traffic', unhex(HASH), server)
        call check(server == unhex('b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38'), 'secret of the server')
        call expand_label(256, server, 'key', '', output(1:16))
        call check(output(1:16) == unhex('3fce516009c21727d0f2e4e86ee403bc'), 'key')
        call expand_label(256, server, 'iv', '', output(1:12))
        call check(output(1:12) == unhex('5d313eb2671276ee13000b30'), 'start of the nonces')
    end subroutine published

    ! ------ TLS 1.3

    function open_record(kind, text) result(bytes)
        integer, intent(in) :: kind
        character(len=*), intent(in) :: text
        character(len=len(text) + 5) :: bytes
        bytes = char(kind)//char(3)//char(3)//be(int(len(text), int64), 2)//text
    end function open_record

    subroutine start(tls, fake, hello)
        type(tls_t), intent(out) :: tls
        type(fake_t), intent(inout) :: fake
        character(len=:), allocatable, intent(out) :: hello     ! of the server
        character(len=:), allocatable :: asked
        fake%certificate = certificate_text
        if (.not. allocated(fake%secret)) fake%secret = secret
        call tls_start(tls, 'site.test', status)
        call tls_output(tls, asked)
        call fake_start(fake, asked, hello)
    end subroutine start

    subroutine say(tls, fake, kind, text)
        type(tls_t), intent(inout) :: tls
        type(fake_t), intent(inout) :: fake
        integer, intent(in) :: kind
        character(len=*), intent(in) :: text
        character(len=:), allocatable :: bytes
        call fake_seal(fake, kind, text, bytes)
        call tls_receive(tls, bytes, root)
    end subroutine say

    subroutine play(tls, fake, kinds)               ! messages of these kinds, with a hash that fits to them
        type(tls_t), intent(out) :: tls
        type(fake_t), intent(inout) :: fake
        integer, intent(in) :: kinds(:)
        character(len=:), allocatable :: hello, whole
        integer :: i
        call start(tls, fake, hello)
        call tls_receive(tls, open_record(22, hello), root)
        do i = 1, size(kinds)
            call fake_message(fake, kinds(i), whole)
            call say(tls, fake, 22, whole)
        end do
    end subroutine play

    subroutine orders()
        call order(USUAL, .true., 'the usual order')
        call order([EXTENSIONS, FINISHED], .false., 'no certificate')
        call order([EXTENSIONS, CERTIFICATE, FINISHED], .false., 'no signature')
        call order([EXTENSIONS, PROOF, FINISHED], .false., 'a signature without a certificate')
        call order([CERTIFICATE, PROOF, FINISHED], .false., 'no extensions')
        call order([FINISHED], .false., 'only the end')
        call order([EXTENSIONS, CERTIFICATE, CERTIFICATE, PROOF, FINISHED], .false., 'two certificates')
        call order([EXTENSIONS, EXTENSIONS, CERTIFICATE, PROOF, FINISHED], .false., 'extensions twice')
        call order([EXTENSIONS, PROOF, CERTIFICATE, FINISHED], .false., 'the signature before the certificate')
        call order([EXTENSIONS, CERTIFICATE, PROOF, 2, FINISHED], .false., 'another hello later')
        call order([EXTENSIONS, CERTIFICATE, PROOF, 24, FINISHED], .false., 'new keys before the end')
        call order([EXTENSIONS, CERTIFICATE, PROOF, 4, FINISHED], .false., 'a ticket before the end')
        call order([EXTENSIONS, 14, FINISHED], .false., 'a message of TLS 1.2')
    end subroutine orders

    subroutine order(kinds, is_right, name)
        integer, intent(in) :: kinds(:)
        logical, intent(in) :: is_right
        character(len=*), intent(in) :: name
        type(tls_t) :: tls
        type(fake_t) :: fake
        call play(tls, fake, kinds)
        call check(tls%state == merge(TLS_READY, TLS_FAILED, is_right), name)
    end subroutine order

    subroutine signatures()
        type(tls_t) :: tls
        type(fake_t) :: fake
        fake%secret = repeat('x', 32)
        call play(tls, fake, USUAL)
        call check(tls%state == TLS_FAILED .and. tls%message == 'the signature of the server is wrong', 'the key of somebody else')
        fake%secret = secret
        fake%says = 'TLS 1.3, client CertificateVerify'
        call play(tls, fake, USUAL)
        call check(tls%state == TLS_FAILED .and. tls%message == 'the signature of the server is wrong', 'a signature of a client')
        fake%says = SAID_BY_SERVER
        fake%scheme = 1025
        call play(tls, fake, USUAL)
        call check(tls%state == TLS_FAILED, 'a way to sign that TLS 1.3 does not allow')
        fake%scheme = 1027
        call play(tls, fake, USUAL)
        call check(tls%state == TLS_FAILED, 'a way to sign that does not fit to the key')
        fake%scheme = 2055
        call play(tls, fake, USUAL)
        call check(tls%state == TLS_READY, 'the right signature')
    end subroutine signatures

    subroutine changes()
        !! One changed bit in each byte of each message, before it is encrypted. The server does not know of it.
        type(tls_t) :: tls
        type(fake_t) :: fake
        character(len=:), allocatable :: all, hello, whole
        integer :: accepted, byte, i, n
        accepted = 0
        n = 1
        byte = 0
        do while (byte < n)
            byte = byte + 1
            call start(tls, fake, hello)
            all = hello
            do i = 1, 4
                call fake_message(fake, USUAL(i), whole)
                all = all//whole
            end do
            n = len(all)
            all(byte:byte) = char(ieor(iachar(all(byte:byte)), 2**mod(byte*5, 8)))
            call tls_receive(tls, open_record(22, all(1:len(hello))), root)
            call say(tls, fake, 22, all(len(hello) + 1:))
            if (tls%state == TLS_READY) accepted = accepted + 1
        end do
        call check(n > 500 .and. accepted == 0, 'no changed message is accepted')
    end subroutine changes

    subroutine records()
        type(tls_t) :: tls
        type(fake_t) :: fake
        character(len=:), allocatable :: bytes, hello, whole
        integer :: i
        call play(tls, fake, [EXTENSIONS])
        call fake_message(fake, CERTIFICATE, whole)
        call say(tls, fake, 22, whole(1:100))
        call say(tls, fake, 21, char(1)//char(90))
        call check(tls%state == TLS_FAILED, 'an alert within a message')
        call play(tls, fake, [EXTENSIONS])
        call say(tls, fake, 23, 'data')
        call check(tls%state == TLS_FAILED, 'data before the end of the handshake')
        call play(tls, fake, [EXTENSIONS])
        call say(tls, fake, 22, '')
        call check(tls%state == TLS_FAILED, 'an empty record within the handshake')
        call play(tls, fake, [EXTENSIONS])
        call fake_message(fake, CERTIFICATE, whole)
        call tls_receive(tls, open_record(22, whole), root)
        call check(tls%state == TLS_FAILED, 'an open message after the hello')
        call play(tls, fake, [EXTENSIONS])
        do i = 1, 3
            call tls_receive(tls, open_record(20, char(1)), root)
        end do
        call check(tls%state == TLS_FAILED, 'many announcements of keys')
        call play(tls, fake, [EXTENSIONS])
        call say(tls, fake, 22, char(11)//char(255)//char(255)//char(255))
        call check(tls%state == TLS_FAILED, 'a message of 16 MiB')
        call start(tls, fake, hello)
        call tls_receive(tls, char(22)//char(3)//char(3)//char(255)//char(255), root)
        call check(tls%state == TLS_FAILED, 'a record of 64 KiB')
        call start(tls, fake, hello)
        call fake_message(fake, EXTENSIONS, whole)
        call tls_receive(tls, open_record(22, hello//whole), root)
        call check(tls%state == TLS_FAILED, 'an open message in the record of the hello')
        call tls_output(tls, bytes)
        call tls_receive(tls, bytes, root)
        call check(tls%state == TLS_FAILED, 'a failed connection stays so')
        call tls_write(tls, 'secret')
        call tls_output(tls, bytes)
        call check(len(bytes) == 0, 'nothing is sent after a failure')
    end subroutine records

    subroutine hellos()
        !! Server hellos with one thing that is wrong.
        character(len=*), parameter :: RETRY = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c'
        character(len=:), allocatable :: p256
        type(tls_t) :: tls
        p256 = be(43_int64, 2)//be(2_int64, 2)//char(3)//char(4)//be(51_int64, 2)//be(2_int64, 2)//be(23_int64, 2)
        call one_hello(tls, unhex(RETRY), 4867, p256)
        call check(tls%state == TLS_HANDSHAKE .and. tls%has_retried, 'another hello')
        call next_hello(tls, unhex(RETRY), 4867, p256)
        call check(tls%state == TLS_FAILED, 'another hello twice')
        call one_hello(tls, unhex(RETRY), 4867, p256)
        call next_hello(tls, repeat('r', 32), 4865, p256)
        call check(tls%state == TLS_FAILED, 'another cipher after another hello')
        call one_hello(tls, unhex(RETRY), 4867, p256(1:11)//char(29))
        call check(tls%state == TLS_FAILED, 'another hello for the same group')
        call one_hello(tls, unhex(RETRY), 4867, p256(1:6))
        call check(tls%state == TLS_FAILED, 'another hello without a reason')
        call one_hello(tls, repeat('r', 32), 4867, p256)
        call check(tls%state == TLS_FAILED, 'a hello without a share')
        call one_hello(tls, repeat('r', 32), 4867, p256(1:8)//be(36_int64, 2) &
            //be(29_int64, 2)//be(32_int64, 2)//repeat(achar(0), 32))
        call check(tls%state == TLS_FAILED .and. index(tls%message, 'open value') > 0, 'a share that gives no secret')
        call one_hello(tls, repeat('r', 24)//'DOWNGRD'//char(1), 49195, '')
        call check(tls%state == TLS_FAILED .and. index(tls%message, 'forced') > 0, 'forced down to TLS 1.2')
        call one_hello(tls, repeat('r', 32), 49195, '')
        call check(tls%state == TLS_HANDSHAKE .and. tls%version == 12, 'a hello of TLS 1.2')
        call one_hello(tls, repeat('r', 32), 49171, '')
        call check(tls%state == TLS_FAILED, 'an old cipher')
        call one_hello(tls, repeat('r', 32), 4867, '')
        call check(tls%state == TLS_FAILED, 'a cipher of TLS 1.3 in TLS 1.2')
        call one_hello(tls, repeat('r', 32), 49195, be(23_int64, 2)//be(0_int64, 2)//be(23_int64, 2)//be(0_int64, 2))
        call check(tls%state == TLS_FAILED, 'an extension twice')
        call one_hello(tls, repeat('r', 32), 49195, be(5_int64, 2)//be(0_int64, 2))
        call check(tls%state == TLS_FAILED, 'an extension that was not asked for')
        call one_hello(tls, repeat('r', 32), 49195, be(16_int64, 2)//be(5_int64, 2)//be(3_int64, 2)//char(2)//'h2')
        call check(tls%state == TLS_FAILED, 'a protocol that was not offered')
    end subroutine hellos

    subroutine one_hello(tls, random, suite, extensions)
        type(tls_t), intent(out) :: tls
        character(len=*), intent(in) :: random, extensions
        integer, intent(in) :: suite
        call tls_start(tls, 'site.test', status)
        call next_hello(tls, random, suite, extensions)
    end subroutine one_hello

    subroutine next_hello(tls, random, suite, extensions)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: random, extensions
        integer, intent(in) :: suite
        call tls_receive(tls, open_record(22, message(2, char(3)//char(3)//random//char(32)//tls%session &
            //be(int(suite, int64), 2)//char(0)//be(int(len(extensions), int64), 2)//extensions)), root)
    end subroutine next_hello

    ! ------ TLS 1.2

    subroutine old_orders()
        !! Everything is open here until the server is known, so all of this can come from anybody.
        character(len=:), allocatable :: sent
        character(len=*), parameter :: CHANGE = char(20)//char(3)//char(3)//char(0)//char(1)//char(1)
        sent = open_record(22, message(11, be(int(len(certificate_text) + 3, int64), 3) &
            //be(int(len(certificate_text), int64), 3)//certificate_text))
        call old_order(sent, .true., 'the certificate')
        call old_order(open_record(22, message(14, '')), .false., 'no certificate')
        call old_order(CHANGE, .false., 'new keys at once')
        call old_order(sent//open_record(22, message(14, '')), .false., 'no share')
        call old_order(sent//CHANGE, .false., 'new keys without a share')
        call old_order(sent//open_record(22, message(20, repeat('x', 12))), .false., 'the end without a share')
        call old_order(sent//open_record(23, 'data'), .false., 'open data')
        call old_order(sent//open_record(22, message(12, char(3)//be(29_int64, 2)//char(32)//repeat('p', 32) &
            //be(2055_int64, 2)//be(64_int64, 2)//repeat('x', 64))), .false., 'a wrong signature of the share')
    end subroutine old_orders

    subroutine old_order(bytes, is_right, name)
        character(len=*), intent(in) :: bytes, name
        logical, intent(in) :: is_right
        type(tls_t) :: tls
        call one_hello(tls, repeat('r', 32), 49195, '')
        call tls_receive(tls, bytes, root)
        call check(tls%state == merge(TLS_HANDSHAKE, TLS_FAILED, is_right), 'TLS 1.2: '//name)
    end subroutine old_order

    ! ------ Random bytes

    integer function dice(n)                        ! from 0 to n - 1
        integer, intent(in) :: n
        real(real64) :: r
        call random_number(r)
        dice = min(int(r*n), n - 1)
    end function dice

    subroutine spoil(text)                          ! some changed, missing or repeated bytes
        character(len=:), allocatable, intent(inout) :: text
        integer :: at, i
        do i = 1, 1 + dice(3)
            if (len(text) < 2) return
            at = 1 + dice(len(text) - 1)
            select case (dice(4))
            case (0)
                text(at:at) = char(dice(256))
            case (1)
                text(at:at) = char(merge(0, 255, dice(2) == 0))
            case (2)
                text = text(1:at)//text(at + 1 + dice(min(len(text) - at, 9)):)
            case (3)
                text = text(1:at)//text(max(1, at - dice(9)):)
            end select
        end do
    end subroutine spoil

    subroutine noise()
        !! Under the sanitizers of a debug build: no message may be read behind its end, and none leads to an open connection.
        character(len=:), allocatable :: bytes, hello, whole
        type(tls_t) :: tls
        type(fake_t) :: fake
        integer :: accepted, i, k
        call random_seed(put=[(i*7919, i=1, 64)])
        accepted = 0
        call start(tls, fake, hello)
        do i = 1, 8000
            if (mod(i, 4) == 2) then
                call start(tls, fake, hello)
            else
                call tls_start(tls, 'site.test', status)
            end if
            select case (mod(i, 4))
            case (0)                                ! no order at all
                allocate (character(len=dice(200)) :: bytes)
                do k = 1, len(bytes)
                    bytes(k:k) = char(dice(256))
                end do
                if (dice(2) == 0) bytes = open_record(20 + dice(4), bytes)
                call tls_receive(tls, bytes, root)
                deallocate (bytes)
            case (1)
                whole = hello(1:39)//tls%session//hello(72:)
                call spoil(whole)
                call tls_receive(tls, open_record(22, whole), root)
            case (2)                                ! a message that is damaged before it is encrypted
                call tls_receive(tls, open_record(22, hello), root)
                call fake_message(fake, EXTENSIONS, whole)
                if (dice(3) == 0) call spoil(whole)
                call say(tls, fake, 22, whole)
                call fake_message(fake, CERTIFICATE, whole)
                call spoil(whole)
                call say(tls, fake, 22, whole)
            case (3)
                call parsers(tls)
            end select
            if (tls%state == TLS_READY) accepted = accepted + 1
        end do
        call check(accepted == 0, 'random bytes')
    end subroutine noise

    subroutine parsers(tls)                         ! damaged contents of messages with the right frame
        type(tls_t), intent(inout) :: tls
        character(len=:), allocatable :: body
        integer, parameter :: KINDS(4) = [8, 13, 14, 20]
        integer :: kind, version
        version = 12 + dice(2)
        tls%version = version
        call start_transcript(tls, 256)
        tls%awaits = 2 + dice(7)
        if (dice(2) == 0) then
            kind = 11
            tls%awaits = 3
            body = be(int(len(certificate_text) + 3, int64), 3)//be(int(len(certificate_text), int64), 3)//certificate_text
            if (version == 13) body = char(0)//be(int(len(certificate_text) + 5, int64), 3)//body(4:)//be(0_int64, 2)
        else
            kind = KINDS(1 + dice(4))
            body = be(9_int64, 2)//be(16_int64, 2)//be(5_int64, 2)//be(3_int64, 2)//char(2)//'h2'
        end if
        call spoil(body)
        if (version == 13) then
            call handle_13(tls, kind, body, message(kind, body), root)
        else
            call handle_12(tls, kind, body, message(kind, body), root)
        end if
    end subroutine parsers

end program test_handshake
