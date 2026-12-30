module fortcrypt_tls_hello
    !! First messages of TLS: what the client offers and what the server chooses (RFC 8446, 4.1).
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: be, u16
    use fortcrypt_curves, only: curve_t, curve_start, curve_public, curve_shared, unhex
    use fortcrypt_names, only: host_address
    use fortcrypt_sha2, only: sha2_hash, LONGEST_HASH
    use fortcrypt_signatures, only: method_t, SIGNED_RSA, SIGNED_PSS, SIGNED_ECDSA, SIGNED_ED25519
    use fortcrypt_tls_state
    use fortcrypt_x25519, only: x25519, x25519_public
    implicit none
    private

    public :: send_hello, read_hello, common_secret, own_share, scheme_method, read_protocol

    integer, parameter, public :: X25519_GROUP = 29, P256_GROUP = 23, P384_GROUP = 24

    ! ChaCha20 first, since AES without a table is slower. The first three are of TLS 1.3
    integer, parameter :: SUITES(9) = [4867, 4865, 4866, 52393, 52392, 49195, 49199, 49196, 49200]
    integer, parameter :: SCHEMES(9) = [1027, 2052, 1025, 1283, 2053, 1281, 2055, 2054, 1537]      ! of signatures

    integer, parameter :: E_HOST = 0, E_GROUPS = 10, E_FORMATS = 11, E_SCHEMES = 13, E_PROTOCOL = 16, E_EXTENDED = 23, &
        E_VERSIONS = 43, E_COOKIE = 44, E_SHARE = 51, E_RENEGOTIATION = 65281
    character(len=*), parameter :: RETRY = &
        'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c'          ! instead of random bytes

    type :: choice_t
        !! Extensions of a server hello.
        integer :: version = 12, group = 0
        type(part_t) :: share, cookie, protocol
        logical :: has_share = .false., has_cookie = .false., has_protocol = .false., is_extended = .false.
    end type choice_t

contains

    ! ------ From the client

    subroutine send_hello(tls, cookie)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: cookie                      ! that the server sent with its request for another hello
        character(len=:), allocatable :: all, share
        character(len=16) :: address
        integer :: n
        call host_address(tls%host, address, n)
        all = ''
        if (n == 0) call add(E_HOST, two(char(0)//two(tls%host)))
        call add(E_GROUPS, two(be(29_int64, 2)//be(23_int64, 2)//be(24_int64, 2)))
        call add(E_FORMATS, char(1)//char(0))
        call add(E_SCHEMES, two(list(SCHEMES)))
        if (len(tls%protocols) > 0) call add(E_PROTOCOL, two(protocol_list(tls%protocols)))
        call add(E_EXTENDED, '')
        call add(E_RENEGOTIATION, char(0))
        call add(E_VERSIONS, char(4)//char(3)//char(4)//char(3)//char(3))
        if (len(cookie) > 0) call add(E_COOKIE, two(cookie))
        call own_share(tls, share)
        call add(E_SHARE, two(be(int(tls%group, int64), 2)//two(share)))
        call send_message(tls, M_CLIENT_HELLO, char(3)//char(3)//tls%random//char(32)//tls%session//two(list(SUITES)) &
            //char(1)//char(0)//two(all))

    contains

        subroutine add(kind, body)
            integer, intent(in) :: kind
            character(len=*), intent(in) :: body
            all = all//be(int(kind, int64), 2)//two(body)
        end subroutine add
    end subroutine send_hello

    pure function two(text) result(bytes)                           ! with its length in two bytes before it
        character(len=*), intent(in) :: text
        character(len=len(text) + 2) :: bytes
        bytes = be(int(len(text), int64), 2)//text
    end function two

    pure function list(numbers) result(bytes)
        integer, intent(in) :: numbers(:)
        character(len=2*size(numbers)) :: bytes
        integer :: i
        do i = 1, size(numbers)
            bytes(2*i - 1:2*i) = be(int(numbers(i), int64), 2)
        end do
    end function list

    pure function protocol_list(names) result(bytes)                ! 'h2,http/1.1' with lengths instead of commas
        character(len=*), intent(in) :: names
        character(len=len(names) + 1) :: bytes
        integer :: i, n
        n = 0
        bytes = ' '//names
        do i = len(names) + 1, 1, -1
            if (i > 1 .and. bytes(i:i) /= ',') then
                n = n + 1
            else
                bytes(i:i) = char(n)
                n = 0
            end if
        end do
    end function protocol_list

    subroutine own_share(tls, share)                                ! the open value for tls%group
        type(tls_t), intent(in) :: tls
        character(len=:), allocatable, intent(out) :: share
        type(curve_t) :: curve
        logical :: is_valid
        integer :: n
        if (tls%group == X25519_GROUP) then
            allocate (character(len=32) :: share)
            call x25519_public(tls%secret, share)
            return
        end if
        n = merge(32, 48, tls%group == P256_GROUP)
        call curve_start(curve, 8*n)
        allocate (character(len=1 + 2*n) :: share)
        call curve_public(curve, tls%curve_secret(1:n), share, is_valid)
        if (.not. is_valid) share = ''                              ! once in 2**32 connections
    end subroutine own_share

    subroutine common_secret(tls, other, shared, is_valid)
        type(tls_t), intent(in) :: tls
        character(len=*), intent(in) :: other
        character(len=:), allocatable, intent(out) :: shared
        logical, intent(out) :: is_valid
        type(curve_t) :: curve
        integer :: n
        is_valid = .false.
        n = merge(48, 32, tls%group == P384_GROUP)
        allocate (character(len=n) :: shared)
        if (tls%group == X25519_GROUP) then
            if (len(other) == 32) call x25519(tls%secret, other, shared, is_valid)
        else
            call curve_start(curve, 8*n)
            call curve_shared(curve, tls%curve_secret(1:n), other, shared, is_valid)
        end if
    end subroutine common_secret

    pure type(method_t) function scheme_method(scheme) result(method)
        !! Of the offered ones, SIGNED_UNKNOWN for any other.
        integer, intent(in) :: scheme
        integer :: bits
        if (all(SCHEMES /= scheme)) return
        bits = 128*(scheme/256 - 2)
        select case (scheme)
        case (2052:2054)
            method = method_t(SIGNED_PSS, 128*(scheme - 2050))
        case (2055)
            method = method_t(SIGNED_ED25519, 0)
        case (1027, 1283)
            method = method_t(SIGNED_ECDSA, bits)
        case default
            method = method_t(SIGNED_RSA, bits)
        end select
    end function scheme_method

    ! ------ From the server

    subroutine read_hello(tls, body, whole)
        !! Leaves the version, the suite and the start of the transcript. A request for another hello is answered at once, and
        !! then the server hello is still to come.
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body, whole
        type(part_t) :: part, random, session, extensions
        type(choice_t) :: choice
        integer :: suite, version, method
        logical :: is_retry
        part = part_t(1, len(body))
        version = take_number(body, part, 2)
        call take_part(body, part, 0, random)
        call take_part(body, part, 1, session)
        suite = take_number(body, part, 2)
        method = take_number(body, part, 1)
        if (part%at <= part%last) then
            call take_part(body, part, 2, extensions)
            call read_extensions(tls, body, extensions, choice)
            if (.not. extensions%is_valid) part%is_valid = .false.
        end if
        if (tls%state == TLS_FAILED) return
        if (.not. part%is_valid .or. part%at <= part%last) then
            call tls_fail(tls, DECODE_ERROR, 'the hello of the server is damaged')
        else if (version /= 771) then
            call tls_fail(tls, PROTOCOL_VERSION, 'the server speaks neither TLS 1.2 nor TLS 1.3')
        else if (all(SUITES /= suite) .or. method /= 0 .or. ((suite/256 == 19) .neqv. (choice%version == 13))) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the server chose something that was not offered')
        end if
        if (tls%state == TLS_FAILED) return
        tls%server_random = body(random%at:random%last)
        is_retry = tls%server_random == unhex(RETRY)
        if (choice%version == 13) then
            call accept_13(tls, body, whole, session, suite, choice, is_retry)
        else
            call accept_12(tls, whole, suite, choice)
        end if
    end subroutine read_hello

    subroutine read_extensions(tls, text, part, choice)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: text
        type(part_t), intent(inout) :: part
        type(choice_t), intent(inout) :: choice
        type(part_t) :: value
        logical :: seen(0:63)
        integer :: kind
        seen = .false.
        do while (part%is_valid .and. part%at <= part%last)
            kind = take_number(text, part, 2)
            call take_part(text, part, 2, value)
            if (.not. part%is_valid) return
            if (seen(merge(kind, 63, kind < 63))) then
                call tls_fail(tls, ILLEGAL_PARAMETER, 'the server repeats an extension')
                return
            end if
            seen(merge(kind, 63, kind < 63)) = .true.
            select case (kind)
            case (E_VERSIONS)
                choice%version = 13
                if (take_number(text, value, 2) /= 772) &
                    call tls_fail(tls, ILLEGAL_PARAMETER, 'the server chose an unknown version')
            case (E_SHARE)
                choice%has_share = .true.
                choice%group = take_number(text, value, 2)
                if (value%at <= value%last) call take_part(text, value, 2, choice%share)
            case (E_COOKIE)
                choice%has_cookie = .true.
                call take_part(text, value, 2, choice%cookie)
            case (E_PROTOCOL)
                choice%has_protocol = .true.
                choice%protocol = value
                cycle
            case (E_EXTENDED)
                choice%is_extended = .true.
            case (E_RENEGOTIATION)
                if (take_number(text, value, 1) /= 0) &
                    call tls_fail(tls, HANDSHAKE_FAILURE, 'the server renews an unknown connection')
            case (E_FORMATS, E_HOST)
                cycle
            case default
                call tls_fail(tls, UNSUPPORTED_EXTENSION, 'the server answers an extension that was not sent')
            end select
            if (.not. value%is_valid .or. value%at <= value%last) part%is_valid = .false.
            if (tls%state == TLS_FAILED) return
        end do
    end subroutine read_extensions

    subroutine accept_13(tls, body, whole, session, suite, choice, is_retry)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body, whole
        type(part_t), intent(in) :: session
        integer, intent(in) :: suite
        type(choice_t), intent(in) :: choice
        logical, intent(in) :: is_retry
        if (body(session%at:session%last) /= tls%session .or. choice%has_protocol .or. choice%is_extended &
            .or. (tls%suite /= 0 .and. tls%suite /= suite) .or. (choice%has_cookie .and. .not. is_retry)) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the hello of the server does not fit')
            return
        end if
        tls%suite = suite
        tls%is_gcm = suite /= 4867
        tls%key_bytes = merge(16, 32, suite == 4865)
        if (is_retry) then
            call answer_retry(tls, body, whole, choice)
            return
        end if
        if (.not. choice%has_share .or. choice%group /= tls%group .or. choice%share%last < choice%share%at) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the server chose another group for the secret')
            return
        end if
        tls%version = 13
        call follow(tls, whole, merge(384, 256, suite == 4866))
        tls%share = body(choice%share%at:choice%share%last)
    end subroutine accept_13

    subroutine answer_retry(tls, body, whole, choice)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body, whole
        type(choice_t), intent(in) :: choice
        character(len=LONGEST_HASH) :: digest
        character(len=:), allocatable :: cookie
        integer :: bits
        cookie = ''
        if (choice%has_cookie) cookie = body(choice%cookie%at:choice%cookie%last)
        if (tls%has_retried) then
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server asks twice for another hello')
        else if (choice%has_share .and. choice%group /= P256_GROUP .and. choice%group /= P384_GROUP .or. &
            .not. (choice%has_share .or. choice%has_cookie) .or. choice%share%last >= choice%share%at) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the server asks for a hello that is not possible')
        end if
        if (tls%state == TLS_FAILED) return
        tls%has_retried = .true.
        if (choice%has_share) tls%group = choice%group
        bits = merge(384, 256, tls%suite == 4866)
        call sha2_hash(bits, tls%hello, digest)
        tls%hello = char(M_HASH)//be(int(bits/8, int64), 3)//digest(1:bits/8)//whole
        call start_transcript(tls, bits)
        call send_hello(tls, cookie)
    end subroutine answer_retry

    subroutine accept_12(tls, whole, suite, choice)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: whole
        integer, intent(in) :: suite
        type(choice_t), intent(in) :: choice
        character(len=8) :: ending
        ending = tls%server_random(25:32)
        if (tls%has_retried .or. choice%has_share .or. choice%has_cookie) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the server mixes TLS 1.2 and 1.3')
        else if (ending(1:7) == 'DOWNGRD') then                     ! it knows 1.3 but did not see that we do
            call tls_fail(tls, ILLEGAL_PARAMETER, 'somebody has forced the connection down to TLS 1.2')
        else if (choice%has_protocol) then
            call read_protocol(tls, whole(5:), choice%protocol)
        end if
        if (tls%state == TLS_FAILED) return
        tls%suite = suite
        tls%version = 12
        tls%is_extended = choice%is_extended
        tls%is_gcm = suite /= 52392 .and. suite /= 52393
        tls%key_bytes = merge(16, 32, suite == 49195 .or. suite == 49199)
        call follow(tls, whole, merge(384, 256, suite == 49196 .or. suite == 49200))
    end subroutine accept_12

    subroutine follow(tls, whole, bits)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: whole
        integer, intent(in) :: bits
        if (tls%bits == 0) call start_transcript(tls, bits)
        call add_message(tls, whole)
    end subroutine follow

    subroutine read_protocol(tls, text, value)
        !! The server names exactly one, and one of those that were offered.
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: text
        type(part_t), intent(in) :: value
        type(part_t) :: outer, names, name
        outer = value
        call take_part(text, outer, 2, names)
        call take_part(text, names, 1, name)
        if (.not. (outer%is_valid .and. names%is_valid) .or. outer%at <= outer%last .or. names%at <= names%last) then
            call tls_fail(tls, DECODE_ERROR, 'the choice of a protocol is damaged')
        else if (len(tls%protocols) == 0 .or. name%last < name%at) then
            call tls_fail(tls, UNSUPPORTED_EXTENSION, 'the server chose a protocol although none was offered')
        else if (index(','//tls%protocols//',', ','//text(name%at:name%last)//',') == 0) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the server chose a protocol that was not offered')
        else
            tls%protocol = text(name%at:name%last)
        end if
    end subroutine read_protocol

end module fortcrypt_tls_hello
