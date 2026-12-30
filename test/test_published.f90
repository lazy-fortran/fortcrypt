program test_published
    !! The vectors of Project Wycheproof and of NIST, which test/published/run fetches and hands over as lines, see convert.py
    !! beside it. They are not copied into this repository, so without the file named by FORTCRYPT_VECTORS nothing is tested here.
    use fortcrypt
    use fortstd_system, only: file_read_all
    use fortstd_status, only: status_t
    use fortstd_test, only: test_suite_t, test_suite_init, test_assert, test_suite_summary, test_suite_exit
    implicit none

    type :: text_t
        character(len=:), allocatable :: s
    end type text_t

    type(test_suite_t) :: suite
    type(text_t) :: part(10)
    type(curve_t) :: p256, p384
    type(status_t) :: status
    character(len=:), allocatable :: all, method
    character(len=1000) :: name
    integer :: first, last, line, n
    logical :: expected

    call get_environment_variable('FORTCRYPT_VECTORS', name)
    if (name == '') then
        print '(a)', 'test_published: no vectors, see test/published/run'
        stop
    end if
    call file_read_all(trim(name), all, status)
    if (.not. status%ok()) error stop 'test_published: the file with the vectors cannot be read'
    call test_suite_init(suite, 'published vectors')
    call curve_start(p256, 256)
    call curve_start(p384, 384)
    first = 1
    line = 0
    do while (first <= len(all))
        last = first + index(all(first:), new_line('a')) - 2
        line = line + 1
        call take_parts(all(first:last))
        write (name, '(a, " in line ", i0)') method, line
        call test_assert(suite, outcome() .eqv. expected, trim(name))
        first = last + 2
    end do
    call test_suite_summary(suite)
    call test_suite_exit(suite)

contains

    subroutine take_parts(text)
        character(len=*), intent(in) :: text
        integer :: at, next
        at = index(text, ' ')
        method = text(1:at - 1)
        expected = text(at + 1:at + 1) == '1'
        at = at + 3
        n = 0
        do while (at <= len(text))
            next = index(text(at:)//' ', ' ') + at - 1
            n = n + 1
            part(n)%s = ''
            if (text(at:next - 1) /= '-') part(n)%s = unhex(text(at:next - 1))
            at = next + 1
        end do
    end subroutine take_parts

    logical function outcome() result(is_right)
        !! Whether the operation accepts the input and gives the expected result.
        integer :: bits
        bits = 256
        if (index(method, '384', back=.true.) == len(method) - 2) bits = 384
        if (index(method, '512') > 0) bits = 512
        select case (method)
        case ('gcm', 'chacha')
            is_right = encryption()
        case ('hmac256', 'hmac384', 'hmac512', 'hkdf256', 'hkdf384', 'hkdf512')
            is_right = keyed_hash(bits)
        case ('x25519', 'ecdh256', 'ecdh384')
            is_right = exchange()
        case ('ed25519')
            is_right = ed25519_verify(part(1)%s, part(2)%s, part(3)%s)
        case ('slh-key', 'slh-sign', 'slh-verify')
            is_right = hash_signature()
        case default
            is_right = signature(bits)
        end select
    end function outcome

    logical function encryption() result(is_right)
        type(gcm_t) :: state
        character(len=:), allocatable :: bytes, back
        character(len=16) :: tag
        bytes = part(4)%s
        back = part(5)%s
        if (method == 'gcm') then
            call gcm_start(state, part(1)%s)
            call gcm_seal(state, part(2)%s, part(3)%s, bytes, tag)
            is_right = gcm_open(state, part(2)%s, part(3)%s, back, part(6)%s)
        else
            call chacha_seal(part(1)%s, part(2)%s, part(3)%s, bytes, tag)
            is_right = chacha_open(part(1)%s, part(2)%s, part(3)%s, back, part(6)%s)
        end if
        if (is_right) then
            is_right = bytes == part(5)%s .and. tag == part(6)%s .and. back == part(4)%s
        else
            call test_assert(suite, back == part(5)%s, 'bytes with a wrong tag are not decrypted')
        end if
    end function encryption

    logical function keyed_hash(bits) result(is_right)
        integer, intent(in) :: bits
        character(len=LONGEST_HASH) :: tag
        character(len=:), allocatable :: output
        if (method(1:4) == 'hmac') then
            call hmac(bits, part(1)%s, part(2)%s, tag)
            is_right = tag(1:len(part(3)%s)) == part(3)%s
        else
            call hkdf_extract(bits, part(2)%s, part(1)%s, tag)
            output = part(4)%s
            call hkdf_expand(bits, tag(1:bits/8), part(3)%s, output)
            is_right = output == part(4)%s
        end if
    end function keyed_hash

    logical function exchange() result(is_right)
        character(len=32) :: shared
        character(len=48) :: longer
        select case (method)
        case ('x25519')
            call x25519(part(2)%s, part(1)%s, shared, is_right)
            is_right = is_right .and. shared == part(3)%s
        case ('ecdh256')
            call curve_shared(p256, part(2)%s, part(1)%s, shared, is_right)
            is_right = is_right .and. shared == part(3)%s
        case ('ecdh384')
            call curve_shared(p384, part(2)%s, part(1)%s, longer, is_right)
            is_right = is_right .and. longer == part(3)%s
        end select
    end function exchange

    logical function signature(bits) result(is_right)
        integer, intent(in) :: bits
        type(rsa_t) :: key
        character(len=LONGEST_HASH) :: digest
        is_right = .false.
        if (method(1:5) == 'ecdsa') then
            call sha2_hash(bits, part(2)%s, digest)
            if (method(6:8) == '256') is_right = ecdsa_verify(p256, part(1)%s, digest(1:bits/8), part(3)%s, part(4)%s)
            if (method(6:8) == '384') is_right = ecdsa_verify(p384, part(1)%s, digest(1:bits/8), part(3)%s, part(4)%s)
            return
        end if
        call rsa_start(key, part(1)%s, part(2)%s, is_right)
        if (.not. is_right) return
        call sha2_hash(bits, part(3)%s, digest)
        if (method(1:3) == 'rsa') then
            is_right = rsa_verify(key, bits, digest(1:bits/8), part(4)%s)
        else
            is_right = rsa_verify_pss(key, bits, digest(1:bits/8), part(4)%s, 256*iachar(part(5)%s(1:1)) + iachar(part(5)%s(2:2)))
        end if
    end function signature

    logical function hash_signature() result(is_right)
        character(len=64) :: secret
        character(len=32) :: open
        character(len=SLHDSA_SIGNATURE) :: signature
        select case (method)
        case ('slh-key')
            call slhdsa_public(part(1)%s, secret, open)
            is_right = secret == part(2)%s .and. open == part(3)%s
        case ('slh-sign')
            if (len(part(4)%s) == 0) then
                call slhdsa_sign(part(1)%s, part(2)%s, signature, context=part(3)%s)
            else
                call slhdsa_sign(part(1)%s, part(2)%s, signature, part(4)%s, part(3)%s)
            end if
            is_right = signature == part(5)%s
        case default
            is_right = slhdsa_verify(part(1)%s, part(2)%s, part(4)%s, part(3)%s)
        end select
    end function hash_signature

end program test_published
