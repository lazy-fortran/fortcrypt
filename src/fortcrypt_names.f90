module fortcrypt_names
    !! Whether a certificate is for a host (RFC 9525), and whether an authority may issue it (RFC 5280, 4.2.1.10).
    use fortcrypt_der
    use fortcrypt_x509, only: certificate_t
    implicit none
    private

    public :: host_matches, limits_allow, host_address, host_usual

    ! kinds of names in certificates
    integer, parameter :: DNS = 130, DIRECTORY = 164, ADDRESS = 135
    integer, parameter :: MOST_COMPARISONS = 100000

contains

    subroutine host_usual(host, usual, is_valid)
        !! Small letters, no dot at the end, no brackets around an IPv6 address. Valid are addresses and names of ASCII signs.
        character(len=*), intent(in) :: host
        character(len=:), allocatable, intent(out) :: usual
        logical, intent(out) :: is_valid
        character(len=16) :: bytes
        integer :: i, n
        n = len(host)
        usual = host
        if (n > 2) then
            if (host(1:1) == '[' .and. host(n:n) == ']') usual = host(2:n - 1)
        end if
        do i = 1, len(usual)
            usual(i:i) = small(usual(i:i))
        end do
        call host_address(usual, bytes, n)
        is_valid = n > 0
        if (is_valid) return
        n = len(usual)
        if (n > 1) then
            if (usual(n:n) == '.') usual = usual(1:n - 1)
        end if
        is_valid = is_name(usual)
    end subroutine host_usual

    pure logical function is_name(host)
        !! Labels of 1 to 63 letters, digits, hyphens and underscores, together at most 253 bytes, the last one not a number.
        character(len=*), intent(in) :: host
        integer :: first, i
        is_name = .false.
        if (len(host) < 1 .or. len(host) > 253) return
        if (verify(host, 'abcdefghijklmnopqrstuvwxyz0123456789-_.') > 0) return
        first = 1
        do i = 1, len(host) + 1
            if (i <= len(host)) then
                if (host(i:i) /= '.') cycle
            end if
            if (i == first .or. i - first > 63) return
            if (i > len(host)) is_name = verify(host(first:), '0123456789') > 0
            first = i + 1
        end do
    end function is_name

    pure character function small(c)
        character, intent(in) :: c
        small = c
        if (c >= 'A' .and. c <= 'Z') small = achar(iachar(c) + 32)
    end function small

    pure subroutine host_address(host, bytes, n)
        !! An IPv4 or IPv6 address as 4 or 16 bytes, n = 0 for anything else.
        character(len=*), intent(in) :: host
        character(len=16), intent(out) :: bytes
        integer, intent(out) :: n
        bytes = ''
        if (index(host, ':') > 0) then
            call take_ipv6(host, bytes, n)
        else
            call take_ipv4(host, bytes(1:4), n)
        end if
    end subroutine host_address

    pure subroutine take_ipv4(text, bytes, n)
        character(len=*), intent(in) :: text
        character(len=4), intent(out) :: bytes
        integer, intent(out) :: n
        integer :: at, dot, i, k, value
        n = 0
        bytes = ''
        at = 1
        do k = 1, 4
            if (at > len(text)) return
            dot = index(text(at:), '.')
            if ((dot == 0) .neqv. (k == 4)) return
            if (dot == 0) dot = len(text) - at + 2
            if (dot < 2 .or. dot > 4) return
            if (verify(text(at:at + dot - 2), '0123456789') > 0) return
            if (dot > 2 .and. text(at:at) == '0') return        ! some programs take it for an octal number
            value = 0
            do i = at, at + dot - 2
                value = 10*value + iachar(text(i:i)) - 48
            end do
            if (value > 255) return
            bytes(k:k) = char(value)
            at = at + dot
        end do
        n = 4
    end subroutine take_ipv4

    pure subroutine take_ipv6(text, bytes, n)
        character(len=*), intent(in) :: text
        character(len=16), intent(out) :: bytes
        integer, intent(out) :: n
        character(len=4) :: tail
        integer :: at, colon, i, k, gap, value
        n = 0
        bytes = repeat(achar(0), 16)
        gap = -1                                                ! bytes before "::"
        k = 0
        at = 1
        if (index(text, '::') == 1) then
            at = 2
        else if (index(text, ':') == 1) then
            return
        end if
        do while (at <= len(text))
            if (text(at:at) == ':') then                        ! the second one of "::"
                if (gap >= 0) return
                gap = k
                at = at + 1
                cycle
            end if
            if (k > 14) return
            colon = index(text(at:)//':', ':') + at - 1
            if (index(text(at:colon - 1), '.') > 0) then        ! ends with an IPv4 address
                if (colon <= len(text) .or. k > 12) return
                call take_ipv4(text(at:), tail, i)
                if (i == 0) return
                bytes(k + 1:k + 4) = tail
                k = k + 4
                exit
            end if
            if (colon - at > 4) return
            value = 0
            do i = at, colon - 1
                value = 16*value + index('0123456789abcdef', small(text(i:i))) - 1
                if (index('0123456789abcdef', small(text(i:i))) == 0) return
            end do
            bytes(k + 1:k + 2) = char(value/256)//char(modulo(value, 256))
            k = k + 2
            at = colon + 1
            if (at == len(text) + 1 .and. colon == len(text)) return    ! a single colon at the end
        end do
        if (gap >= 0) then
            if (k > 14) return
            bytes = bytes(1:gap)//repeat(achar(0), 16 - k)//bytes(gap + 1:k)
        else if (k < 16) then
            return
        end if
        n = 16
    end subroutine take_ipv6

    ! ------ Host

    logical function host_matches(certificate, host) result(is_right)
        !! `host` as host_usual gives it. Only the further names count, not the common name of the subject.
        type(certificate_t), intent(in) :: certificate
        character(len=*), intent(in) :: host
        character(len=16) :: bytes
        type(der_t) :: list, value
        integer :: n, tag
        call host_address(host, bytes, n)
        list = certificate%names
        is_right = .false.
        do while (der_tag(certificate%text, list) /= DER_NOTHING .and. .not. is_right)
            call der_next(certificate%text, list, tag, value)
            if (n > 0 .and. tag == ADDRESS) is_right = der_is(certificate%text, value, bytes(1:n))
            if (n == 0 .and. tag == DNS) is_right = name_matches(certificate%text(value%at:value%last), host)
        end do
    end function host_matches

    pure logical function name_matches(pattern, host)
        !! A star stands for the whole first label, if at least two more follow.
        character(len=*), intent(in) :: pattern, host
        integer :: dot
        name_matches = same_letters(pattern, host)
        if (name_matches .or. index(pattern, '*.') /= 1) return
        dot = index(host, '.')
        if (dot < 2 .or. index(pattern(3:), '.') == 0) return
        name_matches = same_letters(pattern(2:), host(dot:))
    end function name_matches

    pure logical function same_letters(a, b)
        character(len=*), intent(in) :: a, b
        integer :: i
        same_letters = .false.
        if (len(a) /= len(b)) return
        do i = 1, len(a)
            if (small(a(i:i)) /= small(b(i:i))) return
        end do
        same_letters = .true.
    end function same_letters

    ! ------ Limits of an authority

    logical function limits_allow(authority, certificate, host) result(is_right)
        !! Whether the names of a certificate below the authority, and the host that is wanted, keep to its limits. Names of
        !! a kind that is not known here are refused if the authority limits this kind.
        type(certificate_t), intent(in) :: authority, certificate
        character(len=*), intent(in) :: host
        character(len=16) :: bytes
        type(der_t) :: list, value, whole
        integer :: work, n, tag
        is_right = .true.
        if (.not. authority%has_limits) return
        work = 0
        call host_address(host, bytes, n)
        if (n > 0) then
            call apply(ADDRESS, bytes(1:n))
        else
            call apply(DNS, host)
        end if
        if (certificate%subject%last - certificate%subject%at > 1) &
            call apply(DIRECTORY, certificate%text(certificate%subject%at:certificate%subject%last))
        list = certificate%names
        do while (der_tag(certificate%text, list) /= DER_NOTHING .and. is_right)
            call der_next(certificate%text, list, tag, value, whole)
            if (.not. value%is_valid) is_right = .false.
            if (is_right) call apply(tag, certificate%text(value%at:value%last))
        end do

    contains

        subroutine apply(kind, name)
            integer, intent(in) :: kind
            character(len=*), intent(in) :: name
            logical :: is_limited, is_inside, is_known
            is_known = kind == DNS .or. kind == ADDRESS .or. kind == DIRECTORY
            call look_up(authority%text, authority%excluded, kind, name, work, is_limited, is_inside)
            if (is_limited .and. (is_inside .or. .not. is_known)) is_right = .false.
            call look_up(authority%text, authority%permitted, kind, name, work, is_limited, is_inside)
            if (is_limited .and. .not. is_inside) is_right = .false.
            if (work > MOST_COMPARISONS) is_right = .false.
        end subroutine apply
    end function limits_allow

    subroutine look_up(text, limits, kind, name, work, is_limited, is_inside)
        character(len=*), intent(in) :: text, name
        type(der_t), intent(in) :: limits
        integer, intent(in) :: kind
        integer, intent(inout) :: work
        logical, intent(out) :: is_limited, is_inside
        type(der_t) :: list, entry, base
        integer :: tag
        is_limited = .false.
        is_inside = .false.
        list = limits
        do while (der_tag(text, list) /= DER_NOTHING .and. work <= MOST_COMPARISONS)
            work = work + 1
            call der_open(text, list, DER_SEQUENCE, entry)
            call der_next(text, entry, tag, base)
            if (.not. der_end(entry)) then                      ! damage, or a minimum, which nobody uses
                work = MOST_COMPARISONS + 1
                return
            end if
            if (tag /= kind) cycle
            is_limited = .true.
            select case (kind)
            case (DNS)
                is_inside = is_inside .or. is_below_name(text(base%at:base%last), name)
            case (ADDRESS)
                is_inside = is_inside .or. is_in_network(text(base%at:base%last), name)
            case (DIRECTORY)
                is_inside = is_inside .or. is_below_directory(text(base%at:base%last), name)
            end select
        end do
    end subroutine look_up

    pure logical function is_below_name(base, name)
        !! "a.b" holds a.b and all below it, ".a.b" only what is below it.
        character(len=*), intent(in) :: base, name
        integer :: rest
        is_below_name = len(base) == 0
        rest = len(name) - len(base)
        if (is_below_name .or. rest < 0) return
        if (.not. same_letters(name(rest + 1:), base)) return
        is_below_name = rest == 0 .or. base(1:1) == '.'
        if (is_below_name) return
        is_below_name = name(rest:rest) == '.'
    end function is_below_name

    pure logical function is_in_network(base, name)             ! an address and its mask
        character(len=*), intent(in) :: base, name
        integer :: i, mask, n
        n = len(name)
        is_in_network = len(base) == 2*n
        if (.not. is_in_network) return
        do i = 1, n
            mask = iachar(base(n + i:n + i))
            if (iand(ieor(iachar(base(i:i)), iachar(name(i:i))), mask) /= 0) is_in_network = .false.
        end do
    end function is_in_network

    pure logical function is_below_directory(base, name)
        !! Both are sequences of parts, and the base has to be the beginning of the name, byte by byte.
        character(len=*), intent(in) :: base, name
        type(der_t) :: a, b, list_a, list_b, part_a, part_b
        a = der_all(base)
        b = der_all(name)
        call der_open(base, a, DER_SEQUENCE, list_a)
        call der_open(name, b, DER_SEQUENCE, list_b)
        is_below_directory = list_a%is_valid .and. list_b%is_valid
        do while (is_below_directory .and. der_tag(base, list_a) /= DER_NOTHING)
            call der_open(base, list_a, DER_SET, part_a)
            call der_open(name, list_b, DER_SET, part_b)
            is_below_directory = part_a%is_valid .and. part_b%is_valid
            if (is_below_directory) is_below_directory = der_is(base, part_a, name(part_b%at:part_b%last))
        end do
    end function is_below_directory

end module fortcrypt_names
