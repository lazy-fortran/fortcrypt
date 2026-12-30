module fortcrypt_x25519
    !! Exchange of a secret with X25519 (RFC 7748), and numbers modulo 2**255 - 19 for it and for Ed25519.
    !! A number has 5 parts of 51 bits, the lowest first. Products leave parts below 2**52. The factors of a product may
    !! have parts below 2**55, so one sum or difference of products, or a sum of two such, needs no carry.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: same, wipe
    implicit none
    private

    public :: x25519, x25519_public
    public :: mul, sqr, add, sub, power, invert, take_bytes, give_bytes, choose

    integer, parameter :: wide = selected_int_kind(38)
    integer(int64), parameter :: LOW51 = 2251799813685247_int64

contains

    pure function mul(a, b) result(r)
        integer(int64), intent(in) :: a(5), b(5)
        integer(int64) :: r(5), c(5)
        integer(wide) :: t(5)
        c = 19*b                                    ! 2**255 is the same as 19
        t(1) = int(a(1), wide)*b(1) + int(a(2), wide)*c(5) + int(a(3), wide)*c(4) + int(a(4), wide)*c(3) + int(a(5), wide)*c(2)
        t(2) = int(a(1), wide)*b(2) + int(a(2), wide)*b(1) + int(a(3), wide)*c(5) + int(a(4), wide)*c(4) + int(a(5), wide)*c(3)
        t(3) = int(a(1), wide)*b(3) + int(a(2), wide)*b(2) + int(a(3), wide)*b(1) + int(a(4), wide)*c(5) + int(a(5), wide)*c(4)
        t(4) = int(a(1), wide)*b(4) + int(a(2), wide)*b(3) + int(a(3), wide)*b(2) + int(a(4), wide)*b(1) + int(a(5), wide)*c(5)
        t(5) = int(a(1), wide)*b(5) + int(a(2), wide)*b(4) + int(a(3), wide)*b(3) + int(a(4), wide)*b(2) + int(a(5), wide)*b(1)
        r = carried(t)
    end function mul

    pure function sqr(a) result(r)
        integer(int64), intent(in) :: a(5)
        integer(int64) :: r(5), d(5), c4, c5
        integer(wide) :: t(5)
        d = 2*a
        c4 = 19*a(4)
        c5 = 19*a(5)
        t(1) = int(a(1), wide)*a(1) + int(d(2), wide)*c5 + int(d(3), wide)*c4
        t(2) = int(d(1), wide)*a(2) + int(d(3), wide)*c5 + int(a(4), wide)*c4
        t(3) = int(d(1), wide)*a(3) + int(a(2), wide)*a(2) + int(d(4), wide)*c5
        t(4) = int(d(1), wide)*a(4) + int(d(2), wide)*a(3) + int(a(5), wide)*c5
        t(5) = int(d(1), wide)*a(5) + int(d(2), wide)*a(4) + int(a(3), wide)*a(3)
        r = carried(t)
    end function sqr

    pure function carried(t) result(r)
        integer(wide), intent(in) :: t(5)
        integer(int64) :: r(5)
        integer(wide) :: c
        integer(wide), parameter :: LOW = int(LOW51, wide)
        c = t(1)
        r(1) = int(iand(c, LOW), int64)
        c = t(2) + shiftr(c, 51)
        r(2) = int(iand(c, LOW), int64)
        c = t(3) + shiftr(c, 51)
        r(3) = int(iand(c, LOW), int64)
        c = t(4) + shiftr(c, 51)
        r(4) = int(iand(c, LOW), int64)
        c = t(5) + shiftr(c, 51)
        r(5) = int(iand(c, LOW), int64)
        c = r(1) + 19*shiftr(c, 51)
        r(1) = int(iand(c, LOW), int64)
        r(2) = r(2) + int(shiftr(c, 51), int64)
    end function carried

    pure function add(a, b) result(r)
        integer(int64), intent(in) :: a(5), b(5)
        integer(int64) :: r(5)
        r = a + b
    end function add

    pure function sub(a, b) result(r)               ! + 8 times the modulus. The parts of b are below 2**54 - 152
        integer(int64), intent(in) :: a(5), b(5)
        integer(int64) :: r(5)
        integer(int64), parameter :: EIGHT(5) = [18014398509481832_int64, 18014398509481976_int64, 18014398509481976_int64, &
            18014398509481976_int64, 18014398509481976_int64]
        r = a + EIGHT - b
    end function sub

    pure function power(a, bits, zeros) result(r)
        !! a to the power of 2**bits - 1 without the bits whose numbers stand in `zeros`.
        integer(int64), intent(in) :: a(5)
        integer, intent(in) :: bits, zeros(:)
        integer(int64) :: r(5)
        integer :: i
        r = [1_int64, 0_int64, 0_int64, 0_int64, 0_int64]
        do i = bits - 1, 0, -1
            r = sqr(r)
            if (all(zeros /= i)) r = mul(r, a)
        end do
    end function power

    pure function invert(a) result(r)               ! a**(2**255 - 21), and 0 for 0
        integer(int64), intent(in) :: a(5)
        integer(int64) :: r(5)
        r = power(a, 255, [2, 4])
    end function invert

    pure function take_bytes(bytes) result(r)       ! the lowest first. The highest bit does not count
        character(len=32), intent(in) :: bytes
        integer(int64) :: r(5)
        integer :: i, bit
        r = 0
        do i = 0, 254
            bit = iand(shiftr(iachar(bytes(i/8 + 1:i/8 + 1)), modulo(i, 8)), 1)
            r(i/51 + 1) = ior(r(i/51 + 1), shiftl(int(bit, int64), modulo(i, 51)))
        end do
    end function take_bytes

    pure function give_bytes(a) result(bytes)       ! the one form below 2**255 - 19
        integer(int64), intent(in) :: a(5)
        character(len=32) :: bytes
        integer(int64) :: t(5), m(5), keep
        integer :: i, j, value, bit
        t = a
        do i = 1, 3
            do j = 1, 4
                t(j + 1) = t(j + 1) + shiftr(t(j), 51)
                t(j) = iand(t(j), LOW51)
            end do
            t(1) = t(1) + 19*shiftr(t(5), 51)
            t(5) = iand(t(5), LOW51)
        end do
        m = t
        m(1) = m(1) + 19                            ! t + 19 - 2**255
        do j = 1, 4
            m(j + 1) = m(j + 1) + shiftr(m(j), 51)
            m(j) = iand(m(j), LOW51)
        end do
        m(5) = m(5) - LOW51 - 1
        keep = shifta(m(5), 63)                     ! all bits, if t is below the modulus
        t = ior(iand(t, keep), iand(m, not(keep)))
        do i = 0, 31
            value = 0
            do j = 8*i, min(8*i + 7, 254)
                bit = int(iand(shiftr(t(j/51 + 1), modulo(j, 51)), 1_int64))
                value = value + shiftl(bit, j - 8*i)
            end do
            bytes(i + 1:i + 1) = char(value)
        end do
    end function give_bytes

    pure subroutine choose(a, b, choice)            ! a = b, if choice is 1
        integer(int64), intent(inout) :: a(5)
        integer(int64), intent(in) :: b(5), choice
        a = ieor(a, iand(-choice, ieor(a, b)))
    end subroutine choose

    pure subroutine swap(a, b, choice)              ! if choice is 1
        integer(int64), intent(inout) :: a(5), b(5)
        integer(int64), intent(in) :: choice
        integer(int64) :: t(5)
        t = iand(-choice, ieor(a, b))
        a = ieor(a, t)
        b = ieor(b, t)
    end subroutine swap

    subroutine x25519_public(secret, open)
        character(len=32), intent(in) :: secret     ! any 32 random bytes
        character(len=32), intent(out) :: open
        logical :: is_valid
        call x25519(secret, char(9)//repeat(achar(0), 31), open, is_valid)
    end subroutine x25519_public

    subroutine x25519(secret, other, shared, is_valid)
        !! The common secret of both sides from the own secret and the open value of the other side. It is not valid if it
        !! is 0, which means that the other side did not take part in it.
        character(len=32), intent(in) :: secret, other
        character(len=32), intent(out) :: shared
        logical, intent(out) :: is_valid
        integer(int64), dimension(5) :: x1, x2, z2, x3, z3, a, b, c, d, e, aa, bb
        integer(int64), parameter :: A24(5) = [121665_int64, 0_int64, 0_int64, 0_int64, 0_int64]
        integer(int64) :: bit, last
        integer :: i, byte
        x1 = take_bytes(other)
        x2 = [1, 0, 0, 0, 0]
        z2 = 0
        x3 = x1
        z3 = x2
        last = 0
        do i = 254, 0, -1
            byte = iachar(secret(i/8 + 1:i/8 + 1))
            if (i/8 == 0) byte = iand(byte, 248)
            if (i/8 == 31) byte = ior(iand(byte, 127), 64)
            bit = iand(shiftr(byte, modulo(i, 8)), 1)
            call swap(x2, x3, ieor(bit, last))
            call swap(z2, z3, ieor(bit, last))
            last = bit
            a = add(x2, z2)
            b = sub(x2, z2)
            aa = sqr(a)
            bb = sqr(b)
            c = mul(sub(x3, z3), a)
            d = mul(add(x3, z3), b)
            e = sub(aa, bb)
            x2 = mul(aa, bb)
            z2 = mul(e, add(aa, mul(A24, e)))
            x3 = sqr(add(c, d))
            z3 = mul(x1, sqr(sub(c, d)))
        end do
        call swap(x2, x3, last)
        call swap(z2, z3, last)
        shared = give_bytes(mul(x2, invert(z2)))
        is_valid = .not. same(shared, repeat(achar(0), 32))
        call wipe(x2); call wipe(z2); call wipe(x3); call wipe(z3)
    end subroutine x25519

end module fortcrypt_x25519
