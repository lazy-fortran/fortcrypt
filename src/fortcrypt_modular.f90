module fortcrypt_modular
    !! Numbers modulo an odd one of up to 4096 bits, in the form of P. L. Montgomery, Modular multiplication without trial
    !! division, Math. Comp. 44 (1985): x stands for x*2**(56*n). A number has n parts of 56 bits, the lowest first.
    !! The time depends on the modulus and on exponents, which are public, and never on the numbers.
    use, intrinsic :: iso_fortran_env, only: int64
    implicit none
    private

    public :: modulus_start, take_number, give_number, from_montgomery
    public :: mod_mul, mod_add, mod_sub, mod_power, mod_invert, is_zero, is_below

    integer, parameter :: wide = selected_int_kind(38)
    integer, parameter, public :: MOST_PARTS = 74
    integer(int64), parameter :: LOW56 = 72057594037927935_int64

    type, public :: modulus_t
        integer :: n = 0                                ! parts
        integer :: bytes = 0
        integer(int64) :: m(MOST_PARTS) = 0
        integer(int64) :: one(MOST_PARTS) = 0           ! 1 in Montgomery's form
        integer(int64) :: square(MOST_PARTS) = 0        ! 2**(112*n), brings a number into it
        integer(int64) :: inverse = 0                   ! -1/m modulo 2**56
    end type modulus_t

contains

    subroutine modulus_start(f, bytes, is_valid)
        !! Valid is an odd number above 1 of at most 512 bytes, the highest byte first.
        type(modulus_t), intent(out) :: f
        character(len=*), intent(in) :: bytes
        logical, intent(out) :: is_valid
        integer(int64) :: x
        integer :: first, i
        is_valid = .false.
        first = verify(bytes, achar(0))
        if (first == 0) return
        f%bytes = len(bytes) - first + 1
        if (f%bytes > 512) return
        if (modulo(iachar(bytes(len(bytes):)), 2) == 0) return
        if (f%bytes == 1 .and. bytes(len(bytes):) == achar(1)) return
        is_valid = .true.
        f%n = (f%bytes + 6)/7
        call take_parts(bytes(first:), f%m(1:f%n))
        x = f%m(1)                                      ! right to 3 bits, and each step doubles that
        do i = 1, 5
            x = low_product(x, 2 - low_product(f%m(1), x))
        end do
        f%inverse = iand(-x, LOW56)
        i = 8*f%bytes - 1 - (leadz(iachar(bytes(first:first))) - 24)   ! the highest bit of m, a number below m
        f%one(i/56 + 1) = shiftl(1_int64, modulo(i, 56))
        do i = i + 1, 56*f%n                            ! doubled up to 2**(56*n), then to 2**(63*n), then squared three times
            f%one(1:f%n) = mod_add(f, f%one, f%one)
        end do
        f%square = f%one
        do i = 1, 7*f%n
            f%square(1:f%n) = mod_add(f, f%square, f%square)
        end do
        do i = 1, 3
            f%square(1:f%n) = mod_mul(f, f%square, f%square)
        end do
    end subroutine modulus_start

    pure integer(int64) function low_product(a, b)
        integer(int64), intent(in) :: a, b
        low_product = int(iand(int(a, wide)*b, int(LOW56, wide)), int64)
    end function low_product

    pure subroutine take_parts(bytes, parts)
        character(len=*), intent(in) :: bytes
        integer(int64), intent(out) :: parts(:)
        integer :: i, k
        parts = 0
        do i = 0, len(bytes) - 1
            k = len(bytes) - i
            parts(i/7 + 1) = ior(parts(i/7 + 1), shiftl(int(iachar(bytes(k:k)), int64), 8*modulo(i, 7)))
        end do
    end subroutine take_parts

    pure function take_number(f, bytes) result(r)
        !! A number of any size, the highest byte first, modulo m and in Montgomery's form.
        type(modulus_t), intent(in) :: f
        character(len=*), intent(in) :: bytes
        integer(int64) :: r(f%n), part(f%n)
        integer :: first, last, size
        size = 7*f%n
        r = 0
        last = modulo(len(bytes) - 1, size) + 1
        first = 1
        do while (first <= len(bytes))
            call take_parts(bytes(first:last), part)
            r = mod_add(f, mod_mul(f, r, f%square(1:f%n)), mod_mul(f, part, f%square(1:f%n)))
            first = last + 1
            last = last + size
        end do
    end function take_number

    pure function from_montgomery(f, a) result(r)
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n)
        integer(int64) :: r(f%n), one(f%n)
        one = 0
        one(1) = 1
        r = mod_mul(f, a, one)
    end function from_montgomery

    pure function give_number(f, a) result(bytes)
        !! From Montgomery's form, with as many bytes as the modulus.
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n)
        character(len=f%bytes) :: bytes
        integer(int64) :: x(f%n)
        integer :: i, k
        x = from_montgomery(f, a)
        do i = 0, f%bytes - 1
            k = f%bytes - i
            bytes(k:k) = char(int(iand(shiftr(x(i/7 + 1), 8*modulo(i, 7)), 255_int64)))
        end do
    end function give_number

    pure function mod_mul(f, a, b) result(r)
        !! One factor is below m, the other one may be anything.
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n), b(f%n)
        integer(int64) :: r(f%n), top
        select case (f%n)                               ! with a constant the compiler unrolls the loops
        case (5)
            call multiply(5, f%m, f%inverse, a, b, r, top)
        case (7)
            call multiply(7, f%m, f%inverse, a, b, r, top)
        case default
            call multiply(f%n, f%m, f%inverse, a, b, r, top)
        end select
        r = reduced(f, r, top)
    end function mod_mul

    pure subroutine multiply(n, m, inverse, a, b, r, top)
        integer, intent(in) :: n
        integer(int64), intent(in) :: m(n), inverse, a(n), b(n)
        integer(int64), intent(out) :: r(n), top
        integer(int64) :: q
        integer(wide) :: t(n), c
        integer :: i, j
        t = 0
        do i = 1, n
            c = t(1) + int(a(1), wide)*b(i)
            q = low_product(int(iand(c, int(LOW56, wide)), int64), inverse)
            c = shiftr(c + int(q, wide)*m(1), 56)
            do j = 2, n
                t(j - 1) = t(j) + int(a(j), wide)*b(i) + int(q, wide)*m(j)
            end do
            t(n) = 0
            t(1) = t(1) + c
        end do
        c = 0
        do j = 1, n
            c = c + t(j)
            r(j) = int(iand(c, int(LOW56, wide)), int64)
            c = shiftr(c, 56)
        end do
        top = int(c, int64)
    end subroutine multiply

    pure function reduced(f, a, top) result(r)
        !! a + top*2**(56*n), which is below 2*m, modulo m.
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n), top
        integer(int64) :: r(f%n), d(f%n), c, keep
        integer :: j
        c = 0
        do j = 1, f%n
            c = a(j) - f%m(j) + c
            d(j) = iand(c, LOW56)
            c = shifta(c, 56)
        end do
        keep = shifta(top + c, 63)                      ! all bits, if a is below m
        r = ior(iand(a, keep), iand(d, not(keep)))
    end function reduced

    pure function mod_add(f, a, b) result(r)
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n), b(f%n)
        integer(int64) :: r(f%n), c
        integer :: j
        c = 0
        do j = 1, f%n
            c = c + a(j) + b(j)
            r(j) = iand(c, LOW56)
            c = shiftr(c, 56)
        end do
        r = reduced(f, r, c)
    end function mod_add

    pure function mod_sub(f, a, b) result(r)
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n), b(f%n)
        integer(int64) :: r(f%n), c, below
        integer :: j
        c = 0
        do j = 1, f%n
            c = a(j) - b(j) + c
            r(j) = iand(c, LOW56)
            c = shifta(c, 56)
        end do
        below = c                                       ! all bits, if m has to be added
        c = 0
        do j = 1, f%n
            c = c + r(j) + iand(f%m(j), below)
            r(j) = iand(c, LOW56)
            c = shiftr(c, 56)
        end do
    end function mod_sub

    pure function mod_power(f, a, exponent) result(r)
        !! The exponent is public. Its highest byte comes first.
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n)
        character(len=*), intent(in) :: exponent
        integer(int64) :: r(f%n)
        integer :: i, j
        logical :: started
        r = f%one(1:f%n)
        started = .false.
        do i = 1, len(exponent)
            do j = 7, 0, -1
                if (started) r = mod_mul(f, r, r)
                if (.not. btest(iachar(exponent(i:i)), j)) cycle
                r = mod_mul(f, r, a)
                started = .true.
            end do
        end do
    end function mod_power

    pure function mod_invert(f, a) result(r)            ! for a prime modulus. 0 gives 0
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n)
        integer(int64) :: r(f%n), e(f%n), c
        character(len=7*f%n) :: exponent
        integer :: i, k
        c = -2
        do i = 1, f%n
            c = c + f%m(i)
            e(i) = iand(c, LOW56)
            c = shifta(c, 56)
        end do
        do i = 0, 7*f%n - 1
            k = 7*f%n - i
            exponent(k:k) = char(int(iand(shiftr(e(i/7 + 1), 8*modulo(i, 7)), 255_int64)))
        end do
        r = mod_power(f, a, exponent)
    end function mod_invert

    pure logical function is_zero(a)
        integer(int64), intent(in) :: a(:)
        integer(int64) :: all_bits
        integer :: i
        all_bits = 0
        do i = 1, size(a)
            all_bits = ior(all_bits, a(i))
        end do
        is_zero = all_bits == 0
    end function is_zero

    pure logical function is_below(a, b)
        !! Of public numbers in bytes, the highest first, of any two lengths.
        character(len=*), intent(in) :: a, b
        integer :: i, n, x, y
        n = max(len(a), len(b))
        is_below = .false.
        do i = n, 1, -1
            x = 0
            y = 0
            if (i <= len(a)) x = iachar(a(len(a) - i + 1:len(a) - i + 1))
            if (i <= len(b)) y = iachar(b(len(b) - i + 1:len(b) - i + 1))
            is_below = x < y
            if (x /= y) return
        end do
    end function is_below

end module fortcrypt_modular
