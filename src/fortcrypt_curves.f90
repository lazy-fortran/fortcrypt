module fortcrypt_curves
    !! The curves P-256 and P-384 (NIST SP 800-186): exchange of a secret (ECDH) and check of signatures (ECDSA, FIPS 186-5).
    !! A point has the numbers X, Y and Z with x = X/Z and y = Y/Z. The formulas hold for all points (J. Renes, C. Costello,
    !! L. Batina, Complete addition formulas for prime order elliptic curves, IACR ePrint 2015/1060, algorithms 4 and 6).
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: wipe
    use fortcrypt_modular, only: modulus_t, modulus_start, take_number, give_number, &
        mod_mul, mod_add, mod_sub, mod_invert, is_zero, is_below
    implicit none
    private

    public :: curve_start, curve_public, curve_shared, ecdsa_verify, unhex

    integer, parameter :: N = 7                     ! parts of a number, two of them 0 for P-256

    type, public :: curve_t
        integer :: bytes = 0                        ! of a number. An open value has 1 + 2*bytes
        type(modulus_t), private :: p, order
        integer(int64), private :: b(N) = 0, base(N, 3) = 0
    end type curve_t

contains

    subroutine curve_start(curve, bits)
        type(curve_t), intent(out) :: curve
        integer, intent(in) :: bits                 ! 256 or 384
        if (bits == 256) then
            call fill(32, &
                'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', &
                'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551', &
                '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', &
                '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296', &
                '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5')
        else if (bits == 384) then
            call fill(48, &
                'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff', &
                'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973', &
                'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef', &
                'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7', &
                '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f')
        else
            error stop 'fortcrypt: the curves have 256 or 384 bits'
        end if

    contains

        subroutine fill(bytes, p, order, b, x, y)
            integer, intent(in) :: bytes
            character(len=*), intent(in) :: p, order, b, x, y
            logical :: is_valid(2)
            integer :: k
            curve%bytes = bytes
            call modulus_start(curve%p, unhex(p), is_valid(1))
            call modulus_start(curve%order, unhex(order), is_valid(2))
            if (.not. all(is_valid)) error stop 'fortcrypt: a curve'
            k = curve%p%n
            curve%b(1:k) = take_number(curve%p, unhex(b))
            curve%base(1:k, 1) = take_number(curve%p, unhex(x))
            curve%base(1:k, 2) = take_number(curve%p, unhex(y))
            curve%base(1:k, 3) = curve%p%one(1:k)
        end subroutine fill
    end subroutine curve_start

    pure function unhex(text) result(bytes)
        character(len=*), intent(in) :: text
        character(len=len(text)/2) :: bytes
        character(len=*), parameter :: DIGITS = '0123456789abcdef'
        integer :: i
        do i = 1, len(bytes)
            bytes(i:i) = char(16*(index(DIGITS, text(2*i - 1:2*i - 1)) - 1) + index(DIGITS, text(2*i:2*i)) - 1)
        end do
    end function unhex

    ! ------ Exchange of a secret

    subroutine curve_public(curve, secret, open, is_valid)
        !! Valid is a secret of `curve%bytes` bytes from 1 to the order less 1. Of random ones nearly each is.
        type(curve_t), intent(in) :: curve
        character(len=*), intent(in) :: secret
        character(len=*), intent(out) :: open       ! 4, x, y
        logical, intent(out) :: is_valid
        integer(int64) :: p(N, 3)
        open = ''
        is_valid = len(secret) == curve%bytes .and. len(open) == 1 + 2*curve%bytes
        if (is_valid) is_valid = is_below(secret, unorder(curve)) .and. secret /= repeat(achar(0), len(secret))
        if (.not. is_valid) return
        p = multiply(curve, secret, curve%base)
        open(1:1) = achar(4)
        call give_point(curve, p, open(2:1 + curve%bytes), open(2 + curve%bytes:))
        call wipe(p)
    end subroutine curve_public

    pure function unorder(curve) result(bytes)
        type(curve_t), intent(in) :: curve
        character(len=curve%bytes) :: bytes
        integer :: i, k
        do i = 0, curve%bytes - 1
            k = curve%bytes - i
            bytes(k:k) = char(int(iand(shiftr(curve%order%m(i/7 + 1), 8*modulo(i, 7)), 255_int64)))
        end do
    end function unorder

    subroutine curve_shared(curve, secret, other, shared, is_valid)
        !! The common secret from the own secret and the open value of the other side, which has to be a point of the curve.
        type(curve_t), intent(in) :: curve
        character(len=*), intent(in) :: secret, other
        character(len=*), intent(out) :: shared     ! `curve%bytes` bytes
        logical, intent(out) :: is_valid
        integer(int64) :: p(N, 3), q(N, 3)
        character(len=curve%bytes) :: y
        shared = ''
        call take_point(curve, other, q, is_valid)
        if (len(secret) /= curve%bytes .or. len(shared) /= curve%bytes) is_valid = .false.
        if (.not. is_valid) return
        p = multiply(curve, secret, q)
        is_valid = .not. is_zero(p(:, 3))
        call give_point(curve, p, shared, y)
        call wipe(p)
        call wipe(y)
    end subroutine curve_shared

    ! ------ Signatures

    logical function ecdsa_verify(curve, open, digest, r, s) result(is_valid)
        !! `r` and `s` are numbers with the highest byte first. The digest may be longer than the order.
        type(curve_t), intent(in) :: curve
        character(len=*), intent(in) :: open, digest, r, s
        integer(int64) :: p(N, 3), q(N, 3), z(curve%order%n), inverse(curve%order%n)
        character(len=curve%bytes) :: x, y, u1, u2
        call take_point(curve, open, q, is_valid)
        if (.not. is_valid) return
        is_valid = in_range(r) .and. in_range(s)
        if (.not. is_valid) return
        z = take_number(curve%order, digest(1:min(len(digest), curve%bytes)))
        inverse = mod_invert(curve%order, take_number(curve%order, s))
        u1 = give_number(curve%order, mod_mul(curve%order, z, inverse))
        u2 = give_number(curve%order, mod_mul(curve%order, take_number(curve%order, r), inverse))
        p = multiply(curve, u1, curve%base, u2, q)
        is_valid = .not. is_zero(p(:, 3))
        if (.not. is_valid) return
        call give_point(curve, p, x, y)
        is_valid = is_zero(mod_sub(curve%order, take_number(curve%order, x), take_number(curve%order, r)))

    contains

        logical function in_range(number)
            character(len=*), intent(in) :: number
            in_range = verify(number, achar(0)) > 0 .and. is_below(number, unorder(curve))
        end function in_range
    end function ecdsa_verify

    ! ------ Points

    subroutine take_point(curve, bytes, q, is_valid)
        !! Uncompressed, as all protocols here demand it, and on the curve.
        type(curve_t), intent(in) :: curve
        character(len=*), intent(in) :: bytes
        integer(int64), intent(out) :: q(N, 3)
        logical, intent(out) :: is_valid
        integer(int64), dimension(curve%p%n) :: x, y, t
        character(len=curve%bytes) :: modulus
        integer :: i, k
        q = 0
        is_valid = len(bytes) == 1 + 2*curve%bytes
        if (is_valid) is_valid = bytes(1:1) == achar(4)
        if (.not. is_valid) return
        do i = 0, curve%bytes - 1
            k = curve%bytes - i
            modulus(k:k) = char(int(iand(shiftr(curve%p%m(i/7 + 1), 8*modulo(i, 7)), 255_int64)))
        end do
        is_valid = is_below(bytes(2:1 + curve%bytes), modulus) .and. is_below(bytes(2 + curve%bytes:), modulus)
        if (.not. is_valid) return
        x = take_number(curve%p, bytes(2:1 + curve%bytes))
        y = take_number(curve%p, bytes(2 + curve%bytes:))
        t = mod_mul(curve%p, mod_mul(curve%p, x, x), x)         ! y**2 = x**3 - 3*x + b
        t = mod_sub(curve%p, t, mod_add(curve%p, x, mod_add(curve%p, x, x)))
        t = mod_add(curve%p, t, curve%b)
        is_valid = is_zero(mod_sub(curve%p, t, mod_mul(curve%p, y, y)))
        q(1:curve%p%n, 1) = x
        q(1:curve%p%n, 2) = y
        q(1:curve%p%n, 3) = curve%p%one(1:curve%p%n)
    end subroutine take_point

    subroutine give_point(curve, p, x, y)
        type(curve_t), intent(in) :: curve
        integer(int64), intent(in) :: p(N, 3)
        character(len=*), intent(out) :: x, y
        integer(int64) :: z(curve%p%n)
        z = mod_invert(curve%p, p(:, 3))
        x = give_number(curve%p, mod_mul(curve%p, p(:, 1), z))
        y = give_number(curve%p, mod_mul(curve%p, p(:, 2), z))
    end subroutine give_point

    function multiply(curve, factor, q, factor_2, q_2) result(p)
        !! factor*q, or factor*q + factor_2*q_2. The highest byte of a factor comes first.
        type(curve_t), intent(in) :: curve
        character(len=*), intent(in) :: factor
        integer(int64), intent(in) :: q(N, 3)
        character(len=*), intent(in), optional :: factor_2
        integer(int64), intent(in), optional :: q_2(N, 3)
        integer(int64) :: p(N, 3), table(N, 3, 0:15), table_2(N, 3, 0:15)
        integer :: i, j
        call fill_table(curve, q, table)
        if (present(q_2)) call fill_table(curve, q_2, table_2)
        p = table(:, :, 0)
        do i = 1, 2*len(factor)
            do j = 1, 4
                p = doubled(curve, p)
            end do
            p = add_points(curve, p, chosen(table, factor, i))
            if (present(factor_2)) p = add_points(curve, p, chosen(table_2, factor_2, i))
        end do
    end function multiply

    subroutine fill_table(curve, q, table)              ! 0*q to 15*q
        type(curve_t), intent(in) :: curve
        integer(int64), intent(in) :: q(N, 3)
        integer(int64), intent(out) :: table(N, 3, 0:15)
        integer :: i
        table = 0
        table(1:curve%p%n, 2, 0) = curve%p%one(1:curve%p%n)
        do i = 1, 15
            table(:, :, i) = add_points(curve, table(:, :, i - 1), q)
        end do
    end subroutine fill_table

    pure function chosen(table, factor, i) result(p)
        !! The point for the 4 bits number i of the factor. The whole table is read each time.
        integer(int64), intent(in) :: table(N, 3, 0:15)
        character(len=*), intent(in) :: factor
        integer, intent(in) :: i
        integer(int64) :: p(N, 3)
        integer :: digit, j, k
        k = (i + 1)/2
        digit = iand(shiftr(iachar(factor(k:k)), 4*modulo(i, 2)), 15)
        p = 0
        do j = 0, 15
            p = ior(p, iand(table(:, :, j), -int(shiftr(ieor(j, digit) - 1, 31), int64)))
        end do
    end function chosen

    function add_points(curve, p, q) result(r)
        type(curve_t), intent(in) :: curve
        integer(int64), intent(in) :: p(N, 3), q(N, 3)
        integer(int64) :: r(N, 3)
        integer(int64), dimension(curve%p%n) :: xx, yy, zz, xy, yz, xz, a, b, c, d
        associate (f => curve%p)
            xx = mod_mul(f, p(:, 1), q(:, 1))
            yy = mod_mul(f, p(:, 2), q(:, 2))
            zz = mod_mul(f, p(:, 3), q(:, 3))
            xy = mod_sub(f, mod_mul(f, mod_add(f, p(:, 1), p(:, 2)), mod_add(f, q(:, 1), q(:, 2))), mod_add(f, xx, yy))
            yz = mod_sub(f, mod_mul(f, mod_add(f, p(:, 2), p(:, 3)), mod_add(f, q(:, 2), q(:, 3))), mod_add(f, yy, zz))
            xz = mod_sub(f, mod_mul(f, mod_add(f, p(:, 1), p(:, 3)), mod_add(f, q(:, 1), q(:, 3))), mod_add(f, xx, zz))
            a = tripled(f, mod_sub(f, xz, mod_mul(f, curve%b, zz)))
            zz = tripled(f, zz)
            b = tripled(f, mod_sub(f, mod_sub(f, mod_mul(f, curve%b, xz), zz), xx))
            c = mod_sub(f, tripled(f, xx), zz)
            d = mod_add(f, yy, a)
            a = mod_sub(f, yy, a)
            r = 0
            r(1:f%n, 1) = mod_sub(f, mod_mul(f, xy, d), mod_mul(f, yz, b))
            r(1:f%n, 2) = mod_add(f, mod_mul(f, d, a), mod_mul(f, c, b))
            r(1:f%n, 3) = mod_add(f, mod_mul(f, yz, a), mod_mul(f, xy, c))
        end associate
    end function add_points

    function doubled(curve, p) result(r)
        type(curve_t), intent(in) :: curve
        integer(int64), intent(in) :: p(N, 3)
        integer(int64) :: r(N, 3)
        integer(int64), dimension(curve%p%n) :: xx, yy, zz, xy, yz, xz, a, b, c, d
        associate (f => curve%p)
            xx = mod_mul(f, p(:, 1), p(:, 1))
            yy = mod_mul(f, p(:, 2), p(:, 2))
            zz = mod_mul(f, p(:, 3), p(:, 3))
            xy = twice(f, mod_mul(f, p(:, 1), p(:, 2)))
            yz = twice(f, mod_mul(f, p(:, 2), p(:, 3)))
            xz = twice(f, mod_mul(f, p(:, 1), p(:, 3)))
            a = tripled(f, mod_sub(f, mod_mul(f, curve%b, zz), xz))
            zz = tripled(f, zz)
            b = tripled(f, mod_sub(f, mod_sub(f, mod_mul(f, curve%b, xz), zz), xx))
            c = mod_sub(f, tripled(f, xx), zz)
            d = mod_sub(f, yy, a)
            r = 0
            r(1:f%n, 1) = mod_sub(f, mod_mul(f, d, xy), mod_mul(f, yz, b))
            r(1:f%n, 2) = mod_add(f, mod_mul(f, d, mod_add(f, yy, a)), mod_mul(f, c, b))
            r(1:f%n, 3) = twice(f, twice(f, mod_mul(f, yz, yy)))
        end associate
    end function doubled

    pure function twice(f, a) result(r)
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n)
        integer(int64) :: r(f%n)
        r = mod_add(f, a, a)
    end function twice

    pure function tripled(f, a) result(r)
        type(modulus_t), intent(in) :: f
        integer(int64), intent(in) :: a(f%n)
        integer(int64) :: r(f%n)
        r = mod_add(f, a, mod_add(f, a, a))
    end function tripled

end module fortcrypt_curves
