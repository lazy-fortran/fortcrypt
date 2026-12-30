module fortcrypt_ed25519
    !! Signatures with Ed25519 (RFC 8032). A point has 4 numbers modulo 2**255 - 19: X, Y, Z and T with x = X/Z, y = Y/Z
    !! and T = X*Y/Z.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: same, wipe
    use fortcrypt_modular, only: modulus_t, modulus_start, take_number, give_number, mod_mul, mod_add, is_below
    use fortcrypt_sha2, only: sha2_t, sha2_start, sha2_add, sha2_end, sha2_hash
    use fortcrypt_x25519, only: mul, sqr, add, sub, power, invert, take_bytes, give_bytes, choose
    implicit none
    private

    public :: ed25519_public, ed25519_sign, ed25519_verify

    integer(int64), parameter :: D(5) = [929955233495203_int64, 466365720129213_int64, 1662059464998953_int64, &
        2033849074728123_int64, 1442794654840575_int64]
    integer(int64), parameter :: TWICE_D(5) = [1859910466990425_int64, 932731440258426_int64, 1072319116312658_int64, &
        1815898335770999_int64, 633789495995903_int64]
    integer(int64), parameter :: ROOT(5) = [1718705420411056_int64, 234908883556509_int64, 2233514472574048_int64, &
        2117202627021982_int64, 765476049583133_int64]
    integer(int64), parameter :: BASE_X(5) = [1738742601995546_int64, 1146398526822698_int64, 2070867633025821_int64, &
        562264141797630_int64, 587772402128613_int64]
    integer(int64), parameter :: BASE_Y(5) = [1801439850948184_int64, 1351079888211148_int64, 450359962737049_int64, &
        900719925474099_int64, 1801439850948198_int64]
    integer(int64), parameter :: BASE_XY(5) = [1841354044333475_int64, 16398895984059_int64, 755974180946558_int64, &
        900171276175154_int64, 1821297809914039_int64]
    integer, parameter :: ORDER_BYTES(32) = [16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &
        20, 222, 249, 222, 162, 247, 156, 214, 88, 18, 99, 26, 92, 245, 211, 237]        ! of the base

contains

    subroutine ed25519_public(secret, open)
        character(len=32), intent(in) :: secret     ! any 32 random bytes
        character(len=32), intent(out) :: open
        character(len=64) :: h
        call expand_secret(secret, h)
        call give_point(multiply(h(1:32), base()), open)
        call wipe(h)
    end subroutine ed25519_public

    subroutine expand_secret(secret, h)
        character(len=32), intent(in) :: secret
        character(len=64), intent(out) :: h
        call sha2_hash(512, secret, h)
        h(1:1) = char(iand(iachar(h(1:1)), 248))
        h(32:32) = char(ior(iand(iachar(h(32:32)), 127), 64))
    end subroutine expand_secret

    subroutine ed25519_sign(secret, message, signature)
        character(len=32), intent(in) :: secret
        character(len=*), intent(in) :: message
        character(len=64), intent(out) :: signature
        character(len=64) :: h, k
        character(len=32) :: open, r
        type(modulus_t) :: order
        type(sha2_t) :: state
        integer(int64), allocatable :: s(:)
        call expand_secret(secret, h)
        call give_point(multiply(h(1:32), base()), open)
        call start_order(order)
        call sha2_start(state, 512)
        call sha2_add(state, h(33:64))
        call sha2_add(state, message)
        call sha2_end(state, k)
        r = backwards(give_number(order, take_number(order, backwards(k))))
        call give_point(multiply(r, base()), signature(1:32))
        call hash_message(signature(1:32), open, message, k)
        s = mod_mul(order, take_number(order, backwards(k)), take_number(order, backwards(h(1:32))))
        s = mod_add(order, s, take_number(order, backwards(r)))
        signature(33:64) = backwards(give_number(order, s))
        call wipe(s)
        call wipe(h)
        call wipe(r)
        call wipe(state%rest)
    end subroutine ed25519_sign

    subroutine hash_message(point, open, message, k)
        character(len=32), intent(in) :: point, open
        character(len=*), intent(in) :: message
        character(len=64), intent(out) :: k
        type(sha2_t) :: state
        call sha2_start(state, 512)
        call sha2_add(state, point)
        call sha2_add(state, open)
        call sha2_add(state, message)
        call sha2_end(state, k)
    end subroutine hash_message

    logical function ed25519_verify(open, message, signature) result(is_valid)
        character(len=*), intent(in) :: open, message, signature
        character(len=64) :: k
        character(len=32) :: factor, point
        type(modulus_t) :: order
        integer(int64) :: q(5, 4)
        is_valid = .false.
        if (len(open) /= 32 .or. len(signature) /= 64) return
        if (.not. is_below(backwards(signature(33:64)), order_text())) return
        call take_opposite(open, q, is_valid)
        if (.not. is_valid) return
        call start_order(order)
        call hash_message(signature(1:32), open, message, k)
        factor = backwards(give_number(order, take_number(order, backwards(k))))
        q = add_points(multiply(factor, q), multiply(signature(33:64), base()))
        call give_point(q, point)
        is_valid = same(point, signature(1:32))
    end function ed25519_verify

    pure function backwards(text) result(r)
        character(len=*), intent(in) :: text
        character(len=len(text)) :: r
        integer :: i
        do i = 1, len(text)
            r(i:i) = text(len(text) + 1 - i:len(text) + 1 - i)
        end do
    end function backwards

    pure function order_text() result(text)
        character(len=32) :: text
        integer :: i
        do i = 1, 32
            text(i:i) = char(ORDER_BYTES(i))
        end do
    end function order_text

    subroutine start_order(order)
        type(modulus_t), intent(out) :: order
        logical :: is_valid
        call modulus_start(order, order_text(), is_valid)
        if (.not. is_valid) error stop 'fortcrypt: order of Ed25519'
    end subroutine start_order

    ! ------ Points

    pure function base() result(p)
        integer(int64) :: p(5, 4)
        p = 0
        p(:, 1) = BASE_X
        p(:, 2) = BASE_Y
        p(1, 3) = 1
        p(:, 4) = BASE_XY
    end function base

    pure function multiply(factor, q) result(p)
        !! With a factor of 32 bytes, the lowest first. Every step reads the whole table.
        character(len=32), intent(in) :: factor
        integer(int64), intent(in) :: q(5, 4)
        integer(int64) :: p(5, 4), table(5, 4, 0:15), chosen(5, 4)
        integer :: digit, i, j, k
        table(:, :, 0) = 0
        table(1, 2:3, 0) = 1
        do i = 1, 15
            table(:, :, i) = add_points(table(:, :, i - 1), q)
        end do
        p = table(:, :, 0)
        do i = 63, 0, -1
            do j = 1, 4
                p = doubled(p)
            end do
            digit = iand(shiftr(iachar(factor(i/2 + 1:i/2 + 1)), 4*modulo(i, 2)), 15)
            chosen = 0
            do j = 0, 15
                do k = 1, 4
                    call choose(chosen(:, k), table(:, k, j), int(shiftr(ieor(j, digit) - 1, 31), int64))
                end do
            end do
            p = add_points(p, chosen)
        end do
    end function multiply

    pure function add_points(p, q) result(r)        ! RFC 8032, 5.1.4. Right for all points, also equal ones
        integer(int64), intent(in) :: p(5, 4), q(5, 4)
        integer(int64) :: r(5, 4)
        integer(int64), dimension(5) :: a, b, c, d2, e, f, g, h
        a = mul(sub(p(:, 2), p(:, 1)), sub(q(:, 2), q(:, 1)))
        b = mul(add(p(:, 2), p(:, 1)), add(q(:, 2), q(:, 1)))
        c = mul(mul(p(:, 4), q(:, 4)), TWICE_D)
        d2 = 2*mul(p(:, 3), q(:, 3))
        e = sub(b, a)
        f = sub(d2, c)
        g = add(d2, c)
        h = add(b, a)
        r(:, 1) = mul(e, f)
        r(:, 2) = mul(g, h)
        r(:, 3) = mul(f, g)
        r(:, 4) = mul(e, h)
    end function add_points

    pure function doubled(p) result(r)
        integer(int64), intent(in) :: p(5, 4)
        integer(int64) :: r(5, 4)
        integer(int64), dimension(5) :: a, b, e, f, g, h
        a = sqr(p(:, 1))
        b = sqr(p(:, 2))
        h = add(a, b)
        e = sub(h, sqr(add(p(:, 1), p(:, 2))))
        g = sub(a, b)
        f = add(2*sqr(p(:, 3)), g)
        r(:, 1) = mul(e, f)
        r(:, 2) = mul(g, h)
        r(:, 3) = mul(f, g)
        r(:, 4) = mul(e, h)
    end function doubled

    subroutine give_point(p, bytes)                 ! y, and in the highest bit whether x is odd
        integer(int64), intent(in) :: p(5, 4)
        character(len=32), intent(out) :: bytes
        integer(int64) :: z(5)
        character(len=32) :: x
        z = invert(p(:, 3))
        x = give_bytes(mul(p(:, 1), z))
        bytes = give_bytes(mul(p(:, 2), z))
        bytes(32:32) = char(ior(iachar(bytes(32:32)), 128*iand(iachar(x(1:1)), 1)))
    end subroutine give_point

    subroutine take_opposite(bytes, q, is_valid)    ! the point with the other sign of x
        character(len=32), intent(in) :: bytes
        integer(int64), intent(out) :: q(5, 4)
        logical, intent(out) :: is_valid
        integer(int64), dimension(5) :: x, y, u, v, v3, one, zero
        character(len=32) :: text
        integer :: is_odd
        q = 0
        one = [1, 0, 0, 0, 0]
        zero = 0
        y = take_bytes(bytes)
        is_odd = shiftr(iachar(bytes(32:32)), 7)
        text = give_bytes(y)
        is_valid = text(1:31) == bytes(1:31) .and. iachar(text(32:32)) == iand(iachar(bytes(32:32)), 127)
        if (.not. is_valid) return                  ! y is not below the modulus
        u = sub(sqr(y), one)                        ! x**2 = u/v
        v = add(mul(sqr(y), D), one)
        v3 = mul(sqr(v), v)
        x = mul(mul(u, v3), power(mul(u, mul(sqr(v3), v)), 252, [1]))   ! u*v**3*(u*v**7)**(2**252 - 3)
        if (give_bytes(mul(sqr(x), v)) /= give_bytes(u)) x = mul(x, ROOT)
        is_valid = give_bytes(mul(sqr(x), v)) == give_bytes(u)
        text = give_bytes(x)
        if (is_odd == 1 .and. text == repeat(achar(0), 32)) is_valid = .false.
        if (iand(iachar(text(1:1)), 1) == is_odd) x = mul(sub(zero, x), one)
        q(:, 1) = x
        q(:, 2) = y
        q(1, 3) = 1
        q(:, 4) = mul(x, y)
    end subroutine take_opposite

end module fortcrypt_ed25519
