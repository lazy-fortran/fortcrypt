module fortcrypt_chacha
    !! ChaCha20-Poly1305 (RFC 8439). A nonce is used once with a key.
    use, intrinsic :: iso_fortran_env, only: int32, int64
    use fortcrypt_bytes, only: same, wipe
    implicit none
    private

    public :: chacha_seal, chacha_open, chacha_change, poly1305

    integer, parameter :: wide = selected_int_kind(38)
    integer, parameter :: LANES = 8                 ! blocks at the same time
    integer(int64), parameter :: LOW44 = 17592186044415_int64, LOW42 = 4398046511103_int64

    type :: poly_t
        integer(int64) :: r(0:2) = 0, h(0:2) = 0, s(0:1) = 0
    end type poly_t

contains

    subroutine chacha_seal(key, nonce, header, bytes, tag)
        character(len=32), intent(in) :: key
        character(len=12), intent(in) :: nonce
        character(len=*), intent(in) :: header
        character(len=*), intent(inout) :: bytes    ! encrypted in place
        character(len=16), intent(out) :: tag
        call chacha_change(key, nonce, 1, bytes)
        call make_tag(key, nonce, header, bytes, tag)
    end subroutine chacha_seal

    logical function chacha_open(key, nonce, header, bytes, tag) result(is_valid)
        !! If not, the bytes stay as they are.
        character(len=32), intent(in) :: key
        character(len=12), intent(in) :: nonce
        character(len=*), intent(in) :: header
        character(len=*), intent(inout) :: bytes
        character(len=16), intent(in) :: tag
        character(len=16) :: right
        call make_tag(key, nonce, header, bytes, right)
        is_valid = same(tag, right)
        if (is_valid) call chacha_change(key, nonce, 1, bytes)
    end function chacha_open

    subroutine make_tag(key, nonce, header, bytes, tag)
        character(len=32), intent(in) :: key
        character(len=12), intent(in) :: nonce
        character(len=*), intent(in) :: header, bytes
        character(len=16), intent(out) :: tag
        character(len=32) :: once
        character(len=16) :: lengths
        type(poly_t) :: state
        integer :: i
        once = repeat(achar(0), 32)
        call chacha_change(key, nonce, 0, once)
        call poly_start(state, once)
        call poly_add(state, header)
        call poly_add(state, bytes)
        do i = 0, 7
            lengths(i + 1:i + 1) = char(int(iand(shiftr(int(len(header), int64), 8*i), 255_int64)))
            lengths(i + 9:i + 9) = char(int(iand(shiftr(int(len(bytes), int64), 8*i), 255_int64)))
        end do
        call poly_add(state, lengths)
        call poly_end(state, tag)
        call wipe(once)
    end subroutine make_tag

    ! ------ ChaCha20

    subroutine chacha_change(key, nonce, counter, bytes)
        !! Encrypts or decrypts, from the block with the number `counter` on.
        character(len=32), intent(in) :: key
        character(len=12), intent(in) :: nonce
        integer, intent(in) :: counter
        character(len=*), intent(inout) :: bytes
        integer(int32) :: start(16), x(LANES, 16)
        integer :: at, i, l, n
        start(1:4) = [1634760805_int32, 857760878_int32, 2036477234_int32, 1797285236_int32]
        do i = 1, 8
            start(4 + i) = word(key(4*i - 3:4*i))
        end do
        do i = 1, 3
            start(13 + i) = word(nonce(4*i - 3:4*i))
        end do
        do at = 0, len(bytes) - 1, 64*LANES
            start(13) = counter + at/64
            call make_blocks(start, x)
            do l = 1, LANES
                n = at + 64*(l - 1)
                if (n >= len(bytes)) exit
                if (n + 64 <= len(bytes)) then
                    call mix_block(x(l, :), bytes(n + 1:n + 64))
                else
                    call mix_rest(x(l, :), bytes(n + 1:))
                end if
            end do
        end do
        call wipe(start)
        do i = 1, 16
            call wipe(x(:, i))
        end do
    end subroutine chacha_change

    pure integer(int32) function word(b)
        character(len=4), intent(in) :: b
        word = ior(ior(iachar(b(1:1)), shiftl(iachar(b(2:2)), 8)), ior(shiftl(iachar(b(3:3)), 16), shiftl(iachar(b(4:4)), 24)))
    end function word

    elemental integer(int32) function plus(a, b)
        !! Wraps around, since the conversion drops what is above 32 bits.
        integer(int32), intent(in) :: a, b
        plus = int(int(a, int64) + b, int32)
    end function plus

    subroutine make_blocks(start, x)
        integer(int32), intent(in) :: start(16)
        integer(int32), intent(out) :: x(LANES, 16)
        integer :: i, l
        do i = 1, 16
            x(:, i) = start(i)
        end do
        do l = 1, LANES
            x(l, 13) = plus(start(13), l - 1)
        end do
        do i = 1, 10
            call quarter(x(:, 1), x(:, 5), x(:, 9), x(:, 13))
            call quarter(x(:, 2), x(:, 6), x(:, 10), x(:, 14))
            call quarter(x(:, 3), x(:, 7), x(:, 11), x(:, 15))
            call quarter(x(:, 4), x(:, 8), x(:, 12), x(:, 16))
            call quarter(x(:, 1), x(:, 6), x(:, 11), x(:, 16))
            call quarter(x(:, 2), x(:, 7), x(:, 12), x(:, 13))
            call quarter(x(:, 3), x(:, 8), x(:, 9), x(:, 14))
            call quarter(x(:, 4), x(:, 5), x(:, 10), x(:, 15))
        end do
        do i = 1, 16
            x(:, i) = plus(x(:, i), start(i))
        end do
        do l = 1, LANES
            x(l, 13) = plus(x(l, 13), l - 1)
        end do
    end subroutine make_blocks

    subroutine quarter(a, b, c, d)
        integer(int32), intent(inout) :: a(LANES), b(LANES), c(LANES), d(LANES)
        a = plus(a, b); d = ieor(d, a); d = ior(shiftl(d, 16), shiftr(d, 16))
        c = plus(c, d); b = ieor(b, c); b = ior(shiftl(b, 12), shiftr(b, 20))
        a = plus(a, b); d = ieor(d, a); d = ior(shiftl(d, 8), shiftr(d, 24))
        c = plus(c, d); b = ieor(b, c); b = ior(shiftl(b, 7), shiftr(b, 25))
    end subroutine quarter

    subroutine mix_block(x, bytes)
        integer(int32), intent(in) :: x(16)
        character(len=64), intent(inout) :: bytes
        integer(int32) :: w
        integer :: i
        do i = 1, 16
            w = ieor(x(i), word(bytes(4*i - 3:4*i)))
            bytes(4*i - 3:4*i - 3) = char(iand(w, 255))
            bytes(4*i - 2:4*i - 2) = char(iand(shiftr(w, 8), 255))
            bytes(4*i - 1:4*i - 1) = char(iand(shiftr(w, 16), 255))
            bytes(4*i:4*i) = char(shiftr(w, 24))
        end do
    end subroutine mix_block

    subroutine mix_rest(x, bytes)
        integer(int32), intent(in) :: x(16)
        character(len=*), intent(inout) :: bytes
        integer :: i
        do i = 1, len(bytes)
            bytes(i:i) = char(ieor(iachar(bytes(i:i)), iand(shiftr(x((i + 3)/4), 8*modulo(i - 1, 4)), 255)))
        end do
    end subroutine mix_rest

    ! ------ Poly1305. Numbers modulo 2**130 - 5 in parts of 44, 44 and 42 bits

    subroutine poly1305(key, bytes, tag)
        character(len=32), intent(in) :: key        ! used once
        character(len=*), intent(in) :: bytes
        character(len=16), intent(out) :: tag
        type(poly_t) :: state
        integer :: whole
        call poly_start(state, key)
        whole = len(bytes)/16*16
        call poly_blocks(state, bytes(1:whole), 1_int64)
        if (whole < len(bytes)) call poly_blocks(state, bytes(whole + 1:)//achar(1)//repeat(achar(0), 15), 0_int64)
        call poly_end(state, tag)
    end subroutine poly1305

    subroutine poly_start(state, key)
        type(poly_t), intent(out) :: state
        character(len=32), intent(in) :: key
        integer(int64) :: t0, t1
        t0 = long_word(key(1:8))
        t1 = long_word(key(9:16))
        state%r(0) = iand(t0, int(z'FFC0FFFFFFF', int64))
        state%r(1) = iand(ior(shiftr(t0, 44), shiftl(t1, 20)), int(z'FFFFFC0FFFF', int64))
        state%r(2) = iand(shiftr(t1, 24), int(z'00FFFFFFC0F', int64))
        state%s = [long_word(key(17:24)), long_word(key(25:32))]
    end subroutine poly_start

    pure integer(int64) function long_word(b)
        character(len=8), intent(in) :: b
        long_word = ior(iand(int(word(b(1:4)), int64), 4294967295_int64), shiftl(int(word(b(5:8)), int64), 32))
    end function long_word

    subroutine poly_add(state, bytes)               ! filled up with 0 to whole blocks
        type(poly_t), intent(inout) :: state
        character(len=*), intent(in) :: bytes
        character(len=16) :: last
        integer :: whole
        whole = len(bytes)/16*16
        call poly_blocks(state, bytes(1:whole), 1_int64)
        if (whole == len(bytes)) return
        last = bytes(whole + 1:)//repeat(achar(0), 15)
        call poly_blocks(state, last, 1_int64)
    end subroutine poly_add

    subroutine poly_blocks(state, bytes, top)       ! top: the bit above the 128 of a block
        type(poly_t), intent(inout) :: state
        character(len=*), intent(in) :: bytes
        integer(int64), intent(in) :: top
        integer(int64) :: h0, h1, h2, r0, r1, r2, s1, s2, t0, t1
        integer(wide) :: d0, d1, d2
        integer :: at
        h0 = state%h(0); h1 = state%h(1); h2 = state%h(2)
        r0 = state%r(0); r1 = state%r(1); r2 = state%r(2)
        s1 = 20*r1                                  ! 2**132 is the same as 20
        s2 = 20*r2
        do at = 1, len(bytes) - 15, 16
            t0 = long_word(bytes(at:at + 7))
            t1 = long_word(bytes(at + 8:at + 15))
            h0 = h0 + iand(t0, LOW44)
            h1 = h1 + iand(ior(shiftr(t0, 44), shiftl(t1, 20)), LOW44)
            h2 = h2 + ior(shiftr(t1, 24), shiftl(top, 40))
            d0 = int(h0, wide)*r0 + int(h1, wide)*s2 + int(h2, wide)*s1
            d1 = int(h0, wide)*r1 + int(h1, wide)*r0 + int(h2, wide)*s2
            d2 = int(h0, wide)*r2 + int(h1, wide)*r1 + int(h2, wide)*r0
            d1 = d1 + shiftr(d0, 44)
            d2 = d2 + shiftr(d1, 44)
            h0 = int(iand(d0, int(LOW44, wide)), int64) + 5*int(shiftr(d2, 42), int64)
            h1 = int(iand(d1, int(LOW44, wide)), int64) + shiftr(h0, 44)
            h0 = iand(h0, LOW44)
            h2 = int(iand(d2, int(LOW42, wide)), int64)
        end do
        state%h = [h0, h1, h2]
    end subroutine poly_blocks

    subroutine poly_end(state, tag)
        type(poly_t), intent(inout) :: state
        character(len=16), intent(out) :: tag
        integer(int64) :: h(0:2), g(0:2), keep
        integer(wide) :: low, high
        integer :: i
        h = state%h
        do i = 1, 2                                 ! until each part has its size
            h(1) = h(1) + shiftr(h(0), 44); h(0) = iand(h(0), LOW44)
            h(2) = h(2) + shiftr(h(1), 44); h(1) = iand(h(1), LOW44)
            h(0) = h(0) + 5*shiftr(h(2), 42); h(2) = iand(h(2), LOW42)
        end do
        h(1) = h(1) + shiftr(h(0), 44); h(0) = iand(h(0), LOW44)
        g(0) = h(0) + 5                             ! h + 5 - 2**130
        g(1) = h(1) + shiftr(g(0), 44); g(0) = iand(g(0), LOW44)
        g(2) = h(2) + shiftr(g(1), 44) - 4398046511104_int64; g(1) = iand(g(1), LOW44)
        keep = shifta(g(2), 63)                     ! all bits, if h is below the modulus
        h = ior(iand(h, keep), iand(g, not(keep)))
        low = int(h(0), wide) + shiftl(int(iand(h(1), 1048575_int64), wide), 44) + natural(state%s(0))
        high = int(shiftr(h(1), 20), wide) + shiftl(int(h(2), wide), 24) + natural(state%s(1)) + shiftr(low, 64)
        do i = 0, 7
            tag(i + 1:i + 1) = char(int(iand(shiftr(low, 8*i), 255_wide)))
            tag(i + 9:i + 9) = char(int(iand(shiftr(high, 8*i), 255_wide)))
        end do
        state = poly_t()
    end subroutine poly_end

    pure integer(wide) function natural(x)
        integer(int64), intent(in) :: x
        natural = shiftl(int(shiftr(x, 32), wide), 32) + iand(x, 4294967295_int64)
    end function natural

end module fortcrypt_chacha
