module fortcrypt_gcm
    !! AES-GCM (NIST SP 800-38D) with keys of 16 and 32 bytes and nonces of 12, each of which is used once with a key.
    !! The sum uses multiplications of integers with gaps between the bits (T. Pornin, https://www.bearssl.org/constanttime.html).
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_aes, only: aes_t, aes_start, aes_encrypt, AES_BATCH
    use fortcrypt_bytes, only: be, same, wipe
    implicit none
    private

    public :: gcm_start, gcm_seal, gcm_open

    integer, parameter :: wide = selected_int_kind(38)

    type, public :: gcm_t
        type(aes_t), private :: cipher
        integer(int64), private :: factor(2) = 0                ! 0 encrypted, the lower half first
    end type gcm_t

contains

    subroutine gcm_start(state, key)
        type(gcm_t), intent(out) :: state
        character(len=*), intent(in) :: key
        character(len=AES_BATCH) :: block
        call aes_start(state%cipher, key)
        block = repeat(achar(0), len(block))
        call aes_encrypt(state%cipher, block)
        state%factor = [high_first(block(9:16)), high_first(block(1:8))]
        call wipe(block)
    end subroutine gcm_start

    subroutine gcm_seal(state, nonce, header, bytes, tag)
        type(gcm_t), intent(in) :: state
        character(len=12), intent(in) :: nonce
        character(len=*), intent(in) :: header
        character(len=*), intent(inout) :: bytes                ! encrypted in place
        character(len=16), intent(out) :: tag
        call change(state, nonce, bytes)
        call make_tag(state, nonce, header, bytes, tag)
    end subroutine gcm_seal

    logical function gcm_open(state, nonce, header, bytes, tag) result(is_valid)
        !! If not, the bytes stay as they are.
        type(gcm_t), intent(in) :: state
        character(len=12), intent(in) :: nonce
        character(len=*), intent(in) :: header
        character(len=*), intent(inout) :: bytes
        character(len=16), intent(in) :: tag
        character(len=16) :: right
        call make_tag(state, nonce, header, bytes, right)
        is_valid = same(tag, right)
        if (is_valid) call change(state, nonce, bytes)
    end function gcm_open

    subroutine change(state, nonce, bytes)
        type(gcm_t), intent(in) :: state
        character(len=12), intent(in) :: nonce
        character(len=*), intent(inout) :: bytes
        character(len=AES_BATCH) :: blocks
        integer :: at, i
        do at = 0, len(bytes) - 1, AES_BATCH
            do i = 0, AES_BATCH/16 - 1
                blocks(16*i + 1:16*i + 16) = nonce//be(int(2 + at/16 + i, int64), 4)
            end do
            call aes_encrypt(state%cipher, blocks)
            do i = 1, min(AES_BATCH, len(bytes) - at)
                bytes(at + i:at + i) = char(ieor(iachar(bytes(at + i:at + i)), iachar(blocks(i:i))))
            end do
        end do
        call wipe(blocks)
    end subroutine change

    subroutine make_tag(state, nonce, header, bytes, tag)
        type(gcm_t), intent(in) :: state
        character(len=12), intent(in) :: nonce
        character(len=*), intent(in) :: header, bytes
        character(len=16), intent(out) :: tag
        character(len=AES_BATCH) :: block
        integer(int64) :: sum(2)
        integer :: i
        sum = 0
        call add(state%factor, sum, header)
        call add(state%factor, sum, bytes)
        call add(state%factor, sum, be(8_int64*len(header), 8)//be(8_int64*len(bytes), 8))
        tag = be(sum(2), 8)//be(sum(1), 8)
        block = nonce//be(1_int64, 4)
        call aes_encrypt(state%cipher, block)
        do i = 1, 16
            tag(i:i) = char(ieor(iachar(tag(i:i)), iachar(block(i:i))))
        end do
    end subroutine make_tag

    pure integer(int64) function high_first(b)
        character(len=8), intent(in) :: b
        integer :: i
        high_first = 0
        do i = 1, 8
            high_first = ior(shiftl(high_first, 8), int(iachar(b(i:i)), int64))
        end do
    end function high_first

    subroutine add(factor, sum, bytes)                          ! filled up with 0 to whole blocks
        integer(int64), intent(in) :: factor(2)
        integer(int64), intent(inout) :: sum(2)
        character(len=*), intent(in) :: bytes
        integer(int64) :: h(0:2), hr(0:2)
        character(len=16) :: last
        integer :: at
        h(0:1) = factor
        h(2) = ieor(h(0), h(1))
        hr(0) = reversed(h(0))
        hr(1) = reversed(h(1))
        hr(2) = ieor(hr(0), hr(1))
        do at = 1, len(bytes) - 15, 16
            call add_block(h, hr, sum, high_first(bytes(at:at + 7)), high_first(bytes(at + 8:at + 15)))
        end do
        at = len(bytes)/16*16
        if (at == len(bytes)) return
        last = bytes(at + 1:)//repeat(achar(0), 15)
        call add_block(h, hr, sum, high_first(last(1:8)), high_first(last(9:16)))
    end subroutine add

    subroutine add_block(h, hr, sum, high, low)
        !! sum = (sum + block)*h. The first bit of the block is the coefficient of x**0. The reversed factors give the upper
        !! halves of the products.
        integer(int64), intent(in) :: h(0:2), hr(0:2), high, low
        integer(int64), intent(inout) :: sum(2)
        integer(int64) :: y0, y1, y0r, y1r, z0, z1, z2, z0h, z1h, z2h, v0, v1, v2, v3
        y0 = ieor(sum(1), low)
        y1 = ieor(sum(2), high)
        y0r = reversed(y0)
        y1r = reversed(y1)
        z0 = product_low(y0, h(0))
        z1 = product_low(y1, h(1))
        z2 = ieor(product_low(ieor(y0, y1), h(2)), ieor(z0, z1))
        z0h = product_low(y0r, hr(0))
        z1h = product_low(y1r, hr(1))
        z2h = ieor(product_low(ieor(y0r, y1r), hr(2)), ieor(z0h, z1h))
        z0h = shiftr(reversed(z0h), 1)
        z1h = shiftr(reversed(z1h), 1)
        z2h = shiftr(reversed(z2h), 1)
        v0 = z0
        v1 = ieor(z0h, z2)
        v2 = ieor(z1, z2h)
        v3 = ior(shiftl(z1h, 1), shiftr(v2, 63))
        v2 = ior(shiftl(v2, 1), shiftr(v1, 63))
        v1 = ior(shiftl(v1, 1), shiftr(v0, 63))
        v0 = shiftl(v0, 1)
        v2 = ieor(v2, folded_down(v0))                          ! modulo x**128 + x**7 + x**2 + x + 1
        v1 = ieor(v1, folded_up(v0))
        v3 = ieor(v3, folded_down(v1))
        v2 = ieor(v2, folded_up(v1))
        sum = [v2, v3]
    end subroutine add_block

    pure integer(int64) function folded_down(v)
        integer(int64), intent(in) :: v
        folded_down = ieor(ieor(v, shiftr(v, 1)), ieor(shiftr(v, 2), shiftr(v, 7)))
    end function folded_down

    pure integer(int64) function folded_up(v)
        integer(int64), intent(in) :: v
        folded_up = ieor(ieor(shiftl(v, 63), shiftl(v, 62)), shiftl(v, 57))
    end function folded_up

    pure integer(int64) function product_low(x, y) result(r)
        !! Lower 64 bits of the product of two polynomials. Every fourth bit takes part, so that carries stay in the gaps.
        integer(int64), intent(in) :: x, y
        integer(int64), parameter :: M(0:3) = [1229782938247303441_int64, 2459565876494606882_int64, &
            4919131752989213764_int64, -8608480567731124088_int64]
        integer(int64) :: a(0:3), b(0:3)
        a = iand(x, M)
        b = iand(y, M)
        r = iand(ieor(ieor(times(a(0), b(0)), times(a(1), b(3))), ieor(times(a(2), b(2)), times(a(3), b(1)))), M(0))
        r = ior(r, iand(ieor(ieor(times(a(0), b(1)), times(a(1), b(0))), ieor(times(a(2), b(3)), times(a(3), b(2)))), M(1)))
        r = ior(r, iand(ieor(ieor(times(a(0), b(2)), times(a(1), b(1))), ieor(times(a(2), b(0)), times(a(3), b(3)))), M(2)))
        r = ior(r, iand(ieor(ieor(times(a(0), b(3)), times(a(1), b(2))), ieor(times(a(2), b(1)), times(a(3), b(0)))), M(3)))
    end function product_low

    pure integer(int64) function times(a, b)
        !! The conversion keeps the lower 64 bits.
        integer(int64), intent(in) :: a, b
        times = int(int(a, wide)*b, int64)
    end function times

    pure integer(int64) function reversed(x) result(r)
        integer(int64), intent(in) :: x
        integer(int64), parameter :: M(5) = [6148914691236517205_int64, 3689348814741910323_int64, 1085102592571150095_int64, &
            71777214294589695_int64, 281470681808895_int64]
        integer :: i
        r = x
        do i = 1, 5
            r = ior(shiftl(iand(r, M(i)), 2**(i - 1)), iand(shiftr(r, 2**(i - 1)), M(i)))
        end do
        r = ishftc(r, 32)
    end function reversed

end module fortcrypt_gcm
