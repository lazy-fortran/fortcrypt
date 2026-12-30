module fortcrypt_sha2
    !! SHA-256, SHA-384 and SHA-512 (FIPS 180-4) of bytes that come in pieces of any size. `bits` names the method.
    use, intrinsic :: iso_fortran_env, only: int32, int64
    implicit none
    private

    public :: sha2_start, sha2_add, sha2_end, sha2_hash

    integer, parameter, public :: LONGEST_HASH = 64
    integer, parameter :: wide = selected_int_kind(38)

    type, public :: sha2_t
        integer :: bits = 256
        integer :: filled = 0                       ! bytes in `rest`
        integer(int64) :: length = 0                ! bytes so far
        integer(int32) :: h(8) = 0
        integer(int64) :: g(8) = 0                  ! instead of h from 384 bits on
        character(len=128) :: rest = ''
    end type sha2_t

    ! Fractional parts of the cube roots of the first primes, then of square roots
    integer(int32), parameter :: K256(64) = [ &
        1116352408_int32, 1899447441_int32, -1245643825_int32, -373957723_int32, 961987163_int32, 1508970993_int32, &
        -1841331548_int32, -1424204075_int32, -670586216_int32, 310598401_int32, 607225278_int32, 1426881987_int32, &
        1925078388_int32, -2132889090_int32, -1680079193_int32, -1046744716_int32, -459576895_int32, -272742522_int32, &
        264347078_int32, 604807628_int32, 770255983_int32, 1249150122_int32, 1555081692_int32, 1996064986_int32, &
        -1740746414_int32, -1473132947_int32, -1341970488_int32, -1084653625_int32, -958395405_int32, -710438585_int32, &
        113926993_int32, 338241895_int32, 666307205_int32, 773529912_int32, 1294757372_int32, 1396182291_int32, &
        1695183700_int32, 1986661051_int32, -2117940946_int32, -1838011259_int32, -1564481375_int32, -1474664885_int32, &
        -1035236496_int32, -949202525_int32, -778901479_int32, -694614492_int32, -200395387_int32, 275423344_int32, &
        430227734_int32, 506948616_int32, 659060556_int32, 883997877_int32, 958139571_int32, 1322822218_int32, &
        1537002063_int32, 1747873779_int32, 1955562222_int32, 2024104815_int32, -2067236844_int32, -1933114872_int32, &
        -1866530822_int32, -1538233109_int32, -1090935817_int32, -965641998_int32]
    integer(int64), parameter :: K512(80) = [ &
        4794697086780616226_int64, 8158064640168781261_int64, -5349999486874862801_int64, -1606136188198331460_int64, &
        4131703408338449720_int64, 6480981068601479193_int64, -7908458776815382629_int64, -6116909921290321640_int64, &
        -2880145864133508542_int64, 1334009975649890238_int64, 2608012711638119052_int64, 6128411473006802146_int64, &
        8268148722764581231_int64, -9160688886553864527_int64, -7215885187991268811_int64, -4495734319001033068_int64, &
        -1973867731355612462_int64, -1171420211273849373_int64, 1135362057144423861_int64, 2597628984639134821_int64, &
        3308224258029322869_int64, 5365058923640841347_int64, 6679025012923562964_int64, 8573033837759648693_int64, &
        -7476448914759557205_int64, -6327057829258317296_int64, -5763719355590565569_int64, -4658551843659510044_int64, &
        -4116276920077217854_int64, -3051310485924567259_int64, 489312712824947311_int64, 1452737877330783856_int64, &
        2861767655752347644_int64, 3322285676063803686_int64, 5560940570517711597_int64, 5996557281743188959_int64, &
        7280758554555802590_int64, 8532644243296465576_int64, -9096487096722542874_int64, -7894198246740708037_int64, &
        -6719396339535248540_int64, -6333637450476146687_int64, -4446306890439682159_int64, -4076793802049405392_int64, &
        -3345356375505022440_int64, -2983346525034927856_int64, -860691631967231958_int64, 1182934255886127544_int64, &
        1847814050463011016_int64, 2177327727835720531_int64, 2830643537854262169_int64, 3796741975233480872_int64, &
        4115178125766777443_int64, 5681478168544905931_int64, 6601373596472566643_int64, 7507060721942968483_int64, &
        8399075790359081724_int64, 8693463985226723168_int64, -8878714635349349518_int64, -8302665154208450068_int64, &
        -8016688836872298968_int64, -6606660893046293015_int64, -4685533653050689259_int64, -4147400797238176981_int64, &
        -3880063495543823972_int64, -3348786107499101689_int64, -1523767162380948706_int64, -757361751448694408_int64, &
        500013540394364858_int64, 748580250866718886_int64, 1242879168328830382_int64, 1977374033974150939_int64, &
        2944078676154940804_int64, 3659926193048069267_int64, 4368137639120453308_int64, 4836135668995329356_int64, &
        5532061633213252278_int64, 6448918945643986474_int64, 6902733635092675308_int64, 7801388544844847127_int64]
    integer(int32), parameter :: START256(8) = [ &
        1779033703_int32, -1150833019_int32, 1013904242_int32, -1521486534_int32, &
        1359893119_int32, -1694144372_int32, 528734635_int32, 1541459225_int32]
    integer(int64), parameter :: START384(8) = [ &
        -3766243637369397544_int64, 7105036623409894663_int64, -7973340178411365097_int64, 1526699215303891257_int64, &
        7436329637833083697_int64, -8163818279084223215_int64, -2662702644619276377_int64, 5167115440072839076_int64]
    integer(int64), parameter :: START512(8) = [ &
        7640891576956012808_int64, -4942790177534073029_int64, 4354685564936845355_int64, -6534734903238641935_int64, &
        5840696475078001361_int64, -7276294671716946913_int64, 2270897969802886507_int64, 6620516959819538809_int64]

contains

    subroutine sha2_hash(bits, bytes, digest)
        integer, intent(in) :: bits
        character(len=*), intent(in) :: bytes
        character(len=*), intent(out) :: digest     ! at least bits/8 bytes, blanks behind them
        type(sha2_t) :: state
        call sha2_start(state, bits)
        call sha2_add(state, bytes)
        call sha2_end(state, digest)
    end subroutine sha2_hash

    subroutine sha2_start(state, bits)
        type(sha2_t), intent(out) :: state
        integer, intent(in) :: bits
        state%bits = bits
        state%h = START256
        state%g = START512
        if (bits == 384) state%g = START384
    end subroutine sha2_start

    subroutine sha2_add(state, bytes)
        type(sha2_t), intent(inout) :: state
        character(len=*), intent(in) :: bytes
        integer :: at, n, room
        room = merge(64, 128, state%bits == 256)
        state%length = state%length + len(bytes)
        at = 0
        if (state%filled > 0) then
            n = min(room - state%filled, len(bytes))
            state%rest(state%filled + 1:state%filled + n) = bytes(1:n)
            state%filled = state%filled + n
            at = n
            if (state%filled < room) return
            call add_blocks(state, state%rest(1:room))
            state%filled = 0
        end if
        n = (len(bytes) - at)/room*room
        if (n > 0) call add_blocks(state, bytes(at + 1:at + n))
        at = at + n
        state%filled = len(bytes) - at
        if (state%filled > 0) state%rest(1:state%filled) = bytes(at + 1:)
    end subroutine sha2_add

    subroutine sha2_end(state, digest)
        type(sha2_t), intent(inout) :: state
        character(len=*), intent(out) :: digest
        character(len=136) :: ending
        integer(int64) :: length
        integer :: i, room, n
        room = merge(64, 128, state%bits == 256)
        length = state%length
        ending = repeat(achar(0), len(ending))
        ending(1:1) = char(128)
        n = modulo(room - 9 - state%filled, room) + 1               ! so that 8 bytes for the length are left
        if (room == 128 .and. n < 9) n = n + room                   ! of 16, the first 8 of which are 0
        call sha2_add(state, ending(1:n))
        call sha2_add(state, length_text(8*length))
        digest = ''
        do i = 1, state%bits/8
            if (room == 64) digest(i:i) = char(int(iand(shiftr(state%h((i + 3)/4), 8*modulo(-i, 4)), 255_int32)))
            if (room == 128) digest(i:i) = char(int(iand(shiftr(state%g((i + 7)/8), 8*modulo(-i, 8)), 255_int64)))
        end do
    end subroutine sha2_end

    pure function length_text(bits) result(text)
        integer(int64), intent(in) :: bits
        character(len=8) :: text
        integer :: i
        do i = 1, 8
            text(i:i) = char(int(iand(shiftr(bits, 64 - 8*i), 255_int64)))
        end do
    end function length_text

    subroutine add_blocks(state, bytes)
        type(sha2_t), intent(inout) :: state
        character(len=*), intent(in) :: bytes
        integer :: at
        if (state%bits == 256) then
            do at = 1, len(bytes), 64
                call add_block(state%h, bytes(at:at + 63))
            end do
        else
            do at = 1, len(bytes), 128
                call add_long_block(state%g, bytes(at:at + 127))
            end do
        end if
    end subroutine add_blocks

    ! Sums wrap around: they are formed with more bits, of which the conversion drops the upper ones.

    elemental integer(int32) function low32(x)
        integer(int64), intent(in) :: x
        low32 = int(x, int32)
    end function low32

    elemental integer(int64) function low64(x)
        integer(wide), intent(in) :: x
        low64 = int(x, int64)
    end function low64

    subroutine add_block(h, bytes)
        integer(int32), intent(inout) :: h(8)
        character(len=64), intent(in) :: bytes
        integer(int32) :: w(64), a, b, c, d, e, f, g, last
        integer(int64) :: one, two
        integer :: i
        do i = 1, 16
            w(i) = ior(ior(shiftl(iachar(bytes(4*i - 3:4*i - 3)), 24), shiftl(iachar(bytes(4*i - 2:4*i - 2)), 16)), &
                ior(shiftl(iachar(bytes(4*i - 1:4*i - 1)), 8), iachar(bytes(4*i:4*i))))
        end do
        do i = 17, 64
            w(i) = low32(int(w(i - 16), int64) + w(i - 7) &
                + ieor(ieor(ishftc(w(i - 15), -7), ishftc(w(i - 15), -18)), shiftr(w(i - 15), 3)) &
                + ieor(ieor(ishftc(w(i - 2), -17), ishftc(w(i - 2), -19)), shiftr(w(i - 2), 10)))
        end do
        a = h(1); b = h(2); c = h(3); d = h(4); e = h(5); f = h(6); g = h(7); last = h(8)
        do i = 1, 64
            one = int(last, int64) + ieor(ieor(ishftc(e, -6), ishftc(e, -11)), ishftc(e, -25)) &
                + ieor(g, iand(e, ieor(f, g))) + K256(i) + w(i)
            two = int(ieor(ieor(ishftc(a, -2), ishftc(a, -13)), ishftc(a, -22)), int64) &
                + ior(iand(a, b), iand(c, ior(a, b)))
            last = g; g = f; f = e
            e = low32(d + one)
            d = c; c = b; b = a
            a = low32(one + two)
        end do
        h = low32(int(h, int64) + [a, b, c, d, e, f, g, last])
    end subroutine add_block

    subroutine add_long_block(h, bytes)
        integer(int64), intent(inout) :: h(8)
        character(len=128), intent(in) :: bytes
        integer(int64) :: w(80), a, b, c, d, e, f, g, last, one, two
        integer :: i, j
        do i = 1, 16
            w(i) = 0
            do j = 8*i - 7, 8*i
                w(i) = ior(shiftl(w(i), 8), int(iachar(bytes(j:j)), int64))
            end do
        end do
        do i = 17, 80
            w(i) = low64(int(w(i - 16), wide) + w(i - 7) &
                + ieor(ieor(ishftc(w(i - 15), -1), ishftc(w(i - 15), -8)), shiftr(w(i - 15), 7)) &
                + ieor(ieor(ishftc(w(i - 2), -19), ishftc(w(i - 2), -61)), shiftr(w(i - 2), 6)))
        end do
        a = h(1); b = h(2); c = h(3); d = h(4); e = h(5); f = h(6); g = h(7); last = h(8)
        do i = 1, 80
            one = low64(int(last, wide) + ieor(ieor(ishftc(e, -14), ishftc(e, -18)), ishftc(e, -41)) &
                + ieor(g, iand(e, ieor(f, g))) + K512(i) + w(i))
            two = low64(int(ieor(ieor(ishftc(a, -28), ishftc(a, -34)), ishftc(a, -39)), wide) &
                + ior(iand(a, b), iand(c, ior(a, b))))
            last = g; g = f; f = e
            e = low64(int(d, wide) + one)
            d = c; c = b; b = a
            a = low64(int(one, wide) + two)
        end do
        h = low64(int(h, wide) + [a, b, c, d, e, f, g, last])
    end subroutine add_long_block

end module fortcrypt_sha2
