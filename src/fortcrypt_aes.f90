module fortcrypt_aes
    !! AES (FIPS 197) with keys of 16 and 32 bytes, forwards only, as the counter mode needs it. No table is read, so the
    !! time does not depend on key or data. 64 blocks of 1 bit each are handled at the same time: a plane holds one bit
    !! of each byte of 4 blocks, and LANES of these stand beside each other.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: wipe
    implicit none
    private

    public :: aes_start, aes_encrypt

    integer, parameter :: LANES = 4
    integer, parameter, public :: AES_BATCH = 64*LANES          ! bytes that cost as much as a single block

    type, public :: aes_t
        integer :: rounds = 0
        integer(int64) :: turn(8, 0:14) = 0                     ! planes of the keys of the rounds
    end type aes_t

contains

    subroutine aes_start(cipher, key)
        type(aes_t), intent(out) :: cipher
        character(len=*), intent(in) :: key
        character(len=4) :: words(0:59), w
        integer :: constant, i, j, r, n
        if (len(key) /= 16 .and. len(key) /= 32) error stop 'fortcrypt: an AES key has 16 or 32 bytes'
        n = len(key)/4
        cipher%rounds = n + 6
        do i = 0, n - 1
            words(i) = key(4*i + 1:4*i + 4)
        end do
        constant = 1
        do i = n, 4*cipher%rounds + 3
            w = words(i - 1)
            if (modulo(i, n) == 0) then
                call substitute_word(w)
                w = char(ieor(iachar(w(2:2)), constant))//w(3:4)//w(1:1)
                constant = 2*constant
                if (constant > 255) constant = ieor(constant, 283)
            else if (n == 8 .and. modulo(i, n) == 4) then
                call substitute_word(w)
            end if
            do j = 1, 4
                words(i)(j:j) = char(ieor(iachar(w(j:j)), iachar(words(i - n)(j:j))))
            end do
        end do
        do r = 0, cipher%rounds
            do j = 1, 8                                         ! the same key for all blocks
                cipher%turn(j, r) = load(merge(words(4*r)//words(4*r + 1), words(4*r + 2)//words(4*r + 3), modulo(j, 2) == 1))
            end do
            call transpose_bits(cipher%turn(:, r))
        end do
        do i = 0, 59
            call wipe(words(i))
        end do
    end subroutine aes_start

    subroutine substitute_word(w)
        character(len=4), intent(inout) :: w
        integer(int64) :: q(LANES, 8), one(8)
        character(len=8) :: text
        q = 0
        q(1, 1) = load(w//w)
        one = q(1, :)
        call transpose_bits(one)
        q(1, :) = one
        call substitute(q)
        one = q(1, :)
        call transpose_bits(one)
        text = store(one(1))
        w = text(1:4)
    end subroutine substitute_word

    subroutine aes_encrypt(cipher, bytes)
        type(aes_t), intent(in) :: cipher
        character(len=AES_BATCH), intent(inout) :: bytes
        integer(int64) :: q(LANES, 8), one(8)
        integer :: i, l, r, at
        do l = 1, LANES
            do i = 1, 8
                at = 64*(l - 1) + 8*(i - 1)
                one(i) = load(bytes(at + 1:at + 8))
            end do
            call transpose_bits(one)
            q(l, :) = ieor(one, cipher%turn(:, 0))
        end do
        do r = 1, cipher%rounds
            call substitute(q)
            call shift_rows(q)
            if (r < cipher%rounds) call mix_columns(q)
            do i = 1, 8
                q(:, i) = ieor(q(:, i), cipher%turn(i, r))
            end do
        end do
        do l = 1, LANES
            one = q(l, :)
            call transpose_bits(one)
            do i = 1, 8
                at = 64*(l - 1) + 8*(i - 1)
                bytes(at + 1:at + 8) = store(one(i))
            end do
        end do
    end subroutine aes_encrypt

    pure integer(int64) function load(bytes) result(r)          ! the lowest byte first
        character(len=8), intent(in) :: bytes
        integer :: i
        r = 0
        do i = 8, 1, -1
            r = ior(shiftl(r, 8), int(iachar(bytes(i:i)), int64))
        end do
    end function load

    pure function store(x) result(bytes)
        integer(int64), intent(in) :: x
        character(len=8) :: bytes
        integer :: i
        do i = 1, 8
            bytes(i:i) = char(int(iand(shiftr(x, 8*i - 8), 255_int64)))
        end do
    end function store

    subroutine transpose_bits(q)
        !! Bit b of byte j of word w goes to bit w of byte j of word b, and back.
        integer(int64), intent(inout) :: q(8)
        integer(int64) :: t
        integer(int64), parameter :: MASKS(3) = &
            [6148914691236517205_int64, 3689348814741910323_int64, 1085102592571150095_int64]    ! 01, 0011, 00001111
        integer :: i, step, stage
        do stage = 1, 3
            step = 2**(stage - 1)
            do i = 1, 8
                if (iand(i - 1, step) /= 0) cycle
                t = iand(ieor(shiftr(q(i), step), q(i + step)), MASKS(stage))
                q(i + step) = ieor(q(i + step), t)
                q(i) = ieor(q(i), shiftl(t, step))
            end do
        end do
    end subroutine transpose_bits

    ! Byte j of a plane belongs to row modulo(j, 4). Its columns 0 and 2 are bits 2k and 2k+1 of byte j = row, and
    ! columns 1 and 3 those of byte j = row + 4, for block k.

    subroutine shift_rows(q)
        integer(int64), intent(inout) :: q(LANES, 8)
        integer(int64) :: s, x
        integer :: i, l
        do i = 1, 8
            do l = 1, LANES
                x = q(l, i)
                s = ior(iand(shiftr(x, 1), 6148914691236517205_int64), shiftl(iand(x, 6148914691236517205_int64), 1))
                q(l, i) = ior(ior(ior(iand(x, int(z'000000FF000000FF', int64)), &
                    iand(shiftr(x, 32), int(z'000000000000FF00', int64))), &
                    ior(iand(shiftl(s, 32), int(z'0000FF0000000000', int64)), &
                    iand(s, int(z'00FF000000FF0000', int64)))), &
                    ior(iand(shiftr(s, 32), int(z'00000000FF000000', int64)), &
                    shiftl(iand(x, int(z'00000000FF000000', int64)), 32)))
            end do
        end do
    end subroutine shift_rows

    subroutine mix_columns(q)
        integer(int64), intent(inout) :: q(LANES, 8)
        integer(int64) :: next(8), t(8), more(0:7)
        integer(int64), parameter :: LOW24 = int(z'00FFFFFF00FFFFFF', int64), LOW16 = int(z'0000FFFF0000FFFF', int64)
        integer(int64), parameter :: LOW8 = int(z'000000FF000000FF', int64)
        integer :: i, l
        do l = 1, LANES
            do i = 1, 8                                         ! the byte of the next row
                next(i) = ior(iand(shiftr(q(l, i), 8), LOW24), shiftl(iand(q(l, i), LOW8), 24))
                t(i) = ieor(q(l, i), next(i))
            end do
            more = [t(8), ieor(t(1), t(8)), t(2), ieor(t(3), t(8)), ieor(t(4), t(8)), t(5), t(6), t(7)]    ! 2*t
            do i = 1, 8
                q(l, i) = ieor(ieor(more(i - 1), next(i)), &
                    ior(iand(shiftr(t(i), 16), LOW16), shiftl(iand(t(i), LOW16), 16)))
            end do
        end do
    end subroutine mix_columns

    subroutine substitute(q)
        !! The table of AES as a circuit: Boyar and Peralta, A depth-16 circuit for the AES S-box, IACR ePrint 2011/332.
        integer(int64), intent(inout) :: q(LANES, 8)
        integer(int64) :: x0, x1, x2, x3, x4, x5, x6, x7, s3, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, &
            y15, y16, y17, y18, y19, y20, y21, z0, z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, z11, z12, z13, z14, z15, z16, &
            z17, t0, t1, t2, t4, t6, t7, t9, t11, t12, t14, t16, t21, t22, t23, t24, t25, t26, t27, t29, t33, t36, t37, t40, &
            t41, t42, t43, t44, t45, t46, t48, t53, t57, t58, t59, t61, t62, t63, t64, t65, t66
        integer :: l
        do l = 1, LANES
            x0 = q(l, 8); x1 = q(l, 7); x2 = q(l, 6); x3 = q(l, 5); x4 = q(l, 4); x5 = q(l, 3); x6 = q(l, 2); x7 = q(l, 1)
            y14 = ieor(x3, x5); y13 = ieor(x0, x6); y9 = ieor(x0, x3); y8 = ieor(x0, x5); t0 = ieor(x1, x2)
            y1 = ieor(t0, x7); y4 = ieor(y1, x3); y12 = ieor(y13, y14); y2 = ieor(y1, x0); y5 = ieor(y1, x6)
            y3 = ieor(y5, y8); t1 = ieor(x4, y12); y15 = ieor(t1, x5); y20 = ieor(t1, x1); y6 = ieor(y15, x7)
            y10 = ieor(y15, t0); y11 = ieor(y20, y9); y7 = ieor(x7, y11); y17 = ieor(y10, y11); y19 = ieor(y10, y8)
            y16 = ieor(t0, y11); y21 = ieor(y13, y16); y18 = ieor(x0, y16)
            t2 = iand(y12, y15); t4 = ieor(iand(y3, y6), t2); t6 = ieor(iand(y4, x7), t2); t7 = iand(y13, y16)
            t9 = ieor(iand(y5, y1), t7); t11 = ieor(iand(y2, y7), t7); t12 = iand(y9, y11)
            t14 = ieor(iand(y14, y17), t12); t16 = ieor(iand(y8, y10), t12)
            t21 = ieor(ieor(t4, t14), y20); t22 = ieor(ieor(t6, t16), y19)
            t23 = ieor(ieor(t9, t14), y21); t24 = ieor(ieor(t11, t16), y18)
            t25 = ieor(t21, t22); t26 = iand(t21, t23); t27 = ieor(t24, t26); t29 = ieor(iand(t25, t27), t22)
            t33 = ieor(iand(ieor(t22, t26), ieor(t23, t24)), t24)
            t36 = iand(t24, ieor(t27, t33)); t37 = ieor(t36, ieor(t23, t33)); t40 = ieor(t25, iand(t29, ieor(t27, t36)))
            t41 = ieor(t40, t37); t42 = ieor(t29, t33); t43 = ieor(t29, t40); t44 = ieor(t33, t37); t45 = ieor(t42, t41)
            z0 = iand(t44, y15); z1 = iand(t37, y6); z2 = iand(t33, x7); z3 = iand(t43, y16); z4 = iand(t40, y1)
            z5 = iand(t29, y7); z6 = iand(t42, y11); z7 = iand(t45, y17); z8 = iand(t41, y10); z9 = iand(t44, y12)
            z10 = iand(t37, y3); z11 = iand(t33, y4); z12 = iand(t43, y13); z13 = iand(t40, y5); z14 = iand(t29, y2)
            z15 = iand(t42, y9); z16 = iand(t45, y14); z17 = iand(t41, y8)
            t46 = ieor(z15, z16); t48 = ieor(z5, z13); t53 = ieor(z0, z3); t57 = ieor(ieor(z2, z12), t53)
            t58 = ieor(z4, t46); t59 = ieor(z3, ieor(z6, z7)); t61 = ieor(z14, t57); t62 = ieor(ieor(z7, z8), t58)
            t63 = ieor(ieor(z9, z10), t58); t64 = ieor(z4, t59); t65 = ieor(t61, t62); t66 = ieor(z1, t63)
            s3 = ieor(t53, t66)
            q(l, 8) = ieor(t59, t63)
            q(l, 7) = ieor(t64, not(s3))
            q(l, 6) = ieor(ieor(z16, z17), not(ieor(t64, t65)))
            q(l, 5) = s3
            q(l, 4) = ieor(ieor(z2, z5), t66)
            q(l, 3) = ieor(ieor(z10, z11), t65)
            q(l, 2) = ieor(ieor(z12, t48), not(t62))
            q(l, 1) = ieor(t48, not(ieor(t46, t57)))
        end do
    end subroutine substitute

end module fortcrypt_aes
