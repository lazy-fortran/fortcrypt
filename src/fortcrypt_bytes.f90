module fortcrypt_bytes
    !! Texts as bytes: numbers in them, comparison without a hint in the time it takes, and removal of secrets.
    use, intrinsic :: iso_fortran_env, only: int32, int64
    implicit none
    private

    public :: u8, u16, u24, u32, be, same, wipe

    interface wipe
        module procedure wipe_text, wipe_words, wipe_long_words, wipe_table
    end interface wipe

contains

    pure integer function u8(text, at)
        character(len=*), intent(in) :: text
        integer, intent(in) :: at
        u8 = iachar(text(at:at))
    end function u8

    pure integer function u16(text, at)
        character(len=*), intent(in) :: text
        integer, intent(in) :: at
        u16 = 256*u8(text, at) + u8(text, at + 1)
    end function u16

    pure integer function u24(text, at)
        character(len=*), intent(in) :: text
        integer, intent(in) :: at
        u24 = 256*u16(text, at) + u8(text, at + 2)
    end function u24

    pure integer(int64) function u32(text, at)
        character(len=*), intent(in) :: text
        integer, intent(in) :: at
        u32 = 65536_int64*u16(text, at) + u16(text, at + 2)
    end function u32

    pure function be(value, n) result(text)
        !! The lowest `n` bytes of a number, the highest of them first.
        integer(int64), intent(in) :: value
        integer, intent(in) :: n
        character(len=n) :: text
        integer :: i
        do i = 1, n
            text(i:i) = achar(0)
            if (n - i < 8) text(i:i) = char(int(iand(shiftr(value, 8*(n - i)), 255_int64)))
        end do
    end function be

    pure logical function same(a, b)
        !! The time depends on the lengths only.
        character(len=*), intent(in) :: a, b
        integer :: i, difference
        same = .false.
        if (len(a) /= len(b)) return
        difference = 0
        do i = 1, len(a)
            difference = ior(difference, ieor(iachar(a(i:i)), iachar(b(i:i))))
        end do
        same = difference == 0
    end function same

    ! The compiler may not leave out these writes, since the arguments are volatile.

    subroutine wipe_text(secret)
        character(len=*), intent(inout), volatile :: secret
        integer :: i
        do i = 1, len(secret)
            secret(i:i) = achar(0)
        end do
    end subroutine wipe_text

    subroutine wipe_words(secret)
        integer(int32), intent(inout), volatile :: secret(:)
        secret = 0
    end subroutine wipe_words

    subroutine wipe_long_words(secret)
        integer(int64), intent(inout), volatile :: secret(:)
        secret = 0
    end subroutine wipe_long_words

    subroutine wipe_table(secret)
        integer(int64), intent(inout), volatile :: secret(:, :)
        secret = 0
    end subroutine wipe_table

end module fortcrypt_bytes
