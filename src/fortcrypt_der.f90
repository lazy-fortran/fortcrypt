module fortcrypt_der
    !! Reading of values in DER (ITU-T X.690), as certificates and signatures use it. A value is a part of the text that the
    !! caller keeps, so nothing is copied. Everything that is not the one right encoding is refused.
    use, intrinsic :: iso_fortran_env, only: int64
    implicit none
    private

    public :: der_all, der_next, der_open, der_tag, der_is, der_natural, der_small, der_bits, der_true, der_time, der_end

    integer, parameter, public :: DER_BOOLEAN = 1, DER_INTEGER = 2, DER_BIT_STRING = 3, DER_OCTETS = 4, DER_NULL = 5, &
        DER_OID = 6, DER_UTC_TIME = 23, DER_LONG_TIME = 24, DER_SEQUENCE = 48, DER_SET = 49
    integer, parameter, public :: DER_NOTHING = -1

    type, public :: der_t
        !! What is still to be read of a value: text(at:last).
        integer :: at = 1, last = 0
        logical :: is_valid = .true.                ! false as soon as something was wrong, and it stays so
    end type der_t

contains

    pure type(der_t) function der_all(text) result(part)
        character(len=*), intent(in) :: text
        part = der_t(1, len(text), .true.)
    end function der_all

    pure integer function der_tag(text, part) result(tag)
        !! Of the next value, DER_NOTHING at the end.
        character(len=*), intent(in) :: text
        type(der_t), intent(in) :: part
        tag = DER_NOTHING
        if (.not. part%is_valid .or. part%at > part%last) return
        tag = iachar(text(part%at:part%at))
    end function der_tag

    pure logical function der_end(part)
        !! Everything was read, and nothing was wrong.
        type(der_t), intent(in) :: part
        der_end = part%is_valid .and. part%at > part%last
    end function der_end

    pure subroutine der_next(text, part, tag, value, whole)
        !! Takes the next value. `value` is its contents and `whole` includes its tag and length.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        integer, intent(out) :: tag
        type(der_t), intent(out) :: value
        type(der_t), intent(out), optional :: whole
        integer :: at, first, i, n, more
        tag = DER_NOTHING
        value = der_t(1, 0, .false.)
        if (present(whole)) whole = value
        if (.not. part%is_valid) return
        part%is_valid = .false.
        first = part%at
        if (part%last - first < 1) return
        if (iand(iachar(text(first:first)), 31) == 31) return           ! tags of several bytes
        n = iachar(text(first + 1:first + 1))
        at = first + 2
        if (n >= 128) then
            more = n - 128
            if (more < 1 .or. more > 3 .or. part%last - at + 1 < more) return
            if (text(at:at) == achar(0)) return
            n = 0
            do i = at, at + more - 1
                n = 256*n + iachar(text(i:i))
            end do
            if (n < 128) return                                         ! one byte would have been enough
            at = at + more
        end if
        if (n > part%last - at + 1) return
        tag = iachar(text(first:first))
        value = der_t(at, at + n - 1, .true.)
        if (present(whole)) whole = der_t(first, at + n - 1, .true.)
        part%at = at + n
        part%is_valid = .true.
    end subroutine der_next

    pure subroutine der_open(text, part, wanted, value, whole)
        !! Takes the next value, which must have the tag `wanted`.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        integer, intent(in) :: wanted
        type(der_t), intent(out) :: value
        type(der_t), intent(out), optional :: whole
        integer :: tag
        call der_next(text, part, tag, value, whole)
        if (tag == wanted) return
        part%is_valid = .false.
        value = der_t(1, 0, .false.)
    end subroutine der_open

    pure logical function der_is(text, part, bytes)
        character(len=*), intent(in) :: text, bytes
        type(der_t), intent(in) :: part
        der_is = .false.
        if (.not. part%is_valid .or. part%last - part%at + 1 /= len(bytes)) return
        der_is = text(part%at:part%last) == bytes
    end function der_is

    pure subroutine der_natural(text, part, value)
        !! An integer from 0 on. `value` is its bytes without a leading 0.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        type(der_t), intent(out) :: value
        call der_open(text, part, DER_INTEGER, value)
        if (.not. part%is_valid) return
        part%is_valid = value%last >= value%at
        if (.not. part%is_valid) return
        if (iachar(text(value%at:value%at)) >= 128) part%is_valid = .false.
        if (value%last > value%at .and. text(value%at:value%at) == achar(0)) then
            if (iachar(text(value%at + 1:value%at + 1)) < 128) part%is_valid = .false.
            value%at = value%at + 1
        end if
        value%is_valid = part%is_valid
    end subroutine der_natural

    pure subroutine der_small(text, part, number)   ! from 0 to 8388607
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        integer, intent(out) :: number
        type(der_t) :: value
        integer :: i
        number = 0
        call der_natural(text, part, value)
        if (value%last - value%at > 2) part%is_valid = .false.
        if (.not. part%is_valid) return
        do i = value%at, value%last
            number = 256*number + iachar(text(i:i))
        end do
    end subroutine der_small

    pure subroutine der_bits(text, part, value, unused)
        !! `value` is the bytes of a bit string, whose last one may have unused bits if the caller asks for their number.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        type(der_t), intent(out) :: value
        integer, intent(out), optional :: unused
        integer :: n
        if (present(unused)) unused = 0
        call der_open(text, part, DER_BIT_STRING, value)
        if (.not. part%is_valid) return
        part%is_valid = value%last >= value%at
        if (.not. part%is_valid) return
        n = iachar(text(value%at:value%at))
        value%at = value%at + 1
        if (n > 7 .or. (n > 0 .and. value%at > value%last)) part%is_valid = .false.
        if (n > 0 .and. .not. present(unused)) part%is_valid = .false.
        if (part%is_valid .and. n > 0) part%is_valid = iand(iachar(text(value%last:value%last)), 2**n - 1) == 0
        if (present(unused)) unused = n
        value%is_valid = part%is_valid
    end subroutine der_bits

    pure subroutine der_true(text, part, is_true)
        !! A boolean that may be missing, which means false.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        logical, intent(out) :: is_true
        type(der_t) :: value
        is_true = .false.
        if (der_tag(text, part) /= DER_BOOLEAN) return
        call der_open(text, part, DER_BOOLEAN, value)
        is_true = der_is(text, value, char(255))
        if (.not. is_true .and. .not. der_is(text, value, achar(0))) part%is_valid = .false.
    end subroutine der_true

    pure subroutine der_time(text, part, seconds)
        !! Since 1970, without leap seconds. RFC 5280, 4.1.2.5: UTCTime up to 2049, GeneralizedTime from 2050 on.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        integer(int64), intent(out) :: seconds
        type(der_t) :: value
        integer :: tag, year, digits(0:6), i, at
        seconds = 0
        call der_next(text, part, tag, value)
        if (.not. part%is_valid) return
        part%is_valid = .false.
        at = value%at
        if (tag == DER_LONG_TIME .and. value%last - at + 1 == 15) then
            digits(0) = two_digits(text(at:at + 1))
            at = at + 2
        else if (tag == DER_UTC_TIME .and. value%last - at + 1 == 13) then
            digits(0) = 20
            if (two_digits(text(at:at + 1)) >= 50) digits(0) = 19
        else
            return
        end if
        do i = 1, 6
            digits(i) = two_digits(text(at + 2*i - 2:at + 2*i - 1))
        end do
        if (any(digits < 0) .or. text(value%last:value%last) /= 'Z') return
        year = 100*digits(0) + digits(1)
        if (digits(2) < 1 .or. digits(2) > 12 .or. digits(4) > 23 .or. digits(5) > 59 .or. digits(6) > 59) return
        if (digits(3) < 1 .or. digits(3) > days_of(year, digits(2))) return
        seconds = ((days_before(year, digits(2)) + digits(3) - 1)*24_int64 + digits(4))*3600 + 60*digits(5) + digits(6)
        part%is_valid = .true.
    end subroutine der_time

    pure integer function two_digits(text)
        character(len=2), intent(in) :: text
        two_digits = -1
        if (verify(text, '0123456789') == 0) two_digits = 10*(iachar(text(1:1)) - 48) + iachar(text(2:2)) - 48
    end function two_digits

    pure integer function days_of(year, month)
        integer, intent(in) :: year, month
        integer, parameter :: DAYS(12) = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        days_of = DAYS(month)
        if (month == 2 .and. modulo(year, 4) == 0 .and. (modulo(year, 100) /= 0 .or. modulo(year, 400) == 0)) days_of = 29
    end function days_of

    pure integer function days_before(year, month) result(days)     ! from 1970-01-01 to the first day of the month
        integer, intent(in) :: year, month
        integer :: i, y
        y = year - 1
        days = 365*(year - 1970) + (y/4 - y/100 + y/400) - 477      ! 477 leap days up to 1969
        if (year == 0) days = days - 1                              ! year 0 has one, before all that y counts
        do i = 1, month - 1
            days = days + days_of(year, i)
        end do
    end function days_before

end module fortcrypt_der
