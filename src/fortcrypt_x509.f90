module fortcrypt_x509
    !! Reading of a certificate (RFC 5280). It is refused if it is not right DER, or if it says something critical that this
    !! module does not know.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_der
    use fortcrypt_signatures, only: key_t, method_t, key_read, method_read, oid
    implicit none
    private

    public :: certificate_read, certificate_part

    integer, parameter, public :: LONGEST_CERTIFICATE = 65536
    integer, parameter, public :: MAY_SIGN = 1, MAY_SIGN_CERTIFICATES = 32      ! bits of `usage`

    type, public :: certificate_t
        character(len=:), allocatable :: text       ! the certificate itself. The parts below are places in it
        type(der_t) :: signed                       ! what the signature is for
        type(der_t) :: signature, issuer, subject
        type(der_t) :: names                        ! further names of the subject
        type(der_t) :: permitted, excluded          ! names that certificates below may have, or not
        type(method_t) :: method
        type(key_t) :: key
        integer(int64) :: from = 0, until = 0       ! seconds since 1970
        integer :: version = 1
        integer :: usage = -1                       ! all bits, if the certificate does not say it
        integer :: longest_path = -1                ! CA certificates below this one, -1: any number
        logical :: is_authority = .false.           ! may issue certificates
        logical :: for_servers = .true.
        logical :: has_names = .false., has_limits = .false.
    end type certificate_t

    character(len=3), parameter :: EXTENSION = char(85)//char(29)//char(0)      ! 2.5.29.x
    character(len=8), parameter :: PURPOSE = char(43)//char(6)//char(1)//char(5)//char(5)//char(7)//char(3)//char(0)

contains

    pure function certificate_part(certificate, part) result(bytes)
        type(certificate_t), intent(in) :: certificate
        type(der_t), intent(in) :: part
        character(len=max(0, part%last - part%at + 1)) :: bytes
        bytes = certificate%text(part%at:part%last)
    end function certificate_part

    subroutine certificate_read(text, certificate, is_valid)
        character(len=*), intent(in) :: text
        type(certificate_t), intent(out) :: certificate
        logical, intent(out) :: is_valid
        type(der_t) :: all, whole, inner, outer_method, inner_method, copy
        integer :: tag
        is_valid = .false.
        if (len(text) > LONGEST_CERTIFICATE) return
        certificate%text = text
        all = der_all(text)
        call der_open(text, all, DER_SEQUENCE, whole)
        call der_open(text, whole, DER_SEQUENCE, inner, certificate%signed)
        copy = whole
        call der_next(text, copy, tag, outer_method)
        call method_read(text, whole, certificate%method)
        call der_bits(text, whole, certificate%signature)
        if (.not. der_end(whole) .or. .not. der_end(all)) return
        call read_inner(text, inner, certificate, inner_method)
        if (.not. der_end(inner)) return
        is_valid = der_is(text, outer_method, text(inner_method%at:inner_method%last))
    end subroutine certificate_read

    subroutine read_inner(text, inner, certificate, method)
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: inner
        type(certificate_t), intent(inout) :: certificate
        type(der_t), intent(out) :: method
        type(der_t) :: value, times, extensions
        integer :: number
        certificate%version = 1
        if (der_tag(text, inner) == 160) then                   ! [0]
            call der_open(text, inner, 160, value)
            call der_small(text, value, number)
            if (.not. der_end(value) .or. number > 2) inner%is_valid = .false.
            certificate%version = number + 1
        end if
        call der_open(text, inner, DER_INTEGER, value)          ! serial number
        call der_open(text, inner, DER_SEQUENCE, method)
        call der_open(text, inner, DER_SEQUENCE, value, certificate%issuer)
        call der_open(text, inner, DER_SEQUENCE, times)
        call der_time(text, times, certificate%from)
        call der_time(text, times, certificate%until)
        if (.not. der_end(times)) inner%is_valid = .false.
        call der_open(text, inner, DER_SEQUENCE, value, certificate%subject)
        call key_read(text, inner, certificate%key)
        do number = 129, 130                                    ! [1], [2]: identifiers that nobody uses
            if (der_tag(text, inner) == number) call der_open(text, inner, number, value)
        end do
        if (der_tag(text, inner) == 163) then                   ! [3]
            if (certificate%version /= 3) inner%is_valid = .false.
            call der_open(text, inner, 163, value)
            call der_open(text, value, DER_SEQUENCE, extensions)
            if (.not. der_end(value)) inner%is_valid = .false.
            call read_extensions(text, extensions, certificate)
            if (.not. extensions%is_valid) inner%is_valid = .false.
        end if
    end subroutine read_inner

    subroutine read_extensions(text, list, certificate)
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: list
        type(certificate_t), intent(inout) :: certificate
        type(der_t) :: entry, name, value
        logical :: is_critical, seen(0:255)
        integer :: number
        seen = .false.
        do while (der_tag(text, list) /= DER_NOTHING)
            call der_open(text, list, DER_SEQUENCE, entry)
            call der_open(text, entry, DER_OID, name)
            call der_true(text, entry, is_critical)
            call der_open(text, entry, DER_OCTETS, value)
            if (.not. der_end(entry)) list%is_valid = .false.
            if (.not. list%is_valid) return
            number = 0
            if (name%last > name%at) then
                if (der_is(text, name, oid(EXTENSION, iachar(text(name%last:name%last))))) &
                    number = iachar(text(name%last:name%last))
            end if
            if (number > 0) then
                if (seen(number)) list%is_valid = .false.       ! each at most once
                seen(number) = .true.
            end if
            select case (number)
            case (15)
                call read_usage(text, value, certificate%usage)
            case (17)
                call der_open(text, value, DER_SEQUENCE, certificate%names)
                certificate%has_names = .true.
            case (19)
                call read_authority(text, value, certificate)
            case (30)
                call read_limits(text, value, certificate)
                certificate%has_limits = .true.
            case (37)
                call read_purposes(text, value, certificate%for_servers)
            case (32)                                           ! policies: any of them will do
                cycle
            case default
                if (is_critical) list%is_valid = .false.
                cycle
            end select
            if (.not. der_end(value)) list%is_valid = .false.
        end do
    end subroutine read_extensions

    subroutine read_usage(text, value, usage)
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: value
        integer, intent(out) :: usage                           ! bit i for the i-th use of RFC 5280, 4.2.1.3
        type(der_t) :: bits
        integer :: i, unused
        usage = 0
        call der_bits(text, value, bits, unused)
        if (.not. bits%is_valid) return
        do i = 0, min(8*(bits%last - bits%at + 1), 9) - 1
            if (btest(iachar(text(bits%at + i/8:bits%at + i/8)), 7 - modulo(i, 8))) usage = ibset(usage, i)
        end do
    end subroutine read_usage

    subroutine read_authority(text, value, certificate)
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: value
        type(certificate_t), intent(inout) :: certificate
        type(der_t) :: list
        call der_open(text, value, DER_SEQUENCE, list)
        call der_true(text, list, certificate%is_authority)
        if (der_tag(text, list) == DER_INTEGER) then
            call der_small(text, list, certificate%longest_path)
            if (.not. certificate%is_authority) list%is_valid = .false.
        end if
        if (.not. der_end(list)) value%is_valid = .false.
    end subroutine read_authority

    subroutine read_purposes(text, value, for_servers)
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: value
        logical, intent(out) :: for_servers
        type(der_t) :: list, name
        for_servers = .false.
        call der_open(text, value, DER_SEQUENCE, list)
        do while (der_tag(text, list) /= DER_NOTHING)
            call der_open(text, list, DER_OID, name)
            if (der_is(text, name, oid(PURPOSE, 1))) for_servers = .true.
            if (der_is(text, name, oid(EXTENSION, 37)//achar(0))) for_servers = .true.        ! any purpose
        end do
        if (.not. list%is_valid) value%is_valid = .false.
    end subroutine read_purposes

    subroutine read_limits(text, value, certificate)
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: value
        type(certificate_t), intent(inout) :: certificate
        type(der_t) :: list
        call der_open(text, value, DER_SEQUENCE, list)
        if (der_tag(text, list) == 160) call der_open(text, list, 160, certificate%permitted)
        if (der_tag(text, list) == 161) call der_open(text, list, 161, certificate%excluded)
        if (.not. der_end(list)) value%is_valid = .false.
    end subroutine read_limits

end module fortcrypt_x509
