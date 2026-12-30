module fortcrypt_trust
    !! The certificates that are trusted without a proof, by default those of the system, and the way from the certificate of
    !! a server to one of them (RFC 5280, 6). Several threads may use the same trust at once.
    !! Not checked is whether an authority has withdrawn a certificate.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_names, only: host_matches, host_usual, limits_allow
    use fortcrypt_signatures, only: signature_is_valid
    use fortcrypt_x509, only: certificate_t, certificate_read, certificate_part, MAY_SIGN, MAY_SIGN_CERTIFICATES, &
        LONGEST_CERTIFICATE
    use fortstd_bytes, only: base64_decode
    use fortstd_status, only: status_t, status_fail, STD_ERR_FORMAT, STD_ERR_NOT_FOUND
    use fortstd_system, only: file_read_all
    use fortstd_authorities, only: system_authorities
    implicit none
    private

    public :: trust_system, trust_add_file, trust_add_text, trust_add_certificate, chain_check, chain_message

    integer, parameter, public :: CHAIN_GOOD = 0, CHAIN_DAMAGED = 1, CHAIN_WRONG_HOST = 2, CHAIN_NOT_YET = 3, CHAIN_EXPIRED = 4, &
        CHAIN_UNKNOWN = 5, CHAIN_NOT_ALLOWED = 6, CHAIN_TOO_LONG = 7
    integer, parameter, public :: MOST_CERTIFICATES = 10        ! that a server may send
    integer, parameter :: MOST_CHECKS = 30                      ! of signatures for one chain

    type, public :: trust_t
        integer :: n = 0
        type(certificate_t), allocatable :: certificates(:)
    end type trust_t

    type :: search_t
        integer(int64) :: time = 0
        integer :: checks = 0
        integer :: problem = CHAIN_UNKNOWN
        integer :: way(MOST_CERTIFICATES) = 0                   ! numbers of the certificates so far
    end type search_t

contains

    ! ------ What is trusted

    subroutine trust_system(trust, status)
        !! The file that the variable SSL_CERT_FILE names, or else the authorities of the system: a file on Linux and macOS,
        !! the store of certificates on Windows.
        type(trust_t), intent(out) :: trust
        type(status_t), intent(out) :: status
        character(len=4096) :: name
        character(len=*), parameter :: FILES(7) = [character(len=50) :: '/etc/ssl/certs/ca-certificates.crt', &
            '/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/ca-bundle.pem', '/etc/pki/tls/cacert.pem', &
            '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem', '/etc/ssl/cert.pem', '/usr/local/share/certs/ca-root-nss.crt']
        character(len=:), allocatable :: text
        integer :: i
        call get_environment_variable('SSL_CERT_FILE', name)
        if (name /= '') then
            call trust_add_file(trust, trim(name), status)
            return
        end if
        call system_authorities(text, status)
        if (status%ok()) then
            call add_row(trust, text)
        else
            do i = 1, size(FILES)
                call trust_add_file(trust, trim(FILES(i)), status)
                if (status%ok()) return
            end do
        end if
        if (trust%n == 0) status = status_fail(STD_ERR_NOT_FOUND, 'trust: this system names no authorities for certificates')
    end subroutine trust_system

    subroutine trust_add_file(trust, name, status)              ! in PEM form
        type(trust_t), intent(inout) :: trust
        character(len=*), intent(in) :: name
        type(status_t), intent(out) :: status
        character(len=:), allocatable :: text
        integer :: before
        call file_read_all(name, text, status)
        if (.not. status%ok()) return
        before = trust%n
        call trust_add_text(trust, text)
        if (trust%n == before) status = status_fail(STD_ERR_FORMAT, 'trust '//name//': no certificate in it')
    end subroutine trust_add_file

    subroutine trust_add_text(trust, text)
        !! Certificates in PEM form (RFC 7468). Those that cannot be read are left out.
        type(trust_t), intent(inout) :: trust
        character(len=*), intent(in) :: text
        character(len=*), parameter :: BEGIN = '-----BEGIN CERTIFICATE-----', ENDING = '-----END CERTIFICATE-----'
        character(len=:), allocatable :: bytes
        integer :: at, first, last
        logical :: is_valid
        at = 1
        do
            first = index(text(at:), BEGIN)
            if (first == 0) exit
            first = at + first - 1 + len(BEGIN)
            last = index(text(first:), ENDING)
            if (last == 0) exit
            at = first + last - 1
            call base64_decode(text(first:at - 1), bytes, is_valid)
            if (is_valid) call trust_add_certificate(trust, bytes, is_valid)
        end do
    end subroutine trust_add_text

    subroutine add_row(trust, text)                             ! certificates in DER, one after the other
        type(trust_t), intent(inout) :: trust
        character(len=*), intent(in) :: text
        integer :: at, n
        logical :: is_valid
        at = 1
        do while (at + 3 <= len(text))
            n = 4 + 256*iachar(text(at + 2:at + 2)) + iachar(text(at + 3:at + 3))       ! all have between 256 and 65535 bytes
            if (text(at:at + 1) /= char(48)//char(130) .or. at + n - 1 > len(text)) return
            call trust_add_certificate(trust, text(at:at + n - 1), is_valid)
            at = at + n
        end do
    end subroutine add_row

    subroutine trust_add_certificate(trust, bytes, is_valid)    ! in DER
        type(trust_t), intent(inout) :: trust
        character(len=*), intent(in) :: bytes
        logical, intent(out) :: is_valid
        type(certificate_t), allocatable :: grown(:)
        type(certificate_t) :: certificate
        call certificate_read(bytes, certificate, is_valid)
        if (.not. is_valid) return
        if (.not. allocated(trust%certificates)) allocate (trust%certificates(16))
        if (trust%n == size(trust%certificates)) then
            allocate (grown(2*trust%n))
            grown(1:trust%n) = trust%certificates
            call move_alloc(grown, trust%certificates)
        end if
        trust%n = trust%n + 1
        trust%certificates(trust%n) = certificate
    end subroutine trust_add_certificate

    ! ------ Chain

    subroutine chain_check(trust, chain, host, time, problem)
        !! `chain` begins with the certificate of the host. The others may have any order, and needless ones do no harm.
        !! `time` is in seconds since 1970.
        type(trust_t), intent(in) :: trust
        type(certificate_t), intent(in) :: chain(:)
        character(len=*), intent(in) :: host
        integer(int64), intent(in) :: time
        integer, intent(out) :: problem
        character(len=:), allocatable :: usual
        type(search_t) :: search
        logical :: is_found, is_valid
        integer :: i
        problem = CHAIN_DAMAGED
        if (size(chain) < 1 .or. size(chain) > MOST_CERTIFICATES) return
        call host_usual(host, usual, is_valid)
        problem = CHAIN_WRONG_HOST
        if (.not. is_valid) return
        if (.not. host_matches(chain(1), usual)) return
        problem = time_problem(chain(1), time)
        if (problem /= CHAIN_GOOD) return
        problem = CHAIN_NOT_ALLOWED
        if (.not. chain(1)%for_servers .or. iand(chain(1)%usage, MAY_SIGN) == 0) return
        problem = CHAIN_GOOD
        do i = 1, trust%n                                       ! the certificate itself may be trusted
            if (trust%certificates(i)%text == chain(1)%text) return
        end do
        search%time = time
        search%way(1) = 1
        call climb(trust, chain, usual, 1, search, is_found)
        problem = search%problem
        if (is_found) problem = CHAIN_GOOD
    end subroutine chain_check

    recursive subroutine climb(trust, chain, host, depth, search, is_found)
        !! Looks for the issuer of the certificate at the end of the way, first among the trusted ones.
        type(trust_t), intent(in) :: trust
        type(certificate_t), intent(in) :: chain(:)
        character(len=*), intent(in) :: host
        integer, intent(in) :: depth                            ! at most as many as there are certificates
        type(search_t), intent(inout) :: search
        logical, intent(out) :: is_found
        integer :: i
        is_found = .false.
        do i = 1, trust%n
            call check_issuer(trust%certificates(i), .true., chain, host, depth, search, is_found)
            if (is_found) return
        end do
        if (depth == size(chain)) return
        do i = 2, size(chain)
            if (any(search%way(1:depth) == i)) cycle
            call check_issuer(chain(i), .false., chain, host, depth, search, is_found)
            if (.not. is_found) cycle
            search%way(depth + 1) = i
            call climb(trust, chain, host, depth + 1, search, is_found)
            if (is_found .or. search%checks >= MOST_CHECKS) return
        end do
    end subroutine climb

    subroutine check_issuer(issuer, is_trusted, chain, host, depth, search, is_right)
        !! Whether it issued the last certificate of the way and may stand above all of them.
        type(certificate_t), intent(in) :: issuer, chain(:)
        logical, intent(in) :: is_trusted
        character(len=*), intent(in) :: host
        integer, intent(in) :: depth
        type(search_t), intent(inout) :: search
        logical, intent(out) :: is_right
        integer :: i, between, problem
        is_right = .false.
        associate (below => chain(search%way(depth)))
            if (certificate_part(issuer, issuer%subject) /= certificate_part(below, below%issuer)) return
            search%checks = search%checks + 1
            if (search%checks > MOST_CHECKS) search%problem = CHAIN_TOO_LONG
            if (search%checks > MOST_CHECKS) return
            if (.not. signature_is_valid(issuer%key, below%method, certificate_part(below, below%signed), &
                certificate_part(below, below%signature))) return
        end associate
        problem = time_problem(issuer, search%time)
        if (problem == CHAIN_GOOD) then
            between = 0                                         ! authorities below, without those that only renew a key
            do i = 2, depth
                if (.not. is_own(chain(search%way(i)))) between = between + 1
            end do
            if (.not. may_issue(issuer, is_trusted, between)) problem = CHAIN_NOT_ALLOWED
            do i = 1, depth
                if (i > 1 .and. is_own(chain(search%way(i)))) cycle
                if (.not. limits_allow(issuer, chain(search%way(i)), host)) problem = CHAIN_NOT_ALLOWED
            end do
        end if
        is_right = problem == CHAIN_GOOD
        if (.not. is_right) search%problem = problem
    end subroutine check_issuer

    pure logical function is_own(certificate)                   ! issuer and subject are the same
        type(certificate_t), intent(in) :: certificate
        is_own = certificate_part(certificate, certificate%issuer) == certificate_part(certificate, certificate%subject)
    end function is_own

    pure logical function may_issue(issuer, is_trusted, between)
        type(certificate_t), intent(in) :: issuer
        logical, intent(in) :: is_trusted
        integer, intent(in) :: between
        may_issue = issuer%is_authority .and. iand(issuer%usage, MAY_SIGN_CERTIFICATES) /= 0 .and. issuer%for_servers
        if (is_trusted .and. issuer%version < 3) may_issue = .true.             ! old ones cannot say it
        if (issuer%longest_path >= 0 .and. between > issuer%longest_path) may_issue = .false.
    end function may_issue

    pure integer function time_problem(certificate, time) result(problem)
        type(certificate_t), intent(in) :: certificate
        integer(int64), intent(in) :: time
        problem = CHAIN_GOOD
        if (time < certificate%from) problem = CHAIN_NOT_YET
        if (time > certificate%until) problem = CHAIN_EXPIRED
    end function time_problem

    pure function chain_message(problem) result(text)
        integer, intent(in) :: problem
        character(len=60) :: text
        character(len=60), parameter :: TEXTS(0:7) = [character(len=60) :: 'the certificate is good', &
            'a certificate is damaged or there are too many of them', 'the certificate is for another host', &
            'a certificate is not valid yet', 'a certificate has expired', 'no trusted authority has issued the certificate', &
            'a certificate is used against its limits', 'the way to a trusted authority is too long']
        text = 'unknown problem'
        if (problem >= 0 .and. problem <= 7) text = TEXTS(problem)
    end function chain_message

end module fortcrypt_trust
