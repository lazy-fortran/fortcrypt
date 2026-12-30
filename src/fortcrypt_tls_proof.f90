module fortcrypt_tls_proof
    !! The server proves who it is: its certificates and a signature, in both versions of TLS.
    use fortcrypt_signatures, only: method_t, signature_is_valid, SIGNED_UNKNOWN, SIGNED_RSA
    use fortcrypt_tls_hello, only: scheme_method
    use fortcrypt_tls_state
    use fortcrypt_trust, only: trust_t, chain_check, chain_message, MOST_CERTIFICATES, CHAIN_GOOD, CHAIN_DAMAGED, &
        CHAIN_NOT_YET, CHAIN_EXPIRED, CHAIN_UNKNOWN
    use fortcrypt_x509, only: certificate_read
    implicit none
    private

    public :: read_certificates, read_signature

contains

    subroutine read_certificates(tls, body, trust)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body
        type(trust_t), intent(in) :: trust
        type(part_t) :: part, list, item, more, spans(MOST_CERTIFICATES)
        integer :: i, n, problem, alert
        logical :: is_valid
        part = part_t(1, len(body))
        if (tls%version == 13) then
            if (take_number(body, part, 1) /= 0) part%is_valid = .false.        ! only for certificates of clients
        end if
        call take_part(body, part, 3, list)
        n = 0
        do while (list%is_valid .and. list%at <= list%last)
            call take_part(body, list, 3, item)
            if (tls%version == 13) call take_part(body, list, 2, more)          ! nothing in there was asked for
            if (n == MOST_CERTIFICATES .or. item%last < item%at) list%is_valid = .false.
            if (.not. list%is_valid) exit
            n = n + 1
            spans(n) = item
        end do
        if (.not. (part%is_valid .and. list%is_valid) .or. part%at <= part%last .or. n == 0) then
            call tls_fail(tls, DECODE_ERROR, 'the list of certificates is damaged, empty or too long')
            return
        end if
        if (allocated(tls%chain)) deallocate (tls%chain)
        allocate (tls%chain(n))
        do i = 1, n
            call certificate_read(body(spans(i)%at:spans(i)%last), tls%chain(i), is_valid)
            if (is_valid) cycle
            call tls_fail(tls, BAD_CERTIFICATE, 'a certificate of the server cannot be read')
            return
        end do
        call chain_check(trust, tls%chain, tls%host, tls%time, problem)
        if (problem == CHAIN_GOOD) return
        select case (problem)
        case (CHAIN_DAMAGED)
            alert = BAD_CERTIFICATE
        case (CHAIN_NOT_YET, CHAIN_EXPIRED)
            alert = CERTIFICATE_EXPIRED
        case (CHAIN_UNKNOWN)
            alert = UNKNOWN_CA
        case default
            alert = CERTIFICATE_UNKNOWN
        end select
        call tls_fail(tls, alert, trim(chain_message(problem)))
    end subroutine read_certificates

    subroutine read_signature(tls, text, part, signed)
        !! The rest of a message: how it is signed and the signature. The key is that of the first certificate.
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: text, signed
        type(part_t), intent(inout) :: part
        type(part_t) :: signature
        type(method_t) :: method
        method = scheme_method(take_number(text, part, 2))
        call take_part(text, part, 2, signature)
        if (.not. part%is_valid .or. part%at <= part%last) then
            call tls_fail(tls, DECODE_ERROR, 'the signature of the server is damaged')
        else if (method%kind == SIGNED_UNKNOWN .or. (tls%version == 13 .and. method%kind == SIGNED_RSA)) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the server signs in a way that was not offered')
        else if (.not. signature_is_valid(tls%chain(1)%key, method, signed, text(signature%at:signature%last))) then
            call tls_fail(tls, DECRYPT_ERROR, 'the signature of the server is wrong')
        end if
    end subroutine read_signature

end module fortcrypt_tls_proof
