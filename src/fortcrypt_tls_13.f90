module fortcrypt_tls_13
    !! Handshake of TLS 1.3 after the server hello, and what may follow it (RFC 8446).
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: be, same, wipe
    use fortcrypt_hmac, only: hkdf_extract, hkdf_expand, hmac
    use fortcrypt_sha2, only: sha2_hash, LONGEST_HASH
    use fortcrypt_tls_hello, only: common_secret, read_protocol
    use fortcrypt_tls_proof, only: read_certificates, read_signature
    use fortcrypt_tls_records, only: cipher_t, cipher_start, cipher_seal, RECORD_CHANGE
    use fortcrypt_tls_state
    use fortcrypt_trust, only: trust_t
    implicit none
    private

    public :: start_keys_13, handle_13, renew_writing, expand_label

contains

    ! ------ Keys (7.1)

    subroutine expand_label(bits, secret, label, context, output)
        integer, intent(in) :: bits
        character(len=*), intent(in) :: secret, label, context
        character(len=*), intent(out) :: output
        call hkdf_expand(bits, secret, be(int(len(output), int64), 2)//char(6 + len(label))//'tls13 '//label &
            //char(len(context))//context, output)
    end subroutine expand_label

    subroutine next_stage(tls, input)               ! of tls%master
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: input
        character(len=tls%bits/8) :: empty, salt
        call sha2_hash(tls%bits, '', empty)
        call expand_label(tls%bits, tls%master(1:tls%bits/8), 'derived', empty, salt)
        call hkdf_extract(tls%bits, salt, input, tls%master)
        call wipe(salt)
    end subroutine next_stage

    subroutine take_secrets(tls, client, server)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: client, server
        integer :: n
        n = tls%bits/8
        call expand_label(tls%bits, tls%master(1:n), client, transcript_hash(tls), tls%client_secret(1:n))
        call expand_label(tls%bits, tls%master(1:n), server, transcript_hash(tls), tls%server_secret(1:n))
    end subroutine take_secrets

    subroutine start_cipher(bits, key_bytes, is_gcm, secret, cipher)
        integer, intent(in) :: bits, key_bytes
        logical, intent(in) :: is_gcm
        character(len=*), intent(in) :: secret
        type(cipher_t), intent(out) :: cipher
        character(len=key_bytes) :: key
        character(len=12) :: iv
        call expand_label(bits, secret(1:bits/8), 'key', '', key)
        call expand_label(bits, secret(1:bits/8), 'iv', '', iv)
        call cipher_start(cipher, 13, is_gcm, key, iv)
        call wipe(key)
    end subroutine start_cipher

    subroutine start_reading(tls)
        type(tls_t), intent(inout) :: tls
        call start_cipher(tls%bits, tls%key_bytes, tls%is_gcm, tls%server_secret, tls%reading)
    end subroutine start_reading

    subroutine start_writing(tls)
        type(tls_t), intent(inout) :: tls
        call start_cipher(tls%bits, tls%key_bytes, tls%is_gcm, tls%client_secret, tls%writing)
    end subroutine start_writing

    subroutine start_keys_13(tls)                   ! after the server hello
        type(tls_t), intent(inout) :: tls
        character(len=:), allocatable :: shared
        character(len=LONGEST_HASH) :: zeros
        logical :: is_valid
        call common_secret(tls, tls%share, shared, is_valid)
        if (.not. is_valid) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the open value of the server is not valid')
            return
        end if
        zeros = repeat(achar(0), len(zeros))
        call hkdf_extract(tls%bits, '', zeros(1:tls%bits/8), tls%master)
        call next_stage(tls, shared)
        call wipe(shared)
        call take_secrets(tls, 'c hs traffic', 's hs traffic')
        call start_reading(tls)
        call send_change(tls)
        call start_writing(tls)
        tls%awaits = EXTENSIONS
    end subroutine start_keys_13

    subroutine send_change(tls)                     ! means nothing in 1.3, but old boxes on the way expect it
        type(tls_t), intent(inout) :: tls
        if (.not. tls%has_sent_change) call cipher_seal(tls%writing, RECORD_CHANGE, char(1), tls%output)
        tls%has_sent_change = .true.
    end subroutine send_change

    function finished_tag(tls, secret) result(tag)
        type(tls_t), intent(in) :: tls
        character(len=*), intent(in) :: secret
        character(len=tls%bits/8) :: tag, key
        call expand_label(tls%bits, secret(1:tls%bits/8), 'finished', '', key)
        call hmac(tls%bits, key, transcript_hash(tls), tag)
        call wipe(key)
    end function finished_tag

    ! ------ Messages

    subroutine handle_13(tls, kind, body, whole, trust)
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: kind
        character(len=*), intent(in) :: body, whole
        type(trust_t), intent(in) :: trust
        if (tls%awaits == EXTENSIONS .and. kind == M_EXTENSIONS) then
            call read_encrypted_extensions(tls, body)
            tls%awaits = CERTIFICATE
        else if (tls%awaits == CERTIFICATE .and. kind == M_CERTIFICATE_REQUEST .and. .not. tls%wants_certificate) then
            call read_request(tls, body)
        else if (tls%awaits == CERTIFICATE .and. kind == M_CERTIFICATE) then
            call read_certificates(tls, body, trust)
            tls%awaits = CERTIFICATE_VERIFY
        else if (tls%awaits == CERTIFICATE_VERIFY .and. kind == M_CERTIFICATE_VERIFY) then
            call read_proof(tls, body)
            tls%awaits = FINISHED
        else if (tls%awaits == FINISHED .and. kind == M_FINISHED) then
            call read_finished(tls, body, whole)
            return
        else if (tls%awaits == NOTHING .and. kind == M_TICKET) then
            return                                  ! nothing is resumed
        else if (tls%awaits == NOTHING .and. kind == M_KEY_UPDATE) then
            call read_key_update(tls, body)
            return
        else
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server sent a message at the wrong time')
        end if
        if (tls%state /= TLS_FAILED) call add_message(tls, whole)
    end subroutine handle_13

    subroutine read_encrypted_extensions(tls, body)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body
        type(part_t) :: part, list, value
        integer :: kind
        logical :: has_protocol
        part = part_t(1, len(body))
        call take_part(body, part, 2, list)
        has_protocol = .false.
        do while (list%is_valid .and. list%at <= list%last)
            kind = take_number(body, list, 2)
            call take_part(body, list, 2, value)
            if (.not. list%is_valid) exit
            select case (kind)
            case (16)
                if (has_protocol) list%is_valid = .false.
                has_protocol = .true.
                call read_protocol(tls, body, value)
            case (0, 10)                            ! name was used, groups the server would like
                cycle
            case default
                call tls_fail(tls, UNSUPPORTED_EXTENSION, 'the server answers an extension that was not sent')
            end select
            if (tls%state == TLS_FAILED) return
        end do
        if (.not. list%is_valid .or. part%at <= part%last) call tls_fail(tls, DECODE_ERROR, 'the extensions are damaged')
    end subroutine read_encrypted_extensions

    subroutine read_request(tls, body)              ! for a certificate of this side, which has none
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body
        type(part_t) :: part, context, list
        part = part_t(1, len(body))
        call take_part(body, part, 1, context)
        call take_part(body, part, 2, list)
        if (.not. part%is_valid .or. part%at <= part%last .or. context%last >= context%at) then
            call tls_fail(tls, DECODE_ERROR, 'the request for a certificate is damaged')
            return
        end if
        tls%wants_certificate = .true.
    end subroutine read_request

    subroutine read_proof(tls, body)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body
        type(part_t) :: part
        part = part_t(1, len(body))
        call read_signature(tls, body, part, &
            repeat(' ', 64)//'TLS 1.3, server CertificateVerify'//achar(0)//transcript_hash(tls))
    end subroutine read_proof

    subroutine read_finished(tls, body, whole)
        !! From here on data of the caller go with new keys in both directions.
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body, whole
        character(len=LONGEST_HASH) :: zeros, own
        integer :: n
        n = tls%bits/8
        if (.not. same(body, finished_tag(tls, tls%server_secret))) then
            call tls_fail(tls, DECRYPT_ERROR, 'the handshake was changed on the way')
            return
        end if
        call add_message(tls, whole)
        zeros = repeat(achar(0), len(zeros))
        own = tls%client_secret
        call next_stage(tls, zeros(1:n))
        call take_secrets(tls, 'c ap traffic', 's ap traffic')
        if (tls%wants_certificate) call send_message(tls, M_CERTIFICATE, repeat(achar(0), 4))
        call send_message(tls, M_FINISHED, finished_tag(tls, own))
        call start_reading(tls)
        call start_writing(tls)
        call wipe(own)
        call forget_secrets(tls)
        tls%awaits = NOTHING
        tls%state = TLS_READY
    end subroutine read_finished

    ! ------ New keys during the connection (4.6.3)

    subroutine read_key_update(tls, body)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body
        if (body /= achar(0) .and. body /= achar(1) .or. len(body) /= 1) then
            call tls_fail(tls, DECODE_ERROR, 'the message about new keys is damaged')
            return
        end if
        call renew(tls%bits, tls%server_secret)
        call start_reading(tls)
        if (body == achar(1)) call renew_writing(tls)
    end subroutine read_key_update

    subroutine renew_writing(tls)
        type(tls_t), intent(inout) :: tls
        call send_message(tls, M_KEY_UPDATE, achar(0))
        call renew(tls%bits, tls%client_secret)
        call start_writing(tls)
    end subroutine renew_writing

    subroutine renew(bits, secret)
        integer, intent(in) :: bits
        character(len=*), intent(inout) :: secret
        character(len=bits/8) :: next
        call expand_label(bits, secret(1:bits/8), 'traffic upd', '', next)
        secret = next
        call wipe(next)
    end subroutine renew

end module fortcrypt_tls_13
