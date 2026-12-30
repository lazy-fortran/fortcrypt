module fortcrypt_tls_12
    !! Handshake of TLS 1.2 after the server hello (RFC 5246, RFC 8422), only with fresh secrets from a curve and with ciphers
    !! that also protect against changes. A renewed handshake is refused.
    use fortcrypt_bytes, only: same, wipe
    use fortcrypt_hmac, only: prf_expand
    use fortcrypt_signatures, only: KEY_RSA
    use fortcrypt_tls_hello, only: common_secret, own_share, X25519_GROUP, P256_GROUP, P384_GROUP
    use fortcrypt_tls_proof, only: read_certificates, read_signature
    use fortcrypt_tls_records, only: cipher_t, cipher_start, cipher_seal, RECORD_CHANGE
    use fortcrypt_tls_state
    use fortcrypt_trust, only: trust_t
    implicit none
    private

    public :: handle_12, change_12

contains

    subroutine handle_12(tls, kind, body, whole, trust)
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: kind
        character(len=*), intent(in) :: body, whole
        type(trust_t), intent(in) :: trust
        if (kind == M_HELLO_REQUEST .and. len(body) == 0) return        ! may be ignored at any time
        if (tls%awaits == CERTIFICATE .and. kind == M_CERTIFICATE) then
            call read_certificates(tls, body, trust)
            tls%awaits = KEY_EXCHANGE
        else if (tls%awaits == KEY_EXCHANGE .and. kind == M_KEY_EXCHANGE) then
            call read_exchange(tls, body)
            tls%awaits = HELLO_DONE
        else if (tls%awaits == HELLO_DONE .and. kind == M_CERTIFICATE_REQUEST .and. .not. tls%wants_certificate) then
            tls%wants_certificate = .true.
        else if (tls%awaits == HELLO_DONE .and. kind == M_HELLO_DONE .and. len(body) == 0) then
            call add_message(tls, whole)
            call answer(tls)
            tls%awaits = CHANGE
            return
        else if (tls%awaits == FINISHED .and. kind == M_FINISHED) then
            call read_finished(tls, body)
        else
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server sent a message at the wrong time')
        end if
        if (tls%state /= TLS_FAILED) call add_message(tls, whole)
    end subroutine handle_12

    subroutine read_exchange(tls, body)
        !! The curve and the open value of the server, signed together with the random bytes of both sides.
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body
        type(part_t) :: part, share
        integer :: kind, group
        logical :: needs_rsa
        part = part_t(1, len(body))
        kind = take_number(body, part, 1)
        group = take_number(body, part, 2)
        call take_part(body, part, 1, share)
        needs_rsa = tls%suite == 52392 .or. tls%suite == 49199 .or. tls%suite == 49200
        if (.not. part%is_valid) then
            call tls_fail(tls, DECODE_ERROR, 'the open value of the server is damaged')
        else if (kind /= 3 .or. (group /= X25519_GROUP .and. group /= P256_GROUP .and. group /= P384_GROUP)) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the server chose a curve that was not offered')
        else if ((tls%chain(1)%key%kind == KEY_RSA) .neqv. needs_rsa) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the key of the certificate does not fit the chosen cipher')
        end if
        if (tls%state == TLS_FAILED) return
        call read_signature(tls, body, part, tls%random//tls%server_random//body(1:share%last))
        if (tls%state == TLS_FAILED) return
        tls%group = group
        tls%share = body(share%at:share%last)
    end subroutine read_exchange

    subroutine answer(tls)
        !! Own open value, then everything encrypted.
        type(tls_t), intent(inout) :: tls
        character(len=:), allocatable :: shared, share, seed
        logical :: is_valid
        type(cipher_t) :: writing
        if (tls%wants_certificate) call send_message(tls, M_CERTIFICATE, repeat(achar(0), 3))
        call own_share(tls, share)
        call common_secret(tls, tls%share, shared, is_valid)
        if (.not. is_valid) then
            call tls_fail(tls, ILLEGAL_PARAMETER, 'the open value of the server is not valid')
            return
        end if
        call send_message(tls, M_CLIENT_KEY, char(len(share))//share)
        if (tls%is_extended) then                   ! RFC 7627
            seed = 'extended master secret'//transcript_hash(tls)
        else
            seed = 'master secret'//tls%random//tls%server_random
        end if
        call prf_expand(tls%bits, shared, seed, tls%master(1:48))
        call wipe(shared)
        call make_ciphers(tls, writing)
        call cipher_seal(tls%writing, RECORD_CHANGE, char(1), tls%output)
        tls%writing = writing
        call send_message(tls, M_FINISHED, finished_tag(tls, 'client finished'))
    end subroutine answer

    subroutine make_ciphers(tls, writing)
        !! The cipher for reading waits in `later` until the server announces its use.
        type(tls_t), intent(inout) :: tls
        type(cipher_t), intent(out) :: writing
        character(len=2*tls%key_bytes + 24) :: block
        integer :: k, v
        k = tls%key_bytes
        v = merge(4, 12, tls%is_gcm)
        call prf_expand(tls%bits, tls%master(1:48), 'key expansion'//tls%server_random//tls%random, block)
        call cipher_start(writing, 12, tls%is_gcm, block(1:k), block(2*k + 1:2*k + v))
        call cipher_start(tls%later, 12, tls%is_gcm, block(k + 1:2*k), block(2*k + v + 1:2*k + 2*v))
        call wipe(block)
    end subroutine make_ciphers

    subroutine change_12(tls)                       ! the server encrypts from now on
        type(tls_t), intent(inout) :: tls
        if (tls%awaits /= CHANGE) then
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server changed the keys at the wrong time')
            return
        end if
        tls%reading = tls%later
        tls%awaits = FINISHED
    end subroutine change_12

    function finished_tag(tls, label) result(tag)
        type(tls_t), intent(in) :: tls
        character(len=*), intent(in) :: label
        character(len=12) :: tag
        call prf_expand(tls%bits, tls%master(1:48), label//transcript_hash(tls), tag)
    end function finished_tag

    subroutine read_finished(tls, body)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: body
        if (.not. same(body, finished_tag(tls, 'server finished'))) then
            call tls_fail(tls, DECRYPT_ERROR, 'the handshake was changed on the way')
            return
        end if
        call forget_secrets(tls)
        tls%awaits = NOTHING
        tls%state = TLS_READY
    end subroutine read_finished

end module fortcrypt_tls_12
