module fortcrypt_tls
    !! Client for TLS 1.3 (RFC 8446) and 1.2 (RFC 5246), without a connection of its own: bytes that come from the server go
    !! in, and bytes that have to be sent come out. So it works with any way to wait for connections.
    !!
    !!     call tls_start(tls, host, status, 'http/1.1')
    !!     do: send what tls_output gives, call tls_receive with what arrives, until tls%state is no longer TLS_HANDSHAKE
    !!     then tls_write and tls_output for each request, tls_receive and tls_read for the answer
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: u16, u24, wipe
    use fortcrypt_names, only: host_usual
    use fortcrypt_tls_12, only: handle_12, change_12
    use fortcrypt_tls_13, only: start_keys_13, handle_13, renew_writing
    use fortcrypt_tls_hello, only: send_hello, read_hello, X25519_GROUP
    use fortcrypt_tls_records
    use fortcrypt_tls_state
    use fortcrypt_trust, only: trust_t
    use fortstd_status, only: status_t, status_fail, STD_ERR_ARGUMENT
    use fortstd_system, only: random_bytes, time_now
    implicit none
    private

    public :: tls_t, tls_start, tls_receive, tls_output, tls_write, tls_read, tls_finish, tls_ended
    public :: TLS_NEW, TLS_HANDSHAKE, TLS_READY, TLS_CLOSED, TLS_FAILED

    integer, parameter :: LONGEST_MESSAGE = 262144, MOST_IDLE = 64, MOST_FOR_HANDSHAKE = 2000
    integer(int64), parameter :: MOST_RECORDS = 8388608     ! with one key for AES-GCM (RFC 8446, 5.5)

contains

    subroutine tls_start(tls, host, status, protocols, time)
        !! `host` is the name or address that the certificate has to contain. `protocols` are offered for what follows, with
        !! commas between them, the best one first. `time` in seconds since 1970 is that of the system unless it is given.
        type(tls_t), intent(out) :: tls
        character(len=*), intent(in) :: host
        type(status_t), intent(out) :: status
        character(len=*), intent(in), optional :: protocols
        integer(int64), intent(in), optional :: time
        character(len=144) :: text
        logical :: is_valid
        tls%state = TLS_FAILED
        call host_usual(host, tls%host, is_valid)
        if (.not. is_valid) status = status_fail(STD_ERR_ARGUMENT, 'tls: not a host: '//host)
        tls%protocols = ''
        if (present(protocols)) tls%protocols = protocols
        if (len(tls%protocols) > 200 .or. index(','//tls%protocols//',', ',,') > 0 .and. len(tls%protocols) > 0) &
            status = status_fail(STD_ERR_ARGUMENT, 'tls: not a list of protocols')
        if (status%ok()) call random_bytes(text, 144_int64, status)
        if (.not. status%ok()) return
        tls%random = text(1:32)
        tls%session = text(33:64)
        tls%secret = text(65:96)
        tls%curve_secret = text(97:144)
        call wipe(text)
        tls%time = time_now()/1000000000
        if (present(time)) tls%time = time
        tls%protocol = ''
        tls%message = ''
        tls%hello = ''
        tls%group = X25519_GROUP
        tls%state = TLS_HANDSHAKE
        call send_hello(tls, '')
    end subroutine tls_start

    subroutine tls_output(tls, bytes)                       ! what has to be sent now, may be empty
        type(tls_t), intent(inout) :: tls
        character(len=:), allocatable, intent(out) :: bytes
        call buffer_take(tls%output, bytes)
    end subroutine tls_output

    subroutine tls_read(tls, text)                          ! what the server has said so far, may be empty
        type(tls_t), intent(inout) :: tls
        character(len=:), allocatable, intent(out) :: text
        call buffer_take(tls%plain, text)
    end subroutine tls_read

    subroutine tls_write(tls, text)                         ! ignored unless the state is TLS_READY
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: text
        integer :: at
        do at = 1, len(text), LONGEST_RECORD
            if (tls%state /= TLS_READY) return
            if (tls%writing%number >= MOST_RECORDS) then
                if (tls%version == 13) then
                    call renew_writing(tls)
                else
                    call tls_fail(tls, INTERNAL_ERROR, 'too much was sent with one key')
                    return
                end if
            end if
            call cipher_seal(tls%writing, RECORD_DATA, text(at:min(at + LONGEST_RECORD - 1, len(text))), tls%output)
        end do
    end subroutine tls_write

    subroutine tls_finish(tls)
        !! Tells the server that nothing more will be sent, once there are keys to say it with. What it still sends is lost.
        type(tls_t), intent(inout) :: tls
        if (tls%state /= TLS_READY .and. tls%state /= TLS_CLOSED .and. tls%state /= TLS_HANDSHAKE) return
        if (tls%writing%version > 0) call cipher_seal(tls%writing, RECORD_ALERT, char(1)//char(CLOSE_NOTIFY), tls%output)
        tls%state = TLS_CLOSED
        call forget_all(tls)
    end subroutine tls_finish

    subroutine tls_ended(tls)
        !! The connection ended. If the server has not announced it, something may have been cut off, and the state becomes
        !! TLS_FAILED. What has arrived can still be read.
        type(tls_t), intent(inout) :: tls
        if (tls%state == TLS_CLOSED) return
        if (tls%state == TLS_FAILED) return
        tls%state = TLS_FAILED
        tls%message = 'the connection ended without notice'
        call forget_all(tls)
    end subroutine tls_ended

    ! ------ Records

    subroutine tls_receive(tls, bytes, trust)
        !! Takes any number of bytes. The state shows what came of it.
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: bytes
        type(trust_t), intent(in) :: trust
        character(len=5) :: header
        integer :: n
        if (tls%state /= TLS_HANDSHAKE .and. tls%state /= TLS_READY) return
        call buffer_add(tls%input, bytes)
        do while (tls%input%last - tls%input%first + 1 >= 5)
            header = tls%input%text(tls%input%first:tls%input%first + 4)
            n = u16(header, 4)
            if (iachar(header(2:2)) /= 3 .or. iachar(header(1:1)) < RECORD_CHANGE .or. iachar(header(1:1)) > RECORD_DATA) then
                call tls_fail(tls, DECODE_ERROR, 'the server does not speak TLS')
            else if (n > LONGEST_RECORD + 256) then
                call tls_fail(tls, RECORD_OVERFLOW, 'the server sent a record that is too long')
            end if
            if (tls%state == TLS_FAILED .or. tls%input%last - tls%input%first + 1 < 5 + n) return
            call read_record(tls, header, tls%input%first + 5, n, trust)
            call buffer_skip(tls%input, 5 + n)
            if (tls%state /= TLS_HANDSHAKE .and. tls%state /= TLS_READY) return
        end do
    end subroutine tls_receive

    subroutine read_record(tls, header, at, n, trust)
        type(tls_t), intent(inout) :: tls
        character(len=5), intent(in) :: header
        integer, intent(in) :: at, n
        type(trust_t), intent(in) :: trust
        integer :: kind, first, last
        logical :: is_valid
        integer :: before
        before = tls%state
        tls%idle = tls%idle + 1
        if (tls%idle > merge(MOST_IDLE, MOST_FOR_HANDSHAKE, before == TLS_READY)) then
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server sends records without data')
            return
        end if
        if (header(1:1) == char(RECORD_CHANGE)) then
            call read_change(tls, tls%input%text(at:at + n - 1))
            return
        end if
        if (tls%reading%version == 13 .and. header(1:1) /= char(RECORD_DATA)) then
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server sent something open after it began to encrypt')
            return
        end if
        call cipher_open(tls%reading, header, tls%input%text(at:at + n - 1), kind, first, last, is_valid)
        if (.not. is_valid) then
            call tls_fail(tls, BAD_RECORD, 'a record was changed on the way')
        else if (last - first + 1 > LONGEST_RECORD) then
            call tls_fail(tls, RECORD_OVERFLOW, 'the server sent a record that is too long')
        else
            call use_record(tls, kind, tls%input%text(at + first - 1:at + last - 1), trust)
            if (tls%state /= before) tls%idle = 0
        end if
    end subroutine read_record

    subroutine use_record(tls, kind, text, trust)
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: kind
        character(len=*), intent(in) :: text
        type(trust_t), intent(in) :: trust
        if (kind /= RECORD_HANDSHAKE .and. tls%messages%last >= tls%messages%first) then
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server interrupted a message')
        else if (kind == RECORD_DATA .and. tls%state == TLS_READY) then
            if (len(text) > 0) tls%idle = 0
            call buffer_add(tls%plain, text)
        else if (kind == RECORD_ALERT .and. len(text) == 2) then
            call read_alert(tls, iachar(text(1:1)), iachar(text(2:2)))
        else if (kind == RECORD_HANDSHAKE .and. len(text) > 0) then
            call buffer_add(tls%messages, text)
            call read_messages(tls, trust)
        else
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server sent a record at the wrong time')
        end if
    end subroutine use_record

    subroutine read_change(tls, text)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: text
        logical :: is_possible
        is_possible = text == char(1) .and. len(text) == 1 .and. tls%messages%last < tls%messages%first .and. &
            tls%state == TLS_HANDSHAKE
        if (is_possible .and. tls%version == 12) then
            call change_12(tls)
        else if (.not. is_possible .or. tls%changes == 2 .or. (tls%version == 0 .and. .not. tls%has_retried)) then
            call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server changed the keys at the wrong time')
        else
            tls%changes = tls%changes + 1                   ! means nothing in 1.3
        end if
    end subroutine read_change

    subroutine read_alert(tls, level, alert)
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: level, alert
        character(len=20) :: number
        if (alert == CLOSE_NOTIFY .and. tls%state == TLS_READY) then
            tls%state = TLS_CLOSED
            call cipher_wipe(tls%reading)
        else if (alert == USER_CANCELED .or. (tls%version == 12 .and. level == 1 .and. alert /= CLOSE_NOTIFY)) then
            return                                          ! only a warning
        else
            write (number, '(i0)') alert
            tls%state = TLS_FAILED
            tls%message = 'the server ended the connection with alert '//trim(number)
            call forget_all(tls)
        end if
    end subroutine read_alert

    ! ------ Messages, which may be spread over records or share one

    subroutine read_messages(tls, trust)
        type(tls_t), intent(inout) :: tls
        type(trust_t), intent(in) :: trust
        character(len=:), allocatable :: whole
        integer :: n, before
        do while (tls%messages%last - tls%messages%first + 1 >= 4)
            n = 4 + u24(tls%messages%text, tls%messages%first + 1)
            if (n > LONGEST_MESSAGE) then
                call tls_fail(tls, DECODE_ERROR, 'the server sent a message that is too long')
                return
            end if
            if (tls%messages%last - tls%messages%first + 1 < n) return
            whole = tls%messages%text(tls%messages%first:tls%messages%first + n - 1)
            call buffer_skip(tls%messages, n)
            before = tls%awaits
            call read_message(tls, iachar(whole(1:1)), whole, trust)
            if (tls%state /= TLS_HANDSHAKE .and. tls%state /= TLS_READY) return
            if (tls%version == 13 .and. tls%messages%last >= tls%messages%first .and. (before == HELLO &
                .or. before == FINISHED .or. whole(1:1) == char(M_KEY_UPDATE))) then
                call tls_fail(tls, UNEXPECTED_MESSAGE, 'a message goes on behind a change of keys')
                return
            end if
        end do
    end subroutine read_messages

    subroutine read_message(tls, kind, whole, trust)
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: kind
        character(len=*), intent(in) :: whole
        type(trust_t), intent(in) :: trust
        if (tls%awaits == HELLO) then
            if (kind /= M_SERVER_HELLO) then
                call tls_fail(tls, UNEXPECTED_MESSAGE, 'the server does not begin with its hello')
                return
            end if
            call read_hello(tls, whole(5:), whole)
            if (tls%state == TLS_FAILED .or. tls%version == 0) return   ! or another hello was sent
            tls%awaits = CERTIFICATE
            if (tls%version == 13) call start_keys_13(tls)
        else if (tls%version == 13) then
            call handle_13(tls, kind, whole(5:), whole, trust)
        else
            call handle_12(tls, kind, whole(5:), whole, trust)
        end if
    end subroutine read_message

end module fortcrypt_tls
