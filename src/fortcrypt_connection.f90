module fortcrypt_connection
    !! A connection of fortstd with TLS on it, for programs that wait for one connection at a time. Every limit is in
    !! nanoseconds and holds for the whole call, except for the search for the name of the host.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_tls
    use fortcrypt_trust, only: trust_t
    use fortstd_network, only: connection_t, network_connect, network_send, network_receive, network_close
    use fortstd_status, only: status_t, status_fail, STD_ERR_ARGUMENT, STD_ERR_DENIED
    use fortstd_system, only: time_steady
    implicit none
    private

    public :: secure_connect, secure_start, secure_send, secure_receive, secure_close

    integer(int64), parameter :: USUAL_LIMIT = 30000000000_int64

    type, public :: secure_t
        type(tls_t) :: tls
        type(connection_t) :: connection
    end type secure_t

contains

    subroutine secure_connect(secure, host, port, trust, status, protocols, limit)
        !! Returns once the server has proved that it is `host`.
        type(secure_t), intent(out) :: secure
        character(len=*), intent(in) :: host
        integer, intent(in) :: port
        type(trust_t), intent(in) :: trust
        type(status_t), intent(out) :: status
        character(len=*), intent(in), optional :: protocols
        integer(int64), intent(in), optional :: limit
        type(connection_t) :: connection
        integer(int64) :: deadline
        deadline = deadline_of(limit)
        call network_connect(connection, host, port, status, rest(deadline))
        if (status%ok()) call secure_start(secure, connection, host, trust, status, protocols, rest(deadline))
    end subroutine secure_connect

    subroutine secure_start(secure, connection, host, trust, status, protocols, limit)
        !! On an open connection, which now belongs to `secure` and is closed if TLS fails.
        type(secure_t), intent(out) :: secure
        type(connection_t), intent(in) :: connection
        character(len=*), intent(in) :: host
        type(trust_t), intent(in) :: trust
        type(status_t), intent(out) :: status
        character(len=*), intent(in), optional :: protocols
        integer(int64), intent(in), optional :: limit
        type(status_t) :: ignored
        integer(int64) :: deadline
        deadline = deadline_of(limit)
        secure%connection = connection
        call tls_start(secure%tls, host, status, protocols)
        do while (status%ok() .and. secure%tls%state == TLS_HANDSHAKE)
            call step(secure, trust, status, deadline)
        end do
        if (.not. status%ok()) call network_close(secure%connection, ignored)
    end subroutine secure_start

    subroutine step(secure, trust, status, deadline)
        !! Sends what is to be sent and then waits for something from the server.
        type(secure_t), intent(inout) :: secure
        type(trust_t), intent(in) :: trust
        type(status_t), intent(out) :: status
        integer(int64), intent(in) :: deadline
        character(len=:), allocatable :: bytes
        type(status_t) :: ignored
        call flush(secure, status, deadline)
        if (.not. status%ok()) return
        call network_receive(secure%connection, bytes, status, rest(deadline))
        if (.not. status%ok()) return
        if (len(bytes) == 0) then
            call tls_ended(secure%tls)
        else
            call tls_receive(secure%tls, bytes, trust)
        end if
        call flush(secure, ignored, deadline)               ! the last answer, or an alert that nobody may read any more
        if (secure%tls%state == TLS_FAILED) status = status_fail(STD_ERR_DENIED, 'tls: '//secure%tls%message)
    end subroutine step

    subroutine flush(secure, status, deadline)
        type(secure_t), intent(inout) :: secure
        type(status_t), intent(out) :: status
        integer(int64), intent(in) :: deadline
        character(len=:), allocatable :: bytes
        call tls_output(secure%tls, bytes)
        if (len(bytes) > 0) call network_send(secure%connection, bytes, status, rest(deadline))
    end subroutine flush

    subroutine secure_send(secure, text, status, limit)
        type(secure_t), intent(inout) :: secure
        character(len=*), intent(in) :: text
        type(status_t), intent(out) :: status
        integer(int64), intent(in), optional :: limit
        if (secure%tls%state /= TLS_READY) then
            status = status_fail(STD_ERR_ARGUMENT, 'tls: the connection is not open')
            return
        end if
        call tls_write(secure%tls, text)
        call flush(secure, status, deadline_of(limit))
    end subroutine secure_send

    subroutine secure_receive(secure, text, status, limit)
        !! What has arrived, as soon as there is something. An empty text with a good status means that the server has
        !! finished. If the connection ends without this notice, something may be missing, and the status is an error.
        type(secure_t), intent(inout) :: secure
        character(len=:), allocatable, intent(out) :: text
        type(status_t), intent(out) :: status
        integer(int64), intent(in), optional :: limit
        type(trust_t) :: nobody                             ! no certificate comes after the handshake
        integer(int64) :: deadline
        deadline = deadline_of(limit)
        do
            call tls_read(secure%tls, text)
            if (len(text) > 0 .or. secure%tls%state == TLS_CLOSED .or. .not. status%ok()) return
            if (secure%tls%state /= TLS_READY) then
                status = status_fail(STD_ERR_ARGUMENT, 'tls: the connection is not open')
                return
            end if
            call step(secure, nobody, status, deadline)
        end do
    end subroutine secure_receive

    subroutine secure_close(secure, status)
        type(secure_t), intent(inout) :: secure
        type(status_t), intent(out) :: status
        type(status_t) :: ignored
        call tls_finish(secure%tls)
        call flush(secure, ignored, time_steady() + 1000000000_int64)
        call network_close(secure%connection, status)
    end subroutine secure_close

    integer(int64) function deadline_of(limit)
        integer(int64), intent(in), optional :: limit
        deadline_of = time_steady() + USUAL_LIMIT
        if (present(limit)) deadline_of = time_steady() + max(0_int64, min(limit, 2_int64**62))
    end function deadline_of

    integer(int64) function rest(deadline)
        integer(int64), intent(in) :: deadline
        rest = max(0_int64, deadline - time_steady())
    end function rest

end module fortcrypt_connection
