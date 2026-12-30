program test_tls
    !! The client of TLS against the servers of servers.py, which are those of OpenSSL and of Python.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt
    use fortstd_network, only: connection_t, network_connect, network_send, network_receive, network_close
    use fortstd_program, only: job_t, program_t, program_start, program_close
    use fortstd_status, only: status_t, STD_ERR_DENIED
    use fortstd_system, only: file_read_all, folder_remove, time_sleep
    use fortstd_test, only: test_suite_t, test_suite_init, test_assert, test_suite_summary, test_suite_exit
    use helpers, only: make_certificates, part_of
    implicit none

    integer(int64), parameter :: SECOND = 1000000000_int64
    type(test_suite_t) :: suite
    type(status_t) :: status
    type(program_t) :: servers
    type(trust_t) :: root
    character(len=:), allocatable :: folder, cases, ports

    call test_suite_init(suite, 'tls')
    call make_certificates(folder, cases, root)
    call start_servers()
    call kinds()
    call chains()
    call lines()
    call endings()
    call in_pieces('new')
    call in_pieces('old')
    call changed('new')
    call changed('old')
    call program_close(servers, status)
    call folder_remove(folder, status)
    deallocate (folder, cases, ports)
    call test_suite_summary(suite)
    call test_suite_exit(suite)

contains

    subroutine check(condition, name)
        logical, intent(in) :: condition
        character(len=*), intent(in) :: name
        call test_assert(suite, condition, name)
    end subroutine check

    subroutine start_servers()
        type(job_t) :: job
        integer :: tries
        job%program = 'python3'
        call job%arguments%push('-I')
        call job%arguments%push('test/servers.py')
        call job%arguments%push(folder)
        call program_start(servers, job, status)
        do tries = 1, 200
            call time_sleep(SECOND/10)
            call file_read_all(folder//'/ports', ports, status)
            if (status%ok()) exit
        end do
        if (.not. status%ok()) error stop 'servers.py does not start'
        ports = new_line('a')//ports
    end subroutine start_servers

    integer function port_of(name) result(port)     ! 0: this server does not exist
        character(len=*), intent(in) :: name
        integer :: at
        port = 0
        at = index(ports, new_line('a')//name//'=')
        if (at == 0) return
        at = at + len(name) + 2
        read (ports(at:at + index(ports(at:), new_line('a')) - 2), *) port
    end function port_of

    subroutine open_secure(name, secure, status, host, protocols, limit)
        character(len=*), intent(in) :: name
        type(secure_t), intent(out) :: secure
        type(status_t), intent(out) :: status
        character(len=*), intent(in), optional :: host, protocols
        integer(int64), intent(in), optional :: limit
        type(connection_t) :: connection
        character(len=:), allocatable :: asked
        asked = 'site.test'
        if (present(host)) asked = host
        call network_connect(connection, '127.0.0.1', port_of(name), status)
        if (status%ok()) call secure_start(secure, connection, asked, root, status, protocols, limit)
    end subroutine open_secure

    ! ------ What has to work

    function pattern(n) result(text)
        integer, intent(in) :: n
        character(len=n) :: text
        integer :: i
        do i = 0, n - 1
            text(i + 1:i + 1) = char(mod(i*7 + i/256, 256))
        end do
    end function pattern

    subroutine receive_all(secure, text, status)
        type(secure_t), intent(inout) :: secure
        character(len=:), allocatable, intent(out) :: text
        type(status_t), intent(out) :: status
        character(len=:), allocatable :: more
        text = ''
        do
            call secure_receive(secure, more, status)
            if (.not. status%ok() .or. len(more) == 0) return
            text = text//more
        end do
    end subroutine receive_all

    logical function talks(name, version, protocols, protocol)
        !! Large texts in both directions, and the announced end.
        character(len=*), intent(in) :: name
        integer, intent(in) :: version
        character(len=*), intent(in), optional :: protocols, protocol
        integer, parameter :: MANY = 300000
        type(secure_t) :: secure
        type(status_t) :: status
        character(len=:), allocatable :: text
        call open_secure(name, secure, status, protocols=protocols)
        talks = status%ok()
        if (.not. talks) then
            print '(3a)', name, ': ', status%message
            return
        end if
        talks = secure%tls%version == version
        if (present(protocol)) talks = talks .and. secure%tls%protocol == protocol
        call secure_send(secure, 'echo 300000'//new_line('a')//pattern(MANY), status)
        call receive_all(secure, text, status)
        talks = talks .and. status%ok() .and. len(text) == MANY
        if (talks) talks = text == pattern(MANY)
        call secure_close(secure, status)
    end function talks

    subroutine kinds()
        type(secure_t) :: secure
        type(status_t) :: status
        call check(talks('new', 13), 'TLS 1.3')
        call check(talks('old', 12), 'TLS 1.2')
        call check(talks('old-chacha', 12), 'TLS 1.2 with ChaCha20-Poly1305')
        call check(talks('old-aes128', 12), 'TLS 1.2 with AES-128-GCM')
        call check(talks('old-aes256', 12), 'TLS 1.2 with AES-256-GCM')
        call check(talks('old-curve', 12), 'TLS 1.2 with P-384')
        call check(talks('retry-256', 13), 'another hello for P-256')
        call check(talks('retry-384', 13), 'another hello for P-384')
        call check(talks('protocol', 13, 'h2,http/1.1', 'http/1.1'), 'the choice of a protocol')
        call check(talks('old-protocol', 12, 'h2,http/1.1', 'http/1.1'), 'the choice of a protocol in TLS 1.2')
        call check(talks('protocol', 13, 'other', ''), 'no common protocol')
        call check(talks('ask', 13), 'a server that asks for a certificate')
        call check(talks('old-ask', 12), 'a server that asks for a certificate in TLS 1.2')
        call secure_connect(secure, '127.0.0.1', port_of('new'), root, status)
        call check(status%ok(), 'the address of the server as its name')
        call secure_close(secure, status)
        call check(status%ok(), 'the end of a connection')
    end subroutine kinds

    subroutine lines()                              ! the program s_server, one line at a time
        type(secure_t) :: secure
        type(status_t) :: status
        character(len=:), allocatable :: text, more
        character(len=1) :: digit
        integer :: k
        do k = 0, 3
            write (digit, '(i1)') k
            text = 'suite'//digit
            if (k == 3) text = 'stateless'
            call open_secure(text, secure, status)
            call secure_send(secure, 'hello'//new_line('a'), status)
            call secure_receive(secure, more, status)
            call check(status%ok() .and. more == 'olleh'//new_line('a'), 'OpenSSL: '//text)
            call secure_close(secure, status)
        end do
        call open_secure('keys', secure, status)
        text = ''
        do while (status%ok() .and. len(text) < 14)
            call secure_receive(secure, more, status)
            text = text//more
            call secure_send(secure, 'got it'//new_line('a'), status)
        end do
        call check(text == 'one'//new_line('a')//'two'//new_line('a')//'three'//new_line('a'), 'new keys during a connection')
        call secure_close(secure, status)
    end subroutine lines

    ! ------ What has to be refused

    subroutine chains()
        !! All cases of certificates.py for this host, in both versions.
        character(len=:), allocatable :: line, host, trusted, chain
        integer :: first, last, tested
        tested = 0
        first = 1
        do while (first <= len(cases))
            last = first + index(cases(first:), new_line('a')) - 2
            line = cases(first:last)
            first = last + 2
            call part_of(line, 2, host)
            call part_of(line, 3, chain)
            call part_of(line, 4, trusted)
            if (host /= 'site.test' .or. trusted /= 'root.pem') cycle
            if (port_of(chain) > 0) call run_case(line, chain, 13)
            if (port_of('old-'//chain) > 0) call run_case(line, 'old-'//chain, 12)
            tested = tested + 1
        end do
        call check(tested > 30, 'enough chains')
    end subroutine chains

    subroutine run_case(line, server, version)
        character(len=*), intent(in) :: line, server
        integer, intent(in) :: version
        type(secure_t) :: secure
        type(status_t) :: status
        character(len=:), allocatable :: outcome, title
        call part_of(line, 1, outcome)
        call part_of(line, 5, title)
        if (outcome == 'good') then
            call check(talks(server, version), title//', '//server)
            return
        end if
        call open_secure(server, secure, status)
        call check(status%code == STD_ERR_DENIED, 'refused: '//title//', '//server)
        select case (outcome)
        case ('expired')
            call check(secure%tls%message == chain_message(CHAIN_EXPIRED), title//' is the reason')
        case ('not_yet')
            call check(secure%tls%message == chain_message(CHAIN_NOT_YET), title//' is the reason')
        case ('unknown')
            call check(secure%tls%message == chain_message(CHAIN_UNKNOWN), title//' is the reason')
        case ('wrong_host')
            call check(secure%tls%message == chain_message(CHAIN_WRONG_HOST), title//' is the reason')
        end select
    end subroutine run_case

    subroutine endings()
        type(secure_t) :: secure
        type(status_t) :: status
        character(len=:), allocatable :: text
        call open_secure('new', secure, status, host='other.test')
        call check(status%code == STD_ERR_DENIED .and. secure%tls%message == chain_message(CHAIN_WRONG_HOST), 'another host')
        call open_secure('old', secure, status, host='127.0.0.2')
        call check(status%code == STD_ERR_DENIED .and. secure%tls%message == chain_message(CHAIN_WRONG_HOST), 'another address')
        call open_secure('new', secure, status, host='no host')
        call check(.not. status%ok(), 'a name that is no host')
        call open_secure('old-cbc', secure, status)
        call check(.not. status%ok(), 'a server with old ciphers only')
        call open_secure('text', secure, status)
        call check(status%code == STD_ERR_DENIED, 'a server without TLS')
        call open_secure('silent', secure, status, limit=SECOND/5)
        call check(.not. status%ok(), 'a server that says nothing')
        call open_secure('cut', secure, status)
        call check(status%ok(), 'a server that does not announce the end')
        call secure_send(secure, '1000'//new_line('a'), status)
        call receive_all(secure, text, status)
        call check(len(text) == 1000 .and. .not. status%ok(), 'an end without notice is an error')
        call secure_close(secure, status)
        call secure_send(secure, 'more', status)
        call check(.not. status%ok(), 'nothing can be sent after the end')
    end subroutine endings

    subroutine handshake(name, piece, flip, tls, n, before, answer, heard)
        !! Without the module for connections. The server is heard in pieces of `piece` bytes, and byte `flip` of what it says
        !! is changed. `n` counts the bytes until the client is ready, `before` those that came with the byte.
        character(len=*), intent(in) :: name
        integer, intent(in) :: piece, flip
        type(tls_t), intent(out) :: tls
        integer, intent(out) :: n
        logical, intent(out) :: before                      ! a text came out before the client was ready
        character(len=:), allocatable, intent(out) :: answer
        character(len=:), allocatable, intent(out), optional :: heard
        type(connection_t) :: connection
        type(status_t) :: status, ignored
        character(len=:), allocatable :: bytes, more
        integer :: at, total
        logical :: has_asked
        n = 0
        total = 0
        before = .false.
        has_asked = .false.
        answer = ''
        if (present(heard)) heard = ''
        call network_connect(connection, '127.0.0.1', port_of(name), status)
        if (status%ok()) call tls_start(tls, 'site.test', status)
        do while (status%ok() .and. (tls%state == TLS_HANDSHAKE .or. tls%state == TLS_READY))
            if (tls%state == TLS_READY .and. .not. has_asked) call tls_write(tls, '100'//new_line('a'))
            has_asked = tls%state == TLS_READY
            call tls_output(tls, bytes)
            if (len(bytes) > 0) call network_send(connection, bytes, status, SECOND)
            if (status%ok()) call network_receive(connection, bytes, status, merge(20*SECOND, SECOND/4, flip == 0))
            if (.not. status%ok() .or. len(bytes) == 0) exit
            if (flip > total .and. flip <= total + len(bytes)) bytes(flip - total:flip - total) = &
                char(ieor(iachar(bytes(flip - total:flip - total)), 2**mod(flip, 8)))
            total = total + len(bytes)
            if (present(heard)) heard = heard//bytes
            do at = 1, len(bytes), piece
                if (tls%state == TLS_HANDSHAKE) n = n + min(piece, len(bytes) - at + 1)
                call tls_receive(tls, bytes(at:min(at + piece - 1, len(bytes))), root)
                call tls_read(tls, more)
                if (len(more) > 0 .and. .not. has_asked) before = .true.
                answer = answer//more
            end do
        end do
        call network_close(connection, ignored)
    end subroutine handshake

    subroutine in_pieces(name)
        character(len=*), intent(in) :: name
        type(tls_t) :: tls
        character(len=:), allocatable :: answer
        integer :: n
        logical :: before
        call handshake(name, 1, 0, tls, n, before, answer)
        call check(tls%state == TLS_CLOSED .and. answer == pattern(100) .and. .not. before, name//': one byte at a time')
        call handshake(name, 7, 0, tls, n, before, answer)
        call check(tls%state == TLS_CLOSED .and. answer == pattern(100) .and. .not. before, name//': seven bytes at a time')
    end subroutine in_pieces

    subroutine changed(name)
        !! One changed bit anywhere in the handshake. The version in the header of an open record means nothing (RFC 8446, 5.1).
        character(len=*), intent(in) :: name
        type(tls_t) :: tls
        character(len=:), allocatable :: answer, heard
        integer :: n, whole, flip, accepted
        logical :: before
        call handshake(name, 1, 0, tls, whole, before, answer)
        accepted = 0
        flip = 1
        do while (flip <= whole)
            call handshake(name, 65536, flip, tls, n, before, answer, heard)
            if (before .or. (len(answer) > 0 .and. .not. is_version(heard, flip))) then
                accepted = accepted + 1
                print '(2a,i0,2a)', name, ': accepted with a change of byte ', flip, ' ', tls%message
            end if
            flip = flip + merge(1, 5, flip < 140)
        end do
        call check(whole > 1000 .and. accepted == 0, name//': changed handshakes are refused')
    end subroutine changed

    logical function is_version(heard, at)
        !! The second byte of the version of an open record.
        character(len=*), intent(in) :: heard
        integer, intent(in) :: at
        integer :: first
        is_version = .false.
        first = 1
        do while (first + 4 <= at + 2)
            if (at == first + 2) is_version = iachar(heard(first:first)) < 23
            first = first + 5 + 256*iachar(heard(first + 3:first + 3)) + iachar(heard(first + 4:first + 4))
        end do
    end function is_version

end program test_tls
