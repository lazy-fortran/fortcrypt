program test_certificates
    !! Chains made by certificates.py, damaged ones, and the authorities of this system.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt
    use fortcrypt_names, only: host_address, host_usual
    use fortstd_program, only: job_t, program_result_t, program_run
    use fortstd_status, only: status_t
    use fortstd_system, only: file_read_all, folder_create_temporary, folder_remove, time_now
    use fortstd_test, only: test_suite_t, test_suite_init, test_assert, test_suite_summary, test_suite_exit
    implicit none

    character(len=12), parameter :: OUTCOMES(0:7) = [character(len=12) :: 'good', 'damaged', 'wrong_host', 'not_yet', &
        'expired', 'unknown', 'not_allowed', 'too_long']
    type(test_suite_t) :: suite
    type(status_t) :: status
    character(len=:), allocatable :: folder, cases
    integer(int64) :: now
    integer :: first, last

    call test_suite_init(suite, 'certificates')
    call addresses()
    call names()
    call folder_create_temporary('fortcrypt-certificates', folder, status)
    if (.not. status%ok()) error stop 'no temporary folder'
    call make_certificates()
    now = time_now()/1000000000
    call file_read_all(folder//'/cases', cases, status)
    if (.not. status%ok()) error stop 'certificates.py wrote no cases'
    first = 1
    do while (first <= len(cases))
        last = first + index(cases(first:), new_line('a')) - 2
        call run_case(cases(first:last))
        first = last + 2
    end do
    call damaged()
    call many_ways()
    call system_store()
    call folder_remove(folder, status)
    call test_suite_summary(suite)
    call test_suite_exit(suite)

contains

    subroutine check(condition, name)
        logical, intent(in) :: condition
        character(len=*), intent(in) :: name
        call test_assert(suite, condition, name)
    end subroutine check

    subroutine make_certificates()
        type(job_t) :: job
        type(program_result_t) :: outcome
        job%program = 'python3'
        call job%arguments%push('-I')
        call job%arguments%push('test/certificates.py')
        call job%arguments%push(folder)
        call program_run(job, outcome, status)
        if (.not. status%ok()) error stop 'the test needs python3 and openssl'
        if (outcome%exit_code /= 0) error stop 'certificates.py failed'
    end subroutine make_certificates

    subroutine load(name, set)
        character(len=*), intent(in) :: name
        type(trust_t), intent(out) :: set
        call trust_add_file(set, folder//'/'//name, status)
    end subroutine load

    subroutine run_case(line)                       ! outcome host chain trust title
        character(len=*), intent(in) :: line
        type(trust_t) :: sent, trust
        integer :: at(4), k, problem
        at(1) = index(line, ' ')
        do k = 2, 4
            at(k) = at(k - 1) + index(line(at(k - 1) + 1:), ' ')
        end do
        call load(line(at(2) + 1:at(3) - 1), sent)
        call load(line(at(3) + 1:at(4) - 1), trust)
        if (sent%n == 0) then                       ! not even readable
            problem = CHAIN_DAMAGED
        else
            call chain_check(trust, sent%certificates(1:sent%n), line(at(1) + 1:at(2) - 1), now, problem)
        end if
        if (line(1:at(1) - 1) == 'damaged') then    ! its first certificate is left out
            call check(problem /= CHAIN_GOOD .and. sent%n == 1, line(at(4) + 1:))
        else
            call check(OUTCOMES(problem) == line(1:at(1) - 1), line(at(4) + 1:)//': '//trim(OUTCOMES(problem)))
        end if
    end subroutine run_case

    subroutine damaged()
        !! A changed byte in the certificate of the host is always noticed, and a shorter text is never read.
        type(trust_t) :: sent, trust
        type(certificate_t) :: chain(2)
        character(len=:), allocatable :: text, changed
        logical :: is_valid
        integer :: accepted, i, problem, bit, read
        call load('chain1', sent)
        call load('root.pem', trust)
        chain = sent%certificates(1:2)
        text = chain(1)%text
        accepted = 0
        read = 0
        do i = 1, len(text)
            do bit = 0, 7
                changed = text
                changed(i:i) = char(ieor(iachar(text(i:i)), 2**bit))
                call certificate_read(changed, chain(1), is_valid)
                if (.not. is_valid) cycle
                read = read + 1
                call chain_check(trust, chain, 'site.test', now, problem)
                if (problem == CHAIN_GOOD) accepted = accepted + 1
            end do
            call certificate_read(text(1:i - 1), chain(1), is_valid)
            if (is_valid) accepted = accepted + 1
        end do
        call check(accepted == 0, 'no damaged certificate is accepted')
        call check(read > len(text), 'most damage is found by the signature only')
        call certificate_read(text//achar(0), chain(1), is_valid)
        call check(.not. is_valid, 'nothing may follow a certificate')
    end subroutine damaged

    subroutine many_ways()
        !! Ten certificates of the same name, none of them trusted, must not cost more than a few checks of signatures.
        type(trust_t) :: sent, trust
        type(certificate_t) :: chain(10)
        integer(int64) :: start
        integer :: problem
        call load('self.pem', sent)
        call load('root.pem', trust)
        chain = sent%certificates(1)
        start = time_now()
        call chain_check(trust, chain, 'site.test', now, problem)
        call check(problem /= CHAIN_GOOD, 'a crowd of certificates')
        call check(time_now() - start < 5000000000_int64, 'a crowd of certificates ends soon')
    end subroutine many_ways

    subroutine system_store()
        type(trust_t) :: trust
        call trust_system(trust, status)
        if (.not. status%ok()) return               ! small systems have none
        call check(trust%n > 20, 'authorities of the system')
    end subroutine system_store

    subroutine addresses()
        character(len=16) :: bytes
        integer :: n
        call host_address('192.0.2.255', bytes, n)
        call check(n == 4 .and. bytes(1:4) == unhex('c00002ff'), 'IPv4')
        call host_address('2001:DB8::ff00:42:8329', bytes, n)
        call check(n == 16 .and. bytes == unhex('20010db8000000000000ff0000428329'), 'IPv6')
        call host_address('::ffff:192.0.2.1', bytes, n)
        call check(n == 16 .and. bytes == unhex('00000000000000000000ffffc0000201'), 'IPv6 with IPv4 at the end')
        call host_address('1::', bytes, n)
        call check(n == 16 .and. bytes == unhex('00010000000000000000000000000000'), 'IPv6 with zeros at the end')
        call host_address('1:2:3:4:5:6:7:8', bytes, n)
        call check(n == 16 .and. bytes == unhex('00010002000300040005000600070008'), 'IPv6 in full')
        call refuse('256.1.1.1'); call refuse('1.2.3'); call refuse('1.2.3.4.5'); call refuse('01.2.3.4'); call refuse('1..2.3')
        call refuse('1.2.3.'); call refuse(':1'); call refuse('1:'); call refuse('1:2:3:4:5:6:7'); call refuse('1:2:3:4:5:6:7:8:9')
        call refuse('1::2::3'); call refuse(':::'); call refuse('1:2:3:4:5:6:7:8::'); call refuse('12345::'); call refuse('g::')
        call refuse('::1.2.3.4:5'); call refuse('')
    end subroutine addresses

    subroutine refuse(text)
        character(len=*), intent(in) :: text
        character(len=16) :: bytes
        integer :: n
        call host_address(text, bytes, n)
        call check(n == 0, 'no address: "'//text//'"')
    end subroutine refuse

    subroutine names()
        character(len=:), allocatable :: usual
        logical :: is_valid
        call host_usual('WWW.Example.org.', usual, is_valid)
        call check(is_valid .and. usual == 'www.example.org', 'usual form of a name')
        call host_usual('[::1]', usual, is_valid)
        call check(is_valid .and. usual == '::1', 'usual form of an address')
        call host_usual('a..b', usual, is_valid)
        call check(.not. is_valid, 'an empty label')
        call host_usual('a.b'//achar(0)//'.c', usual, is_valid)
        call check(.not. is_valid, 'a byte 0 in a name')
        call host_usual('1.2.3.256', usual, is_valid)
        call check(.not. is_valid, 'numbers that are no address')
        call host_usual(repeat('a', 64)//'.b', usual, is_valid)
        call check(.not. is_valid, 'a long label')
    end subroutine names

end program test_certificates
