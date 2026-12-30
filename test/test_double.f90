program test_double
    !! Keys and the first signature: RFC 8032, 7.1, test 3, and NIST ACVP, SLH-DSA-sigGen-FIPS205, case 160. The program
    !! `openssl` checks both signatures too, from version 3.5 on.
    use fortcrypt
    use fortstd_program, only: job_t, program_result_t, program_run
    use fortstd_status, only: status_t
    use fortstd_system, only: file_write_all, folder_create_temporary, folder_remove_tree
    use fortstd_test, only: test_suite_t, test_suite_init, test_suite_summary, test_suite_exit, test_assert
    implicit none
    character(len=*), parameter :: ED25519_TEST_3 = 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7'
    character(len=*), parameter :: ED25519_OPEN = 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025'
    character(len=*), parameter :: ED25519_SIGNATURE = '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac'// &
        '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'
    character(len=*), parameter :: SLHDSA_CASE_160 = 'ca58593f2303fb6eaf4784ab999f13da13a87cae95364fb9a5d11bcfb9967396'// &
        'd4e33a6b717c95b9248fba2ecdda072ee8640389b0c5cc723bd07642f59f6357'
    character(len=2), parameter :: text = char(175)//char(130)
    type(test_suite_t) :: suite
    character(len=DOUBLE_SECRET) :: secret
    character(len=DOUBLE_OPEN) :: open
    character(len=DOUBLE_SIGNATURE) :: signature, wrong
    call test_suite_init(suite, 'double')
    call double_public(unhex(ED25519_TEST_3//SLHDSA_CASE_160(1:96)), secret, open)
    call check(open == unhex(ED25519_OPEN//SLHDSA_CASE_160(65:128)), 'open key')
    call check(secret == unhex(ED25519_TEST_3//SLHDSA_CASE_160), 'secret key')
    call double_sign(secret, text, signature)
    call check(signature(1:64) == unhex(ED25519_SIGNATURE), 'the first signature')
    call check(slhdsa_verify(unhex(SLHDSA_CASE_160(65:128)), text, signature(65:)), 'the second one')
    call check(double_verify(open, text, signature), 'both together')
    call check(.not. double_verify(open, text//' ', signature), 'another text')
    wrong = signature
    wrong(40:40) = char(ieor(iachar(wrong(40:40)), 1))
    call check(.not. double_verify(open, text, wrong), 'only the second one is right')
    wrong = signature
    wrong(7000:7000) = char(ieor(iachar(wrong(7000:7000)), 1))
    call check(.not. double_verify(open, text, wrong), 'only the first one is right')
    call check(.not. double_verify(open(33:64)//open(1:32), text, signature), 'keys in the wrong order')
    call check(.not. double_verify(open, text, signature(1:64)), 'the second one is missing')
    call check(.not. double_verify(open, text, ''), 'both are missing')
    call ask_openssl()
    call test_suite_summary(suite)
    call test_suite_exit(suite)

contains

    subroutine check(is_right, what)
        logical, intent(in) :: is_right
        character(len=*), intent(in) :: what
        call test_assert(suite, is_right, what)
    end subroutine check

    subroutine ask_openssl()
        !! The keys in DER begin as RFC 8410 and RFC 9909 say.
        character(len=:), allocatable :: folder
        type(status_t) :: status
        logical :: knows_it, is_right
        call folder_create_temporary('fortcrypt-double', folder, status)
        call file_write_all(folder//'/text', text, status)
        call file_write_all(folder//'/key1', unhex('302a300506032b6570032100')//open(1:32), status)
        call file_write_all(folder//'/key2', unhex('3030300b0609608648016503040314032100')//open(33:64), status)
        call file_write_all(folder//'/signature1', signature(1:64), status)
        call file_write_all(folder//'/signature2', signature(65:), status)
        call run_openssl([character(len=12) :: 'pkey', '-pubin', '-inform', 'DER', '-noout', '-in'], folder//'/key2', knows_it)
        if (.not. knows_it) then
            print '(a)', 'no openssl from 3.5 on, it was not asked'
        else
            call verify(folder, '1', is_right)
            call check(is_right, 'OpenSSL accepts the first signature')
            call verify(folder, '2', is_right)
            call check(is_right, 'OpenSSL accepts the second signature')
        end if
        call folder_remove_tree(folder, status)
    end subroutine ask_openssl

    subroutine verify(folder, number, is_right)
        character(len=*), intent(in) :: folder, number
        logical, intent(out) :: is_right
        character(len=200) :: words(12)
        words = [character(len=200) :: 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-rawin', '-inkey', &
            folder//'/key'//number, '-sigfile', folder//'/signature'//number, '-in', folder//'/text']
        call run_openssl(words(1:11), trim(words(12)), is_right)
    end subroutine verify

    subroutine run_openssl(words, last, is_right)
        character(len=*), intent(in) :: words(:), last
        logical, intent(out) :: is_right
        type(job_t) :: job
        type(program_result_t) :: outcome
        type(status_t) :: status
        character(len=:), allocatable :: said, complaint
        integer :: k
        job%program = 'openssl'
        do k = 1, size(words)
            call job%arguments%push(trim(words(k)))
        end do
        call job%arguments%push(last)
        call program_run(job, outcome, status, output=said, error=complaint)
        is_right = status%ok() .and. outcome%exit_code == 0
    end subroutine run_openssl
end program test_double
