module helpers
    !! Certificates of certificates.py, for more than one test.
    use fortcrypt, only: trust_t, trust_add_file
    use fortstd_program, only: job_t, program_result_t, program_run
    use fortstd_status, only: status_t
    use fortstd_system, only: file_read_all, folder_create_temporary
    implicit none
    private

    public :: make_certificates, find_case, part_of

contains

    subroutine make_certificates(folder, cases, root)
        !! In a new folder. `root` trusts the authority of most cases.
        character(len=:), allocatable, intent(out) :: folder, cases
        type(trust_t), intent(out) :: root
        type(job_t) :: job
        type(program_result_t) :: outcome
        type(status_t) :: status
        call folder_create_temporary('fortcrypt-certificates', folder, status)
        if (.not. status%ok()) error stop 'no temporary folder'
        job%program = 'python3'
        call job%arguments%push('-I')
        call job%arguments%push('test/certificates.py')
        call job%arguments%push(folder)
        call program_run(job, outcome, status)
        if (.not. status%ok()) error stop 'the test needs python3 and openssl'
        if (outcome%exit_code /= 0) error stop 'certificates.py failed'
        call file_read_all(folder//'/cases', cases, status)
        if (status%ok()) call trust_add_file(root, folder//'/root.pem', status)
        if (.not. status%ok()) error stop 'certificates.py wrote no cases'
    end subroutine make_certificates

    subroutine find_case(cases, title, line)        ! the first one whose title begins so
        character(len=*), intent(in) :: cases, title
        character(len=:), allocatable, intent(out) :: line
        integer :: at, first
        at = index(cases, '.pem '//title)
        if (at == 0) error stop 'no such case'
        first = index(cases(1:at), new_line('a'), back=.true.) + 1
        line = cases(first:at + index(cases(at:), new_line('a')) - 2)
    end subroutine find_case

    subroutine part_of(line, k, part)               ! outcome, host, chain, trust or title
        character(len=*), intent(in) :: line
        integer, intent(in) :: k
        character(len=:), allocatable, intent(out) :: part
        integer :: first, i, n
        first = 1
        do i = 1, k - 1
            first = first + index(line(first:), ' ')
        end do
        n = index(line(first:), ' ') - 1
        if (k == 5 .or. n < 0) n = len(line) - first + 1
        part = line(first:first + n - 1)
    end subroutine part_of

end module helpers
