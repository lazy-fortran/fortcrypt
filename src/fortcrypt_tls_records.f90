module fortcrypt_tls_records
    !! Encryption of the records of TLS 1.3 (RFC 8446, 5.2) and 1.2 (RFC 5246, 6.2.3.3, RFC 5288, RFC 7905), and texts that
    !! grow at their end and are taken from their beginning.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: be, wipe
    use fortcrypt_chacha, only: chacha_seal, chacha_open
    use fortcrypt_gcm, only: gcm_t, gcm_start, gcm_seal, gcm_open
    implicit none
    private

    public :: buffer_add, buffer_take, buffer_skip
    public :: cipher_start, cipher_seal, cipher_open, cipher_wipe

    integer, parameter, public :: RECORD_CHANGE = 20, RECORD_ALERT = 21, RECORD_HANDSHAKE = 22, RECORD_DATA = 23
    integer, parameter, public :: LONGEST_RECORD = 16384            ! bytes of a text in one record

    type, public :: buffer_t
        character(len=:), allocatable :: text
        integer :: first = 1, last = 0                              ! what is in it: text(first:last)
    end type buffer_t

    type, public :: cipher_t
        integer :: version = 0                                      ! 12 or 13, 0: nothing is encrypted
        logical :: is_gcm = .false.
        integer(int64) :: number = 0                                ! of the next record
        character(len=12) :: iv = ''
        character(len=32) :: key = ''
        type(gcm_t) :: gcm
    end type cipher_t

contains

    subroutine buffer_add(buffer, bytes)
        type(buffer_t), intent(inout) :: buffer
        character(len=*), intent(in) :: bytes
        character(len=:), allocatable :: grown
        integer :: n
        n = buffer%last - buffer%first + 1
        if (.not. allocated(buffer%text)) allocate (character(len=max(1024, len(bytes))) :: buffer%text)
        if (buffer%last + len(bytes) > len(buffer%text)) then
            allocate (character(len=max(len(buffer%text), 2*(n + len(bytes)))) :: grown)
            grown(1:n) = buffer%text(buffer%first:buffer%last)
            call move_alloc(grown, buffer%text)
            buffer%first = 1
            buffer%last = n
        end if
        buffer%text(buffer%last + 1:buffer%last + len(bytes)) = bytes
        buffer%last = buffer%last + len(bytes)
    end subroutine buffer_add

    subroutine buffer_skip(buffer, n)
        type(buffer_t), intent(inout) :: buffer
        integer, intent(in) :: n
        buffer%first = buffer%first + n
        if (buffer%first <= buffer%last) return
        buffer%first = 1
        buffer%last = 0
    end subroutine buffer_skip

    subroutine buffer_take(buffer, bytes)                           ! all of it
        type(buffer_t), intent(inout) :: buffer
        character(len=:), allocatable, intent(out) :: bytes
        bytes = ''
        if (buffer%last >= buffer%first) bytes = buffer%text(buffer%first:buffer%last)
        buffer%first = 1
        buffer%last = 0
    end subroutine buffer_take

    ! ------ Records

    subroutine cipher_start(cipher, version, is_gcm, key, iv)
        !! `iv` has 12 bytes, for AES-GCM in TLS 1.2 only 4.
        type(cipher_t), intent(out) :: cipher
        integer, intent(in) :: version
        logical, intent(in) :: is_gcm
        character(len=*), intent(in) :: key, iv
        cipher%version = version
        cipher%is_gcm = is_gcm
        cipher%iv = iv
        cipher%key = key
        if (is_gcm) call gcm_start(cipher%gcm, key)
    end subroutine cipher_start

    subroutine cipher_wipe(cipher)
        type(cipher_t), intent(inout) :: cipher
        type(cipher_t) :: empty
        call wipe(cipher%key)
        cipher = empty
    end subroutine cipher_wipe

    pure function nonce_of(cipher) result(nonce)
        type(cipher_t), intent(in) :: cipher
        character(len=12) :: nonce
        character(len=8) :: number
        integer :: i
        number = be(cipher%number, 8)
        nonce = cipher%iv
        if (cipher%version == 12 .and. cipher%is_gcm) then
            nonce(5:12) = number
        else
            do i = 1, 8
                nonce(4 + i:4 + i) = char(ieor(iachar(nonce(4 + i:4 + i)), iachar(number(i:i))))
            end do
        end if
    end function nonce_of

    subroutine cipher_seal(cipher, kind, text, output)
        !! Appends one record with at most LONGEST_RECORD bytes.
        type(cipher_t), intent(inout) :: cipher
        integer, intent(in) :: kind
        character(len=*), intent(in) :: text
        type(buffer_t), intent(inout) :: output
        character(len=:), allocatable :: bytes
        character(len=16) :: tag
        character(len=5) :: header
        select case (cipher%version)
        case (0)
            call buffer_add(output, char(kind)//char(3)//char(3)//be(int(len(text), int64), 2)//text)
            return
        case (12)
            bytes = text
            call seal(be(cipher%number, 8)//char(kind)//char(3)//char(3)//be(int(len(text), int64), 2))
            if (cipher%is_gcm) bytes = be(cipher%number, 8)//bytes
            header = char(kind)//char(3)//char(3)//be(int(len(bytes) + 16, int64), 2)
        case default
            bytes = text//char(kind)
            header = char(RECORD_DATA)//char(3)//char(3)//be(int(len(bytes) + 16, int64), 2)
            call seal(header)
        end select
        call buffer_add(output, header//bytes//tag)
        cipher%number = cipher%number + 1

    contains

        subroutine seal(about)
            character(len=*), intent(in) :: about
            if (cipher%is_gcm) then
                call gcm_seal(cipher%gcm, nonce_of(cipher), about, bytes, tag)
            else
                call chacha_seal(cipher%key, nonce_of(cipher), about, bytes, tag)
            end if
        end subroutine seal
    end subroutine cipher_seal

    subroutine cipher_open(cipher, header, body, kind, first, last, is_valid)
        !! Decrypts a record in place. Its text is body(first:last) and its kind `kind`.
        type(cipher_t), intent(inout) :: cipher
        character(len=5), intent(in) :: header
        character(len=*), intent(inout) :: body
        integer, intent(out) :: kind, first, last
        logical, intent(out) :: is_valid
        character(len=12) :: nonce
        character(len=16) :: tag
        kind = iachar(header(1:1))
        first = 1
        last = len(body)
        is_valid = .true.
        if (cipher%version == 0) return
        last = len(body) - 16
        nonce = nonce_of(cipher)
        if (cipher%version == 12 .and. cipher%is_gcm) then
            first = 9
            if (len(body) >= 8) nonce(5:12) = body(1:8)
        end if
        is_valid = last >= first - 1
        if (.not. is_valid) return
        tag = body(last + 1:)
        if (cipher%version == 12) then
            call open(be(cipher%number, 8)//header(1:3)//be(int(last - first + 1, int64), 2))
        else
            call open(header)
        end if
        cipher%number = cipher%number + 1
        if (.not. is_valid .or. cipher%version == 12) return
        last = verify(body(1:last), achar(0), back=.true.)          ! the kind stands behind the text, then zeros
        is_valid = last > 0
        if (.not. is_valid) return
        kind = iachar(body(last:last))
        last = last - 1

    contains

        subroutine open(about)
            character(len=*), intent(in) :: about
            if (cipher%is_gcm) then
                is_valid = gcm_open(cipher%gcm, nonce, about, body(first:last), tag)
            else
                is_valid = chacha_open(cipher%key, nonce, about, body(first:last), tag)
            end if
        end subroutine open
    end subroutine cipher_open

end module fortcrypt_tls_records
