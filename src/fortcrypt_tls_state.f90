module fortcrypt_tls_state
    !! What a connection with TLS knows, and what both versions of the handshake need: messages, their hash, alerts.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: be, u8, u16, u24, wipe
    use fortcrypt_sha2, only: sha2_t, sha2_start, sha2_add, sha2_end, LONGEST_HASH
    use fortcrypt_tls_records, only: buffer_t, buffer_add, cipher_t, cipher_seal, cipher_wipe, RECORD_ALERT, RECORD_HANDSHAKE
    use fortcrypt_x509, only: certificate_t
    implicit none
    private

    public :: tls_fail, send_message, start_transcript, add_message, transcript_hash, take_number, take_part, part_t, &
        forget_secrets, forget_all

    ! `state`, for the caller
    integer, parameter, public :: TLS_NEW = 0, TLS_HANDSHAKE = 1, TLS_READY = 2, TLS_CLOSED = 3, TLS_FAILED = 4

    ! `awaits`: the message that comes next
    integer, parameter, public :: HELLO = 1, EXTENSIONS = 2, CERTIFICATE = 3, KEY_EXCHANGE = 4, HELLO_DONE = 5, &
        CERTIFICATE_VERIFY = 6, CHANGE = 7, FINISHED = 8, NOTHING = 9

    ! kinds of messages
    integer, parameter, public :: M_HELLO_REQUEST = 0, M_CLIENT_HELLO = 1, M_SERVER_HELLO = 2, M_TICKET = 4, M_EXTENSIONS = 8, &
        M_CERTIFICATE = 11, M_KEY_EXCHANGE = 12, M_CERTIFICATE_REQUEST = 13, M_HELLO_DONE = 14, M_CERTIFICATE_VERIFY = 15, &
        M_CLIENT_KEY = 16, M_FINISHED = 20, M_KEY_UPDATE = 24, M_HASH = 254

    ! alerts
    integer, parameter, public :: CLOSE_NOTIFY = 0, UNEXPECTED_MESSAGE = 10, BAD_RECORD = 20, RECORD_OVERFLOW = 22, &
        HANDSHAKE_FAILURE = 40, BAD_CERTIFICATE = 42, CERTIFICATE_EXPIRED = 45, CERTIFICATE_UNKNOWN = 46, &
        ILLEGAL_PARAMETER = 47, UNKNOWN_CA = 48, DECODE_ERROR = 50, DECRYPT_ERROR = 51, PROTOCOL_VERSION = 70, &
        INTERNAL_ERROR = 80, USER_CANCELED = 90, MISSING_EXTENSION = 109, UNSUPPORTED_EXTENSION = 110

    type, public :: tls_t
        ! for the caller
        integer :: state = TLS_NEW
        integer :: version = 0                              ! 12 or 13, once it is known
        character(len=:), allocatable :: protocol           ! that the server has chosen from the offered ones, or empty
        character(len=:), allocatable :: message            ! why it failed

        ! for the modules of this library only
        character(len=:), allocatable :: host, protocols
        integer(int64) :: time = 0
        integer :: awaits = HELLO
        type(buffer_t) :: input, output, plain, messages
        type(cipher_t) :: reading, writing
        type(cipher_t) :: later                             ! for reading in TLS 1.2, once the server announces it
        character(len=:), allocatable :: hello              ! messages before the hash is known
        type(sha2_t) :: transcript
        integer :: suite = 0, bits = 0                      ! bits of the hash
        logical :: is_gcm = .false.
        integer :: key_bytes = 32
        integer :: group = 0                                ! for the exchange of the secret
        logical :: has_retried = .false., is_extended = .false., wants_certificate = .false.
        logical :: has_sent_change = .false.
        integer :: changes = 0                              ! messages about new keys that mean nothing in TLS 1.3
        integer :: idle = 0                                 ! records without data for the caller, one after the other
        character(len=32) :: random = '', server_random = '', session = '', secret = ''
        character(len=48) :: curve_secret = ''
        character(len=LONGEST_HASH) :: master = '', client_secret = '', server_secret = ''
        character(len=:), allocatable :: share              ! open value of the server
        type(certificate_t), allocatable :: chain(:)
    end type tls_t

    type :: part_t
        !! What is still to be read of a message: text(at:last).
        integer :: at = 1, last = 0
        logical :: is_valid = .true.
    end type part_t

contains

    subroutine tls_fail(tls, alert, message)
        !! Tells the server and ends the connection.
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: alert
        character(len=*), intent(in) :: message
        if (tls%state == TLS_FAILED) return
        call cipher_seal(tls%writing, RECORD_ALERT, char(2)//char(alert), tls%output)
        tls%state = TLS_FAILED
        tls%message = message
        call forget_all(tls)
    end subroutine tls_fail

    subroutine forget_all(tls)                              ! at the end of a connection
        type(tls_t), intent(inout) :: tls
        call forget_secrets(tls)
        call wipe(tls%client_secret)
        call wipe(tls%server_secret)
        call cipher_wipe(tls%reading)
        call cipher_wipe(tls%writing)
        call cipher_wipe(tls%later)
    end subroutine forget_all

    subroutine forget_secrets(tls)                          ! of the handshake
        type(tls_t), intent(inout) :: tls
        call wipe(tls%secret)
        call wipe(tls%curve_secret)
        call wipe(tls%master)
        if (allocated(tls%chain)) deallocate (tls%chain)
    end subroutine forget_secrets

    subroutine send_message(tls, kind, body)
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: kind
        character(len=*), intent(in) :: body
        character(len=:), allocatable :: whole
        whole = char(kind)//be(int(len(body), int64), 3)//body
        if (tls%bits == 0) then
            tls%hello = tls%hello//whole
        else
            call sha2_add(tls%transcript, whole)
        end if
        call cipher_seal(tls%writing, RECORD_HANDSHAKE, whole, tls%output)
    end subroutine send_message

    subroutine start_transcript(tls, bits)
        !! As soon as the hash is known. After a request for another hello, the hash of the first one takes its place.
        type(tls_t), intent(inout) :: tls
        integer, intent(in) :: bits
        tls%bits = bits
        call sha2_start(tls%transcript, bits)
        call sha2_add(tls%transcript, tls%hello)
        tls%hello = ''
    end subroutine start_transcript

    subroutine add_message(tls, whole)
        type(tls_t), intent(inout) :: tls
        character(len=*), intent(in) :: whole
        call sha2_add(tls%transcript, whole)
    end subroutine add_message

    function transcript_hash(tls) result(digest)
        type(tls_t), intent(in) :: tls
        character(len=tls%bits/8) :: digest
        type(sha2_t) :: state
        state = tls%transcript
        call sha2_end(state, digest)
    end function transcript_hash

    ! ------ Reading of messages

    integer function take_number(text, part, n)             ! of 1 to 3 bytes
        character(len=*), intent(in) :: text
        type(part_t), intent(inout) :: part
        integer, intent(in) :: n
        take_number = 0
        if (part%last - part%at + 1 < n) part%is_valid = .false.
        if (.not. part%is_valid) return
        select case (n)
        case (1)
            take_number = u8(text, part%at)
        case (2)
            take_number = u16(text, part%at)
        case (3)
            take_number = u24(text, part%at)
        end select
        part%at = part%at + n
    end function take_number

    subroutine take_part(text, part, n, inner)
        !! A part whose length stands before it in n bytes. n = 0: 32 bytes without a length.
        character(len=*), intent(in) :: text
        type(part_t), intent(inout) :: part
        integer, intent(in) :: n
        type(part_t), intent(out) :: inner
        integer :: length
        length = 32
        if (n > 0) length = take_number(text, part, n)
        if (part%last - part%at + 1 < length) part%is_valid = .false.
        inner%is_valid = part%is_valid
        if (.not. part%is_valid) return
        inner%at = part%at
        inner%last = part%at + length - 1
        part%at = part%at + length
    end subroutine take_part

end module fortcrypt_tls_state
