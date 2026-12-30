module fortcrypt_rsa
    !! Check of RSA signatures (RFC 8017) with a modulus of 1024 to 4096 bits.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: be, same
    use fortcrypt_curves, only: unhex
    use fortcrypt_modular, only: modulus_t, modulus_start, take_number, give_number, mod_power, is_below
    use fortcrypt_sha2, only: sha2_hash, LONGEST_HASH
    implicit none
    private

    public :: rsa_start, rsa_verify, rsa_verify_pss, mask_text

    type, public :: rsa_t
        integer :: bits = 0                             ! of the modulus
        type(modulus_t), private :: modulus
        character(len=512), private :: number = ''
        character(len=8), private :: exponent = ''
    end type rsa_t

contains

    subroutine rsa_start(key, modulus, exponent, is_valid)
        !! Both numbers have their highest byte first. Valid is an odd exponent from 3 to 2**64.
        type(rsa_t), intent(out) :: key
        character(len=*), intent(in) :: modulus, exponent
        logical, intent(out) :: is_valid
        integer :: first, n
        is_valid = .false.
        first = verify(exponent, achar(0))
        if (first == 0) return
        n = len(exponent) - first + 1
        if (n > 8 .or. modulo(iachar(exponent(len(exponent):)), 2) == 0) return
        if (n == 1 .and. exponent(len(exponent):) == achar(1)) return
        key%exponent = repeat(achar(0), 8 - n)//exponent(first:)
        first = verify(modulus, achar(0))
        if (first == 0) return
        n = len(modulus) - first + 1
        if (n < 128 .or. n > 512) return
        call modulus_start(key%modulus, modulus, is_valid)
        if (.not. is_valid) return
        key%number = modulus(first:)
        key%bits = 8*n - leadz(iachar(modulus(first:first))) + 24
        is_valid = key%bits >= 1024
    end subroutine rsa_start

    subroutine recover(key, signature, message, is_valid)
        type(rsa_t), intent(in) :: key
        character(len=*), intent(in) :: signature
        character(len=*), intent(out) :: message        ! as long as the modulus
        logical, intent(out) :: is_valid
        integer(int64) :: x(key%modulus%n)
        message = ''
        is_valid = len(signature) == key%modulus%bytes .and. key%bits > 0
        if (is_valid) is_valid = is_below(signature, key%number(1:key%modulus%bytes))
        if (.not. is_valid) return
        x = take_number(key%modulus, signature)
        message = give_number(key%modulus, mod_power(key%modulus, x, key%exponent))
    end subroutine recover

    logical function rsa_verify(key, bits, digest, signature) result(is_valid)
        !! PKCS#1 v1.5 with the digest of SHA-256, 384 or 512. The whole expected text is compared, so that no other
        !! encoding of it passes.
        type(rsa_t), intent(in) :: key
        integer, intent(in) :: bits
        character(len=*), intent(in) :: digest, signature
        character(len=key%modulus%bytes) :: message, right
        character(len=19) :: prefix
        integer :: n
        n = key%modulus%bytes
        is_valid = .false.
        if (len(digest) /= bits/8 .or. n < 22 + bits/8 + 8) return
        select case (bits)
        case (256)
            prefix = unhex('3031300d060960864801650304020105000420')
        case (384)
            prefix = unhex('3041300d060960864801650304020205000430')
        case (512)
            prefix = unhex('3051300d060960864801650304020305000440')
        case default
            return
        end select
        call recover(key, signature, message, is_valid)
        if (.not. is_valid) return
        right = achar(0)//achar(1)//repeat(char(255), n - 22 - bits/8)//achar(0)//prefix//digest
        is_valid = same(message, right)
    end function rsa_verify

    logical function rsa_verify_pss(key, bits, digest, signature, salt) result(is_valid)
        !! PSS with the same hash for the message and the mask, and `salt` bytes of salt, usually bits/8.
        type(rsa_t), intent(in) :: key
        integer, intent(in) :: bits, salt
        character(len=*), intent(in) :: digest, signature
        character(len=key%modulus%bytes) :: message
        character(len=:), allocatable :: block, mask
        character(len=LONGEST_HASH) :: hash, right
        integer :: first, i, n, rest, h
        h = bits/8
        is_valid = .false.
        if (len(digest) /= h .or. salt < 0) return
        call recover(key, signature, message, is_valid)
        if (.not. is_valid) return
        first = 1
        if (modulo(key%bits, 8) == 1) first = 2         ! the text is one bit shorter than the modulus
        rest = modulo(1 - key%bits, 8)                  ! unused bits of its first byte
        n = len(message) - first + 1 - h - 1            ! bytes under the mask
        is_valid = message(len(message):) == char(188) .and. n >= salt + 1
        if (first == 2) is_valid = is_valid .and. message(1:1) == achar(0)
        if (.not. is_valid) return
        is_valid = shiftr(iachar(message(first:first)), 8 - rest) == 0
        if (.not. is_valid) return
        block = message(first:first + n - 1)
        hash = message(first + n:len(message) - 1)
        mask = mask_text(bits, hash(1:h), n)
        do i = 1, n
            block(i:i) = char(ieor(iachar(block(i:i)), iachar(mask(i:i))))
        end do
        block(1:1) = char(iand(iachar(block(1:1)), shiftr(255, rest)))
        is_valid = block(1:n - salt) == repeat(achar(0), n - salt - 1)//achar(1)
        if (.not. is_valid) return
        call sha2_hash(bits, repeat(achar(0), 8)//digest//block(n - salt + 1:), right)
        is_valid = right(1:h) == hash(1:h)
    end function rsa_verify_pss

    function mask_text(bits, seed, n) result(mask)      ! MGF1
        integer, intent(in) :: bits, n
        character(len=*), intent(in) :: seed
        character(len=n) :: mask
        character(len=LONGEST_HASH) :: digest
        integer :: at
        do at = 0, n - 1, bits/8
            call sha2_hash(bits, seed//be(int(at/(bits/8), int64), 4), digest)
            mask(at + 1:min(at + bits/8, n)) = digest
        end do
    end function mask_text

end module fortcrypt_rsa
