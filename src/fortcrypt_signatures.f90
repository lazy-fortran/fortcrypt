module fortcrypt_signatures
    !! Open keys as certificates carry them (RFC 5280, 4.1.2.7), and signatures made with any of them.
    use fortcrypt_curves, only: curve_t, curve_start, ecdsa_verify
    use fortcrypt_der
    use fortcrypt_ed25519, only: ed25519_verify
    use fortcrypt_rsa, only: rsa_t, rsa_start, rsa_verify, rsa_verify_pss
    use fortcrypt_sha2, only: sha2_hash, LONGEST_HASH
    implicit none
    private

    public :: key_read, method_read, signature_is_valid, oid

    integer, parameter, public :: KEY_UNKNOWN = 0, KEY_RSA = 1, KEY_CURVE = 2, KEY_ED25519 = 3
    integer, parameter, public :: SIGNED_UNKNOWN = 0, SIGNED_RSA = 1, SIGNED_PSS = 2, SIGNED_ECDSA = 3, SIGNED_ED25519 = 4

    type, public :: key_t
        integer :: kind = KEY_UNKNOWN
        integer :: bits = 0                         ! of the modulus or the curve
        character(len=:), allocatable :: first      ! modulus, or the open value
        character(len=:), allocatable :: second     ! exponent
    end type key_t

    type, public :: method_t
        !! How something was signed. The hash has `bits`, and the salt of PSS as many.
        integer :: kind = SIGNED_UNKNOWN
        integer :: bits = 0
    end type method_t

    ! Objects by their numbers, encoded
    character(len=9), parameter :: PKCS_1 = char(42)//char(134)//char(72)//char(134)//char(247)//char(13)//char(1)//char(1)// &
        char(0)                                                         ! 1.2.840.113549.1.1.x
    character(len=7), parameter :: CURVE_KEY = char(42)//char(134)//char(72)//char(206)//char(61)//char(2)//char(1)
    character(len=8), parameter :: P256 = char(42)//char(134)//char(72)//char(206)//char(61)//char(3)//char(1)//char(7)
    character(len=5), parameter :: P384 = char(43)//char(129)//char(4)//char(0)//char(34)
    character(len=3), parameter :: ED25519 = char(43)//char(101)//char(112)
    character(len=8), parameter :: ECDSA = char(42)//char(134)//char(72)//char(206)//char(61)//char(4)//char(3)//char(0)
    character(len=9), parameter :: SHA2 = char(96)//char(134)//char(72)//char(1)//char(101)//char(3)//char(4)//char(2)//char(0)

contains

    pure function oid(family, last) result(bytes)   ! the family with another last number
        character(len=*), intent(in) :: family
        integer, intent(in) :: last
        character(len=len(family)) :: bytes
        bytes = family(1:len(family) - 1)//char(last)
    end function oid

    subroutine key_read(text, part, key)
        !! SubjectPublicKeyInfo. A key of an unknown kind is valid too, but nothing can be checked with it.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        type(key_t), intent(out) :: key
        type(der_t) :: whole, method, name, curve, bits, list, value
        call der_open(text, part, DER_SEQUENCE, whole)
        call der_open(text, whole, DER_SEQUENCE, method)
        call der_open(text, method, DER_OID, name)
        call der_bits(text, whole, bits)
        part%is_valid = der_end(whole) .and. bits%is_valid .and. method%is_valid
        if (.not. part%is_valid) return
        if (der_is(text, name, oid(PKCS_1, 1))) then
            call der_open(text, bits, DER_SEQUENCE, list)
            call der_natural(text, list, value)
            if (value%is_valid) key%first = text(value%at:value%last)
            call der_natural(text, list, value)
            if (value%is_valid) key%second = text(value%at:value%last)
            part%is_valid = der_end(list) .and. der_end(bits)
            if (.not. part%is_valid) return
            key%kind = KEY_RSA
            if (len(key%first) > 0) key%bits = 8*len(key%first) - leadz(iachar(key%first(1:1))) + 24
        else if (der_is(text, name, CURVE_KEY)) then
            call der_open(text, method, DER_OID, curve)
            if (der_is(text, curve, P256)) key%bits = 256
            if (der_is(text, curve, P384)) key%bits = 384
            if (key%bits > 0) key%kind = KEY_CURVE
            key%first = text(bits%at:bits%last)
        else if (der_is(text, name, ED25519)) then
            part%is_valid = der_end(method) .and. bits%last - bits%at + 1 == 32
            key%kind = KEY_ED25519
            key%first = text(bits%at:bits%last)
        end if
    end subroutine key_read

    subroutine method_read(text, part, method)
        !! AlgorithmIdentifier of a signature.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        type(method_t), intent(out) :: method
        type(der_t) :: whole, name, nothing
        integer :: i
        call der_open(text, part, DER_SEQUENCE, whole)
        call der_open(text, whole, DER_OID, name)
        if (.not. whole%is_valid) part%is_valid = .false.
        if (.not. part%is_valid) return
        do i = 1, 3
            if (der_is(text, name, oid(PKCS_1, 10 + i))) method = method_t(SIGNED_RSA, 128*(i + 1))
            if (der_is(text, name, oid(ECDSA, 1 + i))) method = method_t(SIGNED_ECDSA, 128*(i + 1))
        end do
        if (der_is(text, name, ED25519)) method = method_t(SIGNED_ED25519, 0)
        if (der_is(text, name, oid(PKCS_1, 10))) then
            call pss_read(text, whole, method)
        else if (method%kind == SIGNED_RSA .and. der_tag(text, whole) == DER_NULL) then
            call der_open(text, whole, DER_NULL, nothing)
            if (.not. der_end(nothing)) whole%is_valid = .false.
        end if
        if (method%kind /= SIGNED_UNKNOWN) part%is_valid = der_end(whole)
    end subroutine method_read

    subroutine pss_read(text, part, method)
        !! RFC 4055, 3.1. Known are the three usual sets: SHA-2 for message and mask, and a salt as long as the hash.
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        type(method_t), intent(out) :: method
        type(der_t) :: list, tagged, mask, name
        integer :: hash, mask_hash, salt
        call der_open(text, part, DER_SEQUENCE, list)
        call der_open(text, list, 160, tagged)                  ! [0]: hash
        call hash_read(text, tagged, hash)
        call der_open(text, list, 161, tagged)                  ! [1]: mask
        call der_open(text, tagged, DER_SEQUENCE, mask)
        call der_open(text, mask, DER_OID, name)
        if (.not. der_is(text, name, oid(PKCS_1, 8))) hash = 0
        call hash_read(text, mask, mask_hash)
        call der_open(text, list, 162, tagged)                  ! [2]: length of the salt
        call der_small(text, tagged, salt)
        if (.not. der_end(tagged) .or. .not. der_end(list)) hash = 0
        if (hash > 0 .and. mask_hash == hash .and. 8*salt == hash) then
            method = method_t(SIGNED_PSS, hash)
        else
            part%is_valid = .true.                              ! unknown, but no damage
        end if
    end subroutine pss_read

    subroutine hash_read(text, part, bits)
        character(len=*), intent(in) :: text
        type(der_t), intent(inout) :: part
        integer, intent(out) :: bits
        type(der_t) :: whole, name
        integer :: i
        bits = 0
        call der_open(text, part, DER_SEQUENCE, whole)
        call der_open(text, whole, DER_OID, name)
        do i = 1, 3
            if (der_is(text, name, oid(SHA2, i))) bits = 128*(i + 1)
        end do
    end subroutine hash_read

    logical function signature_is_valid(key, method, message, signature) result(is_valid)
        type(key_t), intent(in) :: key
        type(method_t), intent(in) :: method
        character(len=*), intent(in) :: message, signature
        character(len=LONGEST_HASH) :: digest
        type(rsa_t) :: rsa
        is_valid = .false.
        if (method%kind == SIGNED_ED25519) then
            if (key%kind == KEY_ED25519) is_valid = ed25519_verify(key%first, message, signature)
            return
        end if
        if (method%kind == SIGNED_UNKNOWN) return
        call sha2_hash(method%bits, message, digest)
        if (method%kind == SIGNED_ECDSA) then
            if (key%kind == KEY_CURVE) is_valid = curve_signature(key, digest(1:method%bits/8), signature)
        else if (key%kind == KEY_RSA .and. key%bits >= 2048) then
            call rsa_start(rsa, key%first, key%second, is_valid)
            if (.not. is_valid) return
            if (method%kind == SIGNED_RSA) then
                is_valid = rsa_verify(rsa, method%bits, digest(1:method%bits/8), signature)
            else
                is_valid = rsa_verify_pss(rsa, method%bits, digest(1:method%bits/8), signature, method%bits/8)
            end if
        end if
    end function signature_is_valid

    logical function curve_signature(key, digest, signature) result(is_valid)
        !! The signature is a sequence of r and s.
        type(key_t), intent(in) :: key
        character(len=*), intent(in) :: digest, signature
        type(curve_t) :: curve
        type(der_t) :: part, list, r, s
        part = der_all(signature)
        call der_open(signature, part, DER_SEQUENCE, list)
        call der_natural(signature, list, r)
        call der_natural(signature, list, s)
        is_valid = der_end(part) .and. der_end(list)
        if (.not. is_valid) return
        call curve_start(curve, key%bits)
        is_valid = ecdsa_verify(curve, key%first, digest, signature(r%at:r%last), signature(s%at:s%last))
    end function curve_signature

end module fortcrypt_signatures
