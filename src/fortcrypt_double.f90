module fortcrypt_double
    !! Two signatures under one text, Ed25519 and SLH-DSA, of which both must be right. A forger has to break curves and hashes.
    !! For what must hold for years, such as releases of programs. The text says itself what it is for.
    use fortcrypt_ed25519, only: ed25519_public, ed25519_sign, ed25519_verify
    use fortcrypt_slhdsa, only: slhdsa_public, slhdsa_sign, slhdsa_verify, SLHDSA_SIGNATURE
    implicit none
    private

    public :: double_public, double_sign, double_verify

    integer, parameter, public :: DOUBLE_RANDOM = 80, DOUBLE_SECRET = 96, DOUBLE_OPEN = 64
    integer, parameter, public :: DOUBLE_SIGNATURE = 64 + SLHDSA_SIGNATURE

contains

    subroutine double_public(random, secret, open)
        !! Each key has the part for Ed25519 first.
        character(len=DOUBLE_RANDOM), intent(in) :: random
        character(len=DOUBLE_SECRET), intent(out) :: secret
        character(len=DOUBLE_OPEN), intent(out) :: open
        secret(1:32) = random(1:32)
        call ed25519_public(random(1:32), open(1:32))
        call slhdsa_public(random(33:80), secret(33:96), open(33:64))
    end subroutine double_public

    subroutine double_sign(secret, message, signature)
        character(len=DOUBLE_SECRET), intent(in) :: secret
        character(len=*), intent(in) :: message
        character(len=DOUBLE_SIGNATURE), intent(out) :: signature
        call ed25519_sign(secret(1:32), message, signature(1:64))
        call slhdsa_sign(secret(33:96), message, signature(65:))
    end subroutine double_sign

    logical function double_verify(open, message, signature) result(is_valid)
        character(len=*), intent(in) :: open, message, signature
        is_valid = len(open) == DOUBLE_OPEN .and. len(signature) == DOUBLE_SIGNATURE
        if (is_valid) is_valid = ed25519_verify(open(1:32), message, signature(1:64))
        if (is_valid) is_valid = slhdsa_verify(open(33:64), message, signature(65:))
    end function double_verify
end module fortcrypt_double
