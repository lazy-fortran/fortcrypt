program timing
    !! Finds branches and addresses that depend on secrets. The secrets are memory that nobody has written, and valgrind
    !! reports each branch and each address that depends on such memory. `run` beside this file starts it.
    !! With an argument, a comparison that ends at the first difference follows, which valgrind has to report.
    use fortcrypt
    implicit none
    character(len=:), allocatable :: secret, text
    character(len=97) :: open
    character(len=32) :: other, shared
    character(len=48) :: shared384
    character(len=64) :: signature, hash
    character(len=16) :: tag
    character(len=SLHDSA_SIGNATURE) :: long
    type(gcm_t) :: state
    type(curve_t) :: curve
    integer :: i, bits
    logical :: is_valid

    allocate (character(len=64) :: secret)
    allocate (character(len=1000) :: text)
    do i = 1, 32
        other(i:i) = char(7*i)
    end do
    do bits = 256, 512, 128
        call sha2_hash(bits, secret, hash)
        call hmac(bits, secret, text, hash)
        call hkdf_expand(bits, secret(1:bits/8), 'label', hash)
    end do
    call chacha_seal(secret(1:32), other(1:12), other, text, tag)
    call gcm_start(state, secret(1:16))
    call gcm_seal(state, other(1:12), other, text, tag)
    call gcm_start(state, secret(1:32))
    call gcm_seal(state, other(1:12), other, text, tag)
    call x25519(secret(1:32), other, shared, is_valid)
    call ed25519_sign(secret(1:32), other, signature)
    call curve_start(curve, 256)
    call curve_public(curve, other, open(1:65), is_valid)
    call curve_shared(curve, secret(1:32), open(1:65), shared, is_valid)
    call curve_start(curve, 384)
    call curve_public(curve, other//other(1:16), open, is_valid)
    call curve_shared(curve, secret(1:48), open, shared384, is_valid)
    if (command_argument_count() > 0) then
        call slhdsa_sign(secret, other, long)           ! which leaves sign is open, but valgrind cannot know it
        if (secret(1:32) == other) print *, 'equal'
    end if
end program timing
