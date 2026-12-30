module fortcrypt_hmac
    !! HMAC (RFC 2104), HKDF (RFC 5869) and the key function of TLS 1.2 (RFC 5246, 5), each with SHA-2.
    use fortcrypt_bytes, only: wipe
    use fortcrypt_sha2, only: sha2_t, sha2_start, sha2_add, sha2_end, LONGEST_HASH
    implicit none
    private

    public :: hmac_start, hmac_add, hmac_end, hmac
    public :: hkdf_extract, hkdf_expand, prf_expand

    type, public :: hmac_t
        type(sha2_t) :: inner, outer
    end type hmac_t

contains

    subroutine hmac(bits, key, bytes, tag)
        integer, intent(in) :: bits
        character(len=*), intent(in) :: key, bytes
        character(len=*), intent(out) :: tag        ! at least bits/8 bytes
        type(hmac_t) :: state
        call hmac_start(state, bits, key)
        call hmac_add(state, bytes)
        call hmac_end(state, tag)
    end subroutine hmac

    subroutine hmac_start(state, bits, key)
        type(hmac_t), intent(out) :: state
        integer, intent(in) :: bits
        character(len=*), intent(in) :: key
        character(len=128) :: block, changed
        character(len=LONGEST_HASH) :: short
        integer :: i, room
        room = merge(64, 128, bits == 256)
        block = repeat(achar(0), len(block))
        if (len(key) > room) then
            call sha2_start(state%inner, bits)
            call sha2_add(state%inner, key)
            call sha2_end(state%inner, short)
            block(1:bits/8) = short
        else
            block(1:len(key)) = key
        end if
        do i = 1, room
            changed(i:i) = char(ieor(iachar(block(i:i)), 54))
        end do
        call sha2_start(state%inner, bits)
        call sha2_add(state%inner, changed(1:room))
        do i = 1, room
            changed(i:i) = char(ieor(iachar(block(i:i)), 92))
        end do
        call sha2_start(state%outer, bits)
        call sha2_add(state%outer, changed(1:room))
        call wipe(block)
        call wipe(changed)
        call wipe(short)
    end subroutine hmac_start

    subroutine hmac_add(state, bytes)
        type(hmac_t), intent(inout) :: state
        character(len=*), intent(in) :: bytes
        call sha2_add(state%inner, bytes)
    end subroutine hmac_add

    subroutine hmac_end(state, tag)
        type(hmac_t), intent(inout) :: state
        character(len=*), intent(out) :: tag
        character(len=LONGEST_HASH) :: digest
        call sha2_end(state%inner, digest)
        call sha2_add(state%outer, digest(1:state%inner%bits/8))
        call sha2_end(state%outer, digest)
        tag = digest(1:state%inner%bits/8)
        call wipe(digest)
    end subroutine hmac_end

    subroutine hkdf_extract(bits, salt, secret, key)
        integer, intent(in) :: bits
        character(len=*), intent(in) :: salt, secret
        character(len=*), intent(out) :: key        ! at least bits/8 bytes
        call hmac(bits, salt, secret, key)
    end subroutine hkdf_extract

    subroutine hkdf_expand(bits, key, info, output)
        !! Fills `output`, which has at most 255*bits/8 bytes.
        integer, intent(in) :: bits
        character(len=*), intent(in) :: key, info
        character(len=*), intent(out) :: output
        type(hmac_t) :: state
        character(len=LONGEST_HASH) :: part
        integer :: at, i, n
        n = bits/8
        if (len(output) > 255*n) error stop 'fortcrypt: HKDF gives at most 255 hashes'
        i = 0
        do at = 0, len(output) - 1, n
            i = i + 1
            call hmac_start(state, bits, key)
            if (i > 1) call hmac_add(state, part(1:n))
            call hmac_add(state, info//char(i))
            call hmac_end(state, part)
            output(at + 1:min(at + n, len(output))) = part
        end do
        call wipe(part)
    end subroutine hkdf_expand

    subroutine prf_expand(bits, secret, seed, output)
        !! PRF of TLS 1.2. `seed` begins with the label.
        integer, intent(in) :: bits
        character(len=*), intent(in) :: secret, seed
        character(len=*), intent(out) :: output
        character(len=LONGEST_HASH) :: a, part
        integer :: at, n
        n = bits/8
        call hmac(bits, secret, seed, a)
        do at = 0, len(output) - 1, n
            call hmac(bits, secret, a(1:n)//seed, part)
            output(at + 1:min(at + n, len(output))) = part
            call hmac(bits, secret, a(1:n), a)
        end do
        call wipe(a)
        call wipe(part)
    end subroutine prf_expand

end module fortcrypt_hmac
