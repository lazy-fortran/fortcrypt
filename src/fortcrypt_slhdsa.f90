module fortcrypt_slhdsa
    !! Signatures that rest on SHA-256 alone and so also hold against quantum computers: SLH-DSA-SHA2-128s (FIPS 205).
    !! An open key has 32 bytes, a secret one 64 and a signature 7856. Signing takes about two million hashes.
    use, intrinsic :: iso_fortran_env, only: int64
    use fortcrypt_bytes, only: be, same, wipe
    use fortcrypt_hmac, only: hmac
    use fortcrypt_rsa, only: mask_text
    use fortcrypt_sha2, only: sha2_t, sha2_start, sha2_add, sha2_end, sha2_hash
    implicit none
    private

    public :: slhdsa_public, slhdsa_sign, slhdsa_verify

    integer, parameter, public :: SLHDSA_SIGNATURE = 7856
    integer, parameter :: N = 16                    ! bytes of a hash
    integer, parameter :: LAYERS = 7, HEIGHT = 9    ! trees above each other and the height of each
    integer, parameter :: FORS_HEIGHT = 12, FORS_TREES = 14
    integer, parameter :: CHAINS = 35               ! 32 digits of 4 bits and 3 for their sum
    integer, parameter :: LAYER_BYTES = N*(CHAINS + HEIGHT)

    ! kinds of an address
    integer, parameter :: WOTS_HASH = 0, WOTS_KEY = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_SECRET = 5, FORS_SECRET = 6

    type :: address_t
        integer :: layer = 0
        integer(int64) :: tree = 0
        integer :: kind = 0, pair = 0, chain = 0, hash = 0      ! chain also for a height, hash also for an index
    end type address_t

contains

    ! ------ Interface

    subroutine slhdsa_public(random, secret, open)
        character(len=48), intent(in) :: random     ! two secret parts and one that becomes open
        character(len=64), intent(out) :: secret
        character(len=32), intent(out) :: open
        type(sha2_t) :: seed
        character(len=16) :: root
        character(len=N*HEIGHT) :: path
        type(address_t) :: a
        call start_seed(random(33:48), seed)
        a%layer = LAYERS - 1
        call merkle(seed, random(1:16), a, 0, HEIGHT, root, path)
        open = random(33:48)//root
        secret = random//root
    end subroutine slhdsa_public

    subroutine slhdsa_sign(secret, message, signature, random, context)
        !! Without `random` the same message always gets the same signature. Random bytes make attacks on the machine harder.
        !! A context of at most 255 bytes separates the uses of a key, and the check needs the same one.
        character(len=64), intent(in) :: secret
        character(len=*), intent(in) :: message
        character(len=SLHDSA_SIGNATURE), intent(out) :: signature
        character(len=16), intent(in), optional :: random
        character(len=*), intent(in), optional :: context
        character(len=16) :: extra, root
        character(len=:), allocatable :: whole
        character(len=32) :: tag
        character(len=N*HEIGHT) :: path
        type(sha2_t) :: seed
        type(address_t) :: a
        integer :: digits(FORS_TREES), leaf, i, at
        extra = secret(33:48)
        if (present(random)) extra = random
        call add_context(message, whole, context)
        call hmac(256, secret(17:32), extra//whole, tag)
        signature(1:N) = tag(1:N)
        call start_seed(secret(33:48), seed)
        call split_digest(tag(1:N), secret(33:64), whole, digits, a%tree, leaf)
        a%pair = leaf
        at = N
        do i = 1, FORS_TREES
            call fors_sign(seed, secret(1:16), a, i - 1, digits(i), signature(at + 1:at + N*(FORS_HEIGHT + 1)))
            at = at + N*(FORS_HEIGHT + 1)
        end do
        root = fors_root(seed, signature(N + 1:at), digits, a)
        do i = 0, LAYERS - 1
            a%layer = i
            if (i > 0) then
                leaf = int(iand(a%tree, int(2**HEIGHT - 1, int64)))
                a%tree = shiftr(a%tree, HEIGHT)
            end if
            call wots_sign(seed, secret(1:16), a, leaf, root, signature(at + 1:at + N*CHAINS))
            call merkle(seed, secret(1:16), a, leaf, HEIGHT, root, path)
            signature(at + N*CHAINS + 1:at + LAYER_BYTES) = path
            at = at + LAYER_BYTES
        end do
        call wipe(tag)
    end subroutine slhdsa_sign

    subroutine add_context(message, whole, context)
        character(len=*), intent(in) :: message
        character(len=:), allocatable, intent(out) :: whole
        character(len=*), intent(in), optional :: context
        if (.not. present(context)) then
            whole = achar(0)//achar(0)//message
        else if (len(context) > 255) then
            error stop 'fortcrypt: a context has at most 255 bytes'
        else
            whole = achar(0)//char(len(context))//context//message
        end if
    end subroutine add_context

    logical function slhdsa_verify(open, message, signature, context) result(is_valid)
        character(len=*), intent(in) :: open, message, signature
        character(len=*), intent(in), optional :: context
        character(len=:), allocatable :: whole
        character(len=16) :: root
        type(sha2_t) :: seed
        type(address_t) :: a
        integer :: digits(FORS_TREES), leaf, i, at
        is_valid = .false.
        if (len(open) /= 32 .or. len(signature) /= SLHDSA_SIGNATURE) return
        call start_seed(open(1:16), seed)
        call add_context(message, whole, context)
        call split_digest(signature(1:N), open, whole, digits, a%tree, leaf)
        a%pair = leaf
        at = N + N*(FORS_HEIGHT + 1)*FORS_TREES
        root = fors_root(seed, signature(N + 1:at), digits, a)
        do i = 0, LAYERS - 1
            a%layer = i
            if (i > 0) then
                leaf = int(iand(a%tree, int(2**HEIGHT - 1, int64)))
                a%tree = shiftr(a%tree, HEIGHT)
            end if
            root = tree_root(seed, signature(at + 1:at + LAYER_BYTES), a, leaf, root)
            at = at + LAYER_BYTES
        end do
        is_valid = same(root, open(17:32))
    end function slhdsa_verify

    subroutine split_digest(r, open, message, digits, tree, leaf)
        !! The hash of the message says which leaves sign it: 14 numbers of 12 bits, 54 bits for the tree, 9 for its leaf.
        character(len=16), intent(in) :: r
        character(len=32), intent(in) :: open
        character(len=*), intent(in) :: message
        integer, intent(out) :: digits(FORS_TREES), leaf
        integer(int64), intent(out) :: tree
        character(len=32) :: inner
        character(len=30) :: digest
        integer :: i
        call sha2_hash(256, r//open//message, inner)
        digest = mask_text(256, r//open(1:16)//inner, 30)
        do i = 1, FORS_TREES
            digits(i) = number_at(digest, 12*(i - 1), 12)
        end do
        tree = 0
        do i = 22, 28
            tree = ior(shiftl(tree, 8), int(iachar(digest(i:i)), int64))
        end do
        tree = iand(tree, 18014398509481983_int64)
        leaf = iand(256*iachar(digest(29:29)) + iachar(digest(30:30)), 2**HEIGHT - 1)
    end subroutine split_digest

    pure integer function number_at(text, bit, bits)
        character(len=*), intent(in) :: text
        integer, intent(in) :: bit, bits
        integer :: i
        number_at = 0
        do i = bit, bit + bits - 1
            number_at = 2*number_at + iand(shiftr(iachar(text(i/8 + 1:i/8 + 1)), 7 - modulo(i, 8)), 1)
        end do
    end function number_at

    ! ------ Hashes

    subroutine start_seed(open_seed, seed)          ! the first block is the same for all hashes
        character(len=16), intent(in) :: open_seed
        type(sha2_t), intent(out) :: seed
        call sha2_start(seed, 256)
        call sha2_add(seed, open_seed//repeat(achar(0), 48))
    end subroutine start_seed

    function hashed(seed, a, text) result(r)
        type(sha2_t), intent(in) :: seed
        type(address_t), intent(in) :: a
        character(len=*), intent(in) :: text
        character(len=N) :: r
        character(len=32) :: digest
        type(sha2_t) :: state
        state = seed
        call sha2_add(state, be(int(a%layer, int64), 1)//be(a%tree, 8)//be(int(a%kind, int64), 1)//be(int(a%pair, int64), 4) &
            //be(int(a%chain, int64), 4)//be(int(a%hash, int64), 4))
        call sha2_add(state, text)
        call sha2_end(state, digest)
        r = digest(1:N)
    end function hashed

    ! ------ One-time signatures in chains (WOTS+)

    pure function chain_digits(message) result(digits)
        character(len=N), intent(in) :: message
        integer :: digits(CHAINS), rest
        integer :: i
        do i = 1, 32
            digits(i) = number_at(message, 4*(i - 1), 4)
        end do
        rest = sum(15 - digits(1:32))
        digits(33:35) = [rest/256, modulo(rest/16, 16), modulo(rest, 16)]
    end function chain_digits

    function chained(seed, a, chain, from, to, start) result(x)
        type(sha2_t), intent(in) :: seed
        type(address_t), intent(in) :: a
        integer, intent(in) :: chain, from, to
        character(len=N), intent(in) :: start
        character(len=N) :: x
        type(address_t) :: b
        integer :: i
        b = address_t(a%layer, a%tree, WOTS_HASH, a%pair, chain, 0)
        x = start
        do i = from, to - 1
            b%hash = i
            x = hashed(seed, b, x)
        end do
    end function chained

    subroutine wots_sign(seed, secret, above, leaf, message, signature)
        type(sha2_t), intent(in) :: seed
        character(len=16), intent(in) :: secret, message
        type(address_t), intent(in) :: above
        integer, intent(in) :: leaf
        character(len=N*CHAINS), intent(out) :: signature
        type(address_t) :: a
        integer :: digits(CHAINS), i
        digits = chain_digits(message)
        do i = 1, CHAINS
            a = address_t(above%layer, above%tree, WOTS_SECRET, leaf, i - 1, 0)
            signature(N*(i - 1) + 1:N*i) = chained(seed, a, i - 1, 0, digits(i), hashed(seed, a, secret))
        end do
    end subroutine wots_sign

    ! ------ Trees

    function leaf_hash(seed, secret, a, i) result(node)
        !! Leaf i of a tree of one-time keys, or of the trees of FORS, by the kind of the address.
        type(sha2_t), intent(in) :: seed
        character(len=16), intent(in) :: secret
        type(address_t), intent(in) :: a
        integer, intent(in) :: i
        character(len=N) :: node
        character(len=N*CHAINS) :: ends
        type(address_t) :: b
        integer :: k
        if (a%kind == FORS_TREE) then
            node = hashed(seed, address_t(a%layer, a%tree, FORS_SECRET, a%pair, 0, i), secret)
            node = hashed(seed, address_t(a%layer, a%tree, FORS_TREE, a%pair, 0, i), node)
            return
        end if
        do k = 1, CHAINS
            b = address_t(a%layer, a%tree, WOTS_SECRET, i, k - 1, 0)
            ends(N*(k - 1) + 1:N*k) = chained(seed, b, k - 1, 0, 15, hashed(seed, b, secret))
        end do
        node = hashed(seed, address_t(a%layer, a%tree, WOTS_KEY, i, 0, 0), ends)
    end function leaf_hash

    subroutine merkle(seed, secret, above, chosen, height, root, path, first)
        !! Root of the tree over 2**height leaves from `first` on, and the neighbours on the way from leaf `chosen` to it.
        type(sha2_t), intent(in) :: seed
        character(len=16), intent(in) :: secret
        type(address_t), intent(in) :: above
        integer, intent(in) :: chosen, height
        character(len=N), intent(out) :: root
        character(len=*), intent(out) :: path
        integer, intent(in), optional :: first
        character(len=N) :: nodes(0:2**height - 1)
        type(address_t) :: a
        integer :: i, k, start
        start = 0
        if (present(first)) start = first
        a = above
        !$omp parallel do default(none) shared(nodes, seed, secret, a, start, height)
        do i = 0, 2**height - 1
            nodes(i) = leaf_hash(seed, secret, a, start + i)
        end do
        !$omp end parallel do
        if (a%kind /= FORS_TREE) a = address_t(a%layer, a%tree, TREE, 0, 0, 0)
        do k = 0, height - 1
            i = ieor(shiftr(chosen, k), 1)
            path(N*k + 1:N*(k + 1)) = nodes(i)
            a%chain = k + 1
            do i = 0, 2**(height - k - 1) - 1
                a%hash = shiftr(start, k + 1) + i
                nodes(i) = hashed(seed, a, nodes(2*i)//nodes(2*i + 1))
            end do
        end do
        root = nodes(0)
    end subroutine merkle

    function climbed(seed, start, leaf, index, path) result(node)
        !! The root above a leaf. `index` is its number in all trees of this height.
        type(sha2_t), intent(in) :: seed
        type(address_t), intent(in) :: start
        character(len=N), intent(in) :: leaf
        integer, intent(in) :: index
        character(len=*), intent(in) :: path
        character(len=N) :: node, other
        type(address_t) :: a
        integer :: k
        a = start
        node = leaf
        do k = 0, len(path)/N - 1
            other = path(N*k + 1:N*(k + 1))
            a%chain = k + 1
            a%hash = shiftr(index, k + 1)
            if (btest(index, k)) then
                node = hashed(seed, a, other//node)
            else
                node = hashed(seed, a, node//other)
            end if
        end do
    end function climbed

    function tree_root(seed, signature, above, leaf, message) result(root)
        !! The root that a signature with a one-time key belongs to.
        type(sha2_t), intent(in) :: seed
        character(len=LAYER_BYTES), intent(in) :: signature
        type(address_t), intent(in) :: above
        integer, intent(in) :: leaf
        character(len=N), intent(in) :: message
        character(len=N) :: root
        character(len=N*CHAINS) :: ends
        type(address_t) :: a
        integer :: digits(CHAINS), i
        digits = chain_digits(message)
        a = address_t(above%layer, above%tree, WOTS_KEY, leaf, 0, 0)
        do i = 1, CHAINS
            ends(N*(i - 1) + 1:N*i) = chained(seed, a, i - 1, digits(i), 15, signature(N*(i - 1) + 1:N*i))
        end do
        root = hashed(seed, a, ends)
        a = address_t(above%layer, above%tree, TREE, 0, 0, 0)
        root = climbed(seed, a, root, leaf, signature(N*CHAINS + 1:))
    end function tree_root

    ! ------ Few-time signatures (FORS)

    subroutine fors_sign(seed, secret, above, number, digit, signature)
        type(sha2_t), intent(in) :: seed
        character(len=16), intent(in) :: secret
        type(address_t), intent(in) :: above
        integer, intent(in) :: number, digit
        character(len=N*(FORS_HEIGHT + 1)), intent(out) :: signature
        type(address_t) :: a
        character(len=N) :: root
        integer :: first
        first = number*2**FORS_HEIGHT
        a = address_t(0, above%tree, FORS_SECRET, above%pair, 0, first + digit)
        signature(1:N) = hashed(seed, a, secret)
        a%kind = FORS_TREE
        call merkle(seed, secret, a, digit, FORS_HEIGHT, root, signature(N + 1:), first)
    end subroutine fors_sign

    function fors_root(seed, signature, digits, above) result(key)
        type(sha2_t), intent(in) :: seed
        character(len=*), intent(in) :: signature
        integer, intent(in) :: digits(FORS_TREES)
        type(address_t), intent(in) :: above
        character(len=N) :: key, node
        character(len=N*FORS_TREES) :: roots
        type(address_t) :: a
        integer :: at, i, index
        do i = 1, FORS_TREES
            at = N*(FORS_HEIGHT + 1)*(i - 1)
            index = (i - 1)*2**FORS_HEIGHT + digits(i)
            a = address_t(0, above%tree, FORS_TREE, above%pair, 0, index)
            node = hashed(seed, a, signature(at + 1:at + N))
            roots(N*(i - 1) + 1:N*i) = climbed(seed, a, node, index, signature(at + N + 1:at + N*(FORS_HEIGHT + 1)))
        end do
        key = hashed(seed, address_t(0, above%tree, FORS_ROOTS, above%pair, 0, 0), roots)
    end function fors_root

end module fortcrypt_slhdsa
