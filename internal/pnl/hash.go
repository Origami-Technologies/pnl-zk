package pnl

import (
	"crypto/sha256"
	"encoding/binary"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
)

// Poseidon2 (width 2, rF=6, rP=50, x^5) compression from gnark-crypto; the circuits use the same parameters through
// gnark std/permutation/poseidon2, so native and in-circuit digests agree.
var compressor = poseidon2.NewCompressor(poseidon2.NewDefaultPermutation())

func Compress(l, r fr.Element) fr.Element {
	var out fr.Element
	compressor.CompressField(&out, &l, &r)
	return out
}

// Hash is Merkle-Damgard over the compression with a zero IV, one field element per block. Every call site hashes
// a fixed number of elements and the first one is a domain tag, so no length padding is needed.
func Hash(xs ...fr.Element) fr.Element {
	var st fr.Element
	for _, x := range xs {
		st = Compress(st, x)
	}
	return st
}

var fieldModulus = fr.Modulus()

// Fr maps a (possibly negative) integer into the field.
func Fr(x *big.Int) fr.Element {
	var e fr.Element
	v := new(big.Int).Mod(x, fieldModulus)
	e.SetBigInt(v)
	return e
}

func FrU(x uint64) fr.Element {
	var e fr.Element
	e.SetUint64(x)
	return e
}

func BigOf(e fr.Element) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

// SymbolID is the public id of an exchange symbol in the price table and in leaves: the first 47 bits of
// SHA-256 of its internal name (`BASE-QUOTE`, case-sensitive). A verifier rebuilds the table from the names alone;
// a collision inside one exchange's table is detected when the table is built.
func SymbolID(symbol string) uint64 {
	h := sha256.Sum256([]byte(symbol))
	return binary.BigEndian.Uint64(h[:8]) >> 17
}

// ZeroHashes[k] is the root of an all-zero subtree of height k (empty leaves are 0).
func ZeroHashes(depth int) []fr.Element {
	z := make([]fr.Element, depth+1)
	for k := 1; k <= depth; k++ {
		z[k] = Compress(z[k-1], z[k-1])
	}
	return z
}

var zeroHashes = ZeroHashes(EventsDepth)

// ZeroHash is the root of an empty subtree of height k (k <= EventsDepth).
func ZeroHash(k int) fr.Element { return zeroHashes[k] }

// MerkleRoot of a leaf layer padded with zero leaves to a power of two, then lifted to `depth` with empty subtrees.
func MerkleRoot(leaves []fr.Element, depth int) fr.Element {
	layer := padPow2(leaves)
	h := 0
	for len(layer) > 1 {
		next := make([]fr.Element, len(layer)/2)
		for i := range next {
			next[i] = Compress(layer[2*i], layer[2*i+1])
		}
		layer = next
		h++
	}
	root := layer[0]
	for ; h < depth; h++ {
		root = Compress(root, zeroHashes[h])
	}
	return root
}

// SubtreeRoot is the root of a full layer of 2^k leaves.
func SubtreeRoot(leaves []fr.Element) fr.Element {
	layer := append([]fr.Element(nil), leaves...)
	for len(layer) > 1 {
		next := make([]fr.Element, len(layer)/2)
		for i := range next {
			next[i] = Compress(layer[2*i], layer[2*i+1])
		}
		layer = next
	}
	return layer[0]
}

func padPow2(xs []fr.Element) []fr.Element {
	n := 1
	for n < len(xs) {
		n *= 2
	}
	out := make([]fr.Element, n)
	copy(out, xs)
	return out
}

// MerklePath returns siblings bottom-up for leaf idx in a tree of 2^depth leaves (missing leaves are 0).
func MerklePath(leaves []fr.Element, depth, idx int) []fr.Element {
	layer := padPow2(leaves)
	path := make([]fr.Element, depth)
	h := 0
	for ; len(layer) > 1; h++ {
		path[h] = layer[idx^1]
		next := make([]fr.Element, len(layer)/2)
		for i := range next {
			next[i] = Compress(layer[2*i], layer[2*i+1])
		}
		layer = next
		idx >>= 1
	}
	for ; h < depth; h++ {
		path[h] = zeroHashes[h]
	}
	return path
}

// BatchPath returns the siblings from the root of batch j's subtree (height log2(b)) up to the events root, for a
// day whose leaves are `leaves` (len <= 2^EventsDepth). Subtrees are computed once per level, not per leaf.
func BatchPath(leaves []fr.Element, b, j int) []fr.Element {
	k := log2(b)
	// roots of all subtrees of height k
	nSub := (len(leaves) + b - 1) / b
	layer := make([]fr.Element, nSub)
	for i := range layer {
		lo, hi := i*b, min((i+1)*b, len(leaves))
		chunk := make([]fr.Element, b)
		copy(chunk, leaves[lo:hi])
		layer[i] = SubtreeRoot(chunk)
	}
	path := make([]fr.Element, EventsDepth-k)
	idx := j
	for h := k; h < EventsDepth; h++ {
		sib := idx ^ 1
		if sib < len(layer) {
			path[h-k] = layer[sib]
		} else {
			path[h-k] = zeroHashes[h]
		}
		next := make([]fr.Element, (len(layer)+1)/2)
		for i := range next {
			l := layer[2*i]
			r := zeroHashes[h]
			if 2*i+1 < len(layer) {
				r = layer[2*i+1]
			}
			next[i] = Compress(l, r)
		}
		layer = next
		idx >>= 1
	}
	return path
}

// EventsRoot is the root of the day's depth-20 events tree.
func EventsRoot(events []Event) fr.Element {
	leaves := make([]fr.Element, len(events))
	for i, e := range events {
		leaves[i] = e.Leaf()
	}
	return MerkleRoot(leaves, EventsDepth)
}

// DayRoot is what gets anchored for the account-day: H(events root, equity leaf).
func DayRoot(eventsRoot, equityLeaf fr.Element) fr.Element { return Compress(eventsRoot, equityLeaf) }

func log2(n int) int {
	k := 0
	for 1<<k < n {
		k++
	}
	return k
}

// Log2 of a power of two.
func Log2(n int) int { return log2(n) }
