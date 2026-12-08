// Package circuits holds the day proofs (a chain of batch proofs plus a close proof) and the range (card) proof.
package circuits

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/permutation/poseidon2"
	"github.com/consensys/gnark/std/rangecheck"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

func init() {
	solver.RegisterHint(GeqHint, DivModHint)
}

// signed reads a field element as a signed integer (values above p/2 are negative).
func signed(field, x *big.Int) *big.Int {
	half := new(big.Int).Rsh(field, 1)
	if x.Cmp(half) > 0 {
		return new(big.Int).Sub(x, field)
	}
	return new(big.Int).Set(x)
}

// GeqHint returns 1 if a >= b as signed integers.
func GeqHint(field *big.Int, in, out []*big.Int) error {
	if signed(field, in[0]).Cmp(signed(field, in[1])) >= 0 {
		out[0].SetUint64(1)
	} else {
		out[0].SetUint64(0)
	}
	return nil
}

// DivModHint returns floor(a/b), a mod b for non-negative a, b>0.
func DivModHint(_ *big.Int, in, out []*big.Int) error {
	if in[1].Sign() == 0 {
		return fmt.Errorf("division by zero")
	}
	out[0].DivMod(in[0], in[1], out[1])
	return nil
}

type gadgets struct {
	api  frontend.API
	rc   frontend.Rangechecker
	perm *poseidon2.Permutation
}

func newGadgets(api frontend.API) (*gadgets, error) {
	perm, err := poseidon2.NewPoseidon2(api)
	if err != nil {
		return nil, err
	}
	return &gadgets{api: api, rc: rangecheck.New(api), perm: perm}, nil
}

func (g *gadgets) compress(a, b frontend.Variable) frontend.Variable { return g.perm.Compress(a, b) }

func (g *gadgets) hash(xs ...frontend.Variable) frontend.Variable {
	var st frontend.Variable = 0
	for _, x := range xs {
		st = g.compress(st, x)
	}
	return st
}

func (g *gadgets) check(v frontend.Variable, bits int) { g.rc.Check(v, bits) }

// geq returns 1 iff a >= b, for signed a, b with |a-b| < 2^bits. A wrong hint makes the checked difference
// negative, i.e. a field element far above 2^bits, so the range check fails.
func (g *gadgets) geq(a, b frontend.Variable, bits int) frontend.Variable {
	api := g.api
	res, err := api.Compiler().NewHint(GeqHint, 1, a, b)
	if err != nil {
		panic(err)
	}
	ge := res[0]
	api.AssertIsBoolean(ge)
	t := api.Sub(a, b)
	// ge=1: t ; ge=0: -t-1
	diff := api.Sub(api.Mul(ge, api.Add(api.Mul(t, 2), 1)), api.Add(t, 1))
	g.check(diff, bits)
	return ge
}

func (g *gadgets) max(a, b frontend.Variable, bits int) frontend.Variable {
	ge := g.geq(a, b, bits)
	return g.api.Add(b, g.api.Mul(ge, g.api.Sub(a, b)))
}

func (g *gadgets) min(a, b frontend.Variable, bits int) frontend.Variable {
	ge := g.geq(a, b, bits)
	return g.api.Add(a, g.api.Mul(ge, g.api.Sub(b, a)))
}

// sel returns x if c==1 else y (c boolean).
func (g *gadgets) sel(c, x, y frontend.Variable) frontend.Variable {
	return g.api.Add(y, g.api.Mul(c, g.api.Sub(x, y)))
}

// assertIf asserts a == b when c == 1.
func (g *gadgets) assertIf(c, a, b frontend.Variable) {
	g.api.AssertIsEqual(g.api.Mul(c, g.api.Sub(a, b)), 0)
}

// unrealized = (1-2*short) * (price*m - c)
func (g *gadgets) unrealized(short, m, c, price frontend.Variable) frontend.Variable {
	api := g.api
	v := api.Sub(api.Mul(price, m), c)
	return api.Sub(v, api.Mul(api.Mul(short, 2), v))
}

var (
	pow48  = pnl.Pow48
	pow49  = pnl.Pow49
	pow72  = pnl.Pow72
	pow96  = pnl.Pow96
	pow137 = pnl.Pow137
	pow160 = pnl.Pow160
	pow240 = pnl.Pow240
)

func constOf(e interface{ BigInt(*big.Int) *big.Int }) *big.Int {
	var b big.Int
	e.BigInt(&b)
	return &b
}

var (
	tagState   = constOf(&pnl.TagState)
	tagCarry   = constOf(&pnl.TagCarry)
	tagSummary = constOf(&pnl.TagSummary)
)

// zeroHashes of the events tree, as constants.
var zeroHashes = func() []*big.Int {
	out := make([]*big.Int, pnl.EventsDepth+1)
	for i := range out {
		z := pnl.ZeroHash(i)
		out[i] = pnl.BigOf(z)
	}
	return out
}()

// subtreeRoot hashes a power-of-two layer down to its root.
func (g *gadgets) subtreeRoot(leaves []frontend.Variable) frontend.Variable {
	layer := leaves
	for len(layer) > 1 {
		next := make([]frontend.Variable, len(layer)/2)
		for i := range next {
			next[i] = g.compress(layer[2*i], layer[2*i+1])
		}
		layer = next
	}
	return layer[0]
}
