package circuits

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

const testCap = 4

// summaries re-runs the days as one chain after edit, so an edited input still links day to day.
func summaries(t *testing.T, days []*pnl.DayInput, edit func(*pnl.DayInput)) []*pnl.Summary {
	t.Helper()
	var out []*pnl.Summary
	var prev *pnl.DayResult
	for _, in := range days {
		if edit != nil {
			edit(in)
		}
		if prev != nil {
			in.Start, in.Prev = prev.End, prev.Summary
		}
		prev = run(t, in)
		out = append(out, prev.Summary)
	}
	return out
}

func salts(n int) []fr.Element {
	out := make([]fr.Element, n)
	for i := range out {
		out[i] = pnl.FrU(uint64(7000 + i))
	}
	return out
}

func segments(t *testing.T, days []*pnl.Summary) []pnl.CardSegment {
	t.Helper()
	segs, err := pnl.CardSegments(days, testCap, salts((len(days)-1)/testCap))
	if err != nil {
		t.Fatal(err)
	}
	return segs
}

func assign(t *testing.T, seg pnl.CardSegment) *CardCircuit {
	t.Helper()
	a, err := CardAssignment(&seg, testCap)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func cardSolved(a *CardCircuit) error { return solved(NewCardCircuit(testCap), a) }

func TestCardSegmentsMatchReference(t *testing.T) {
	sums := summaries(t, synthDays(t, pnl.SynthConfig{Seed: 21, Days: 12, FillsPerDay: 30, Symbols: 6, Universe: 10,
		LateFraction: 0.1, B: 64, EmptyDays: []int{7}}), nil)
	sawNeg, sawLate := false, false
	for _, r := range [][2]int{{0, 4}, {1, 8}, {2, 12}, {5, 12}, {0, 3}} {
		part := sums[r[0]:r[1]]
		want, err := pnl.ComposeCard(part)
		if err != nil {
			t.Fatal(err)
		}
		segs := segments(t, part)
		var carry frontend.Variable = 0
		for k, seg := range segs {
			a := assign(t, seg)
			if err := cardSolved(a); err != nil {
				t.Fatalf("days %v segment %d/%d: %v", r, k, len(segs), err)
			}
			if k > 0 && a.CarryIn.(*big.Int).Cmp(carry.(*big.Int)) != 0 || k == 0 && a.CarryIn != 0 {
				t.Fatalf("days %v segment %d does not continue the previous carry", r, k)
			}
			if !seg.Final {
				carry = a.CarryOut
				continue
			}
			got := new(big.Int).Set(a.PnlAbs.(*big.Int))
			if a.PnlNeg == 1 {
				got.Neg(got)
			}
			if got.Cmp(want.PnL) != 0 || a.DD.(*big.Int).Cmp(want.DD) != 0 ||
				a.MaxEq.(*big.Int).Cmp(want.MaxEq) != 0 || a.NLate != want.NLate {
				t.Fatalf("days %v: card %v/%v/%v/%v, one-shot reference %+v", r, got, a.DD, a.MaxEq, a.NLate, want)
			}
			sawNeg = sawNeg || want.PnL.Sign() < 0
			sawLate = sawLate || want.NLate > 0
		}
	}
	if !sawNeg || !sawLate {
		t.Fatalf("cases do not cover a negative PnL (%v) and late events (%v)", sawNeg, sawLate)
	}
}

func TestCardWithoutEquity(t *testing.T) {
	sums := summaries(t, synthDays(t, pnl.SynthConfig{Seed: 5, Days: 6, FillsPerDay: 20, Symbols: 4, Universe: 6,
		B: 32}), func(in *pnl.DayInput) { in.MaxEquity = new(big.Int) })
	for _, seg := range segments(t, sums) {
		a := assign(t, seg)
		if err := cardSolved(a); err != nil {
			t.Fatal(err)
		}
		if seg.Final && a.MaxEq.(*big.Int).Sign() != 0 {
			t.Fatal("max equity must be 0")
		}
	}
}

func TestCardRefuses(t *testing.T) {
	sums := summaries(t, synthDays(t, pnl.SynthConfig{Seed: 8, Days: 10, FillsPerDay: 20, Symbols: 4, Universe: 6,
		LateFraction: 0.1, B: 32}), nil)
	segs := segments(t, sums) // 4 + 4 + 2
	other := salts(3)[2]
	cases := map[string]func() *CardCircuit{
		"carry of another segment": func() *CardCircuit {
			a := assign(t, segs[1])
			in := *segs[1].In
			in.Salt = other
			a.CarryIn = fv(in.Hash())
			return a
		},
		"carry values changed under the same hash": func() *CardCircuit {
			a := assign(t, segs[1])
			a.InCarry.Peak = sv(new(big.Int).Sub(segs[1].In.Peak, big.NewInt(1)))
			return a
		},
		"day gap between segments": func() *CardCircuit {
			seg := pnl.CardSegment{Days: sums[5:8], In: segs[0].Out, Final: true}
			seg.Out = pnl.ContinueCard(seg.In, seg.Days, fr.Element{})
			return assign(t, seg)
		},
		"wrong last end state": func() *CardCircuit {
			in := *segs[0].Out
			in.LastEndStateHash = pnl.FrU(1)
			seg := segs[1]
			seg.In = &in
			return assign(t, seg)
		},
		"another account tag": func() *CardCircuit {
			a := assign(t, segs[2])
			a.AccountTag = 12345
			return a
		},
		"final without values": func() *CardCircuit {
			a := assign(t, segs[2])
			a.PnlNeg, a.PnlAbs, a.DD, a.MaxEq, a.NLate = 0, 0, 0, 0, 0
			return a
		},
		"final with a carry out": func() *CardCircuit {
			a := assign(t, segs[2])
			a.CarryOut = fv(segs[2].Out.Hash())
			return a
		},
		"non-final revealing values": func() *CardCircuit {
			a := assign(t, segs[1])
			card := segs[1].Out.Card()
			a.DD, a.MaxEq, a.NLate = sv(card.DD), sv(card.MaxEq), card.NLate
			return a
		},
		"non-final without a carry out": func() *CardCircuit {
			a := assign(t, segs[1])
			a.CarryOut = 0
			return a
		},
		"negative zero PnL": func() *CardCircuit {
			a := assign(t, segs[1])
			a.PnlNeg = 1
			return a
		},
		"summary hash mismatch": func() *CardCircuit {
			a := assign(t, segs[0])
			a.SummaryHash[1] = fv(sums[2].Hash())
			return a
		},
		"hash past the last day": func() *CardCircuit {
			a := assign(t, segs[2])
			a.SummaryHash[3] = fv(sums[0].Hash())
			return a
		},
		"wrong day count": func() *CardCircuit {
			a := assign(t, segs[2])
			a.NDays = 3
			return a
		},
	}
	for _, seg := range segs {
		if err := cardSolved(assign(t, seg)); err != nil {
			t.Fatalf("honest segment rejected: %v", err)
		}
	}
	for name, mk := range cases {
		if cardSolved(mk()) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
