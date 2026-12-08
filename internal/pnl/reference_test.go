package pnl

import (
	"errors"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

type fr0 = fr.Element

func lastMark(res *DayResult) map[uint64]*big.Int {
	marks := map[uint64]*big.Int{}
	for _, sl := range res.End.Slots {
		if sl.M.Sign() != 0 {
			marks[sl.ID] = sl.LP
		}
	}
	return marks
}

// The reference's netting must satisfy a cash-flow identity that uses no position logic at all:
// cumulative PnL = sells - buys - fees + funding + sum(net qty * end mark) - sum(opening qty * opening price).
func TestReferenceCashFlowIdentity(t *testing.T) {
	for seed := uint64(1); seed <= 12; seed++ {
		days, err := Synth(SynthConfig{Seed: seed, FirstDay: 20400, Days: 10, FillsPerDay: 120, Symbols: 40,
			Universe: 60, LateFraction: 0.05, B: 64, Opening: 5})
		if err != nil {
			t.Fatal(err)
		}
		cash := new(big.Int)
		net := map[uint64]*big.Int{}
		for _, sl := range days[0].Start.Slots {
			if sl.M.Sign() == 0 {
				continue
			}
			q := new(big.Int).Set(sl.M)
			if sl.Short {
				q.Neg(q)
			}
			net[sl.ID] = q
			cash.Sub(cash, new(big.Int).Mul(q, sl.LP))
		}
		var last *DayResult
		for _, in := range days {
			for _, ev := range in.Events {
				amt := new(big.Int).Mul(ev.Amt, AmtToMoneyBig)
				if ev.AmtNeg {
					amt.Neg(amt)
				}
				if ev.IsFunding {
					cash.Add(cash, amt)
					continue
				}
				cash.Sub(cash, amt)
				pq := new(big.Int).Mul(ev.Price, ev.Qty)
				if net[ev.SymbolID] == nil {
					net[ev.SymbolID] = new(big.Int)
				}
				if ev.Buy {
					cash.Sub(cash, pq)
					net[ev.SymbolID].Add(net[ev.SymbolID], ev.Qty)
				} else {
					cash.Add(cash, pq)
					net[ev.SymbolID].Sub(net[ev.SymbolID], ev.Qty)
				}
			}
			if last, err = RunDay(in); err != nil {
				t.Fatal(err)
			}
		}
		marks := lastMark(last)
		for id, n := range net {
			if n.Sign() != 0 {
				cash.Add(cash, new(big.Int).Mul(n, marks[id]))
			}
		}
		if cash.Cmp(last.Summary.EndCum) != 0 {
			t.Fatalf("seed %d: cash-flow PnL %v != reference %v", seed, cash, last.Summary.EndCum)
		}
	}
}

// Drawdown composed from day summaries must equal the drawdown of the concatenated event-level curve, for every
// sub-range.
func TestDrawdownComposition(t *testing.T) {
	days, err := Synth(SynthConfig{Seed: 3, FirstDay: 20400, Days: 20, FillsPerDay: 60, Symbols: 6, Universe: 30,
		LateFraction: 0.05, B: 32, EmptyDays: []int{4, 5}})
	if err != nil {
		t.Fatal(err)
	}
	var sums []*Summary
	var curves [][]*big.Int
	for _, in := range days {
		res, err := RunDayCurve(in)
		if err != nil {
			t.Fatal(err)
		}
		sums = append(sums, res.Summary)
		curves = append(curves, res.Curve)
	}
	for a := 0; a < len(days); a++ {
		for b := a; b < len(days); b++ {
			card, err := ComposeCard(sums[a : b+1])
			if err != nil {
				t.Fatal(err)
			}
			peak, dd := new(big.Int).Set(curves[a][0]), new(big.Int)
			for d := a; d <= b; d++ {
				for _, v := range curves[d] {
					peak = maxBig(peak, v)
					dd = maxBig(dd, new(big.Int).Sub(peak, v))
				}
			}
			if dd.Cmp(card.DD) != 0 {
				t.Fatalf("range %d..%d: composed dd %v != curve dd %v", a, b, card.DD, dd)
			}
		}
	}
}

// The day root and the PnL do not depend on the batch size the day is proven with.
func TestBatchSizeInvariance(t *testing.T) {
	days, err := Synth(SynthConfig{Seed: 9, FirstDay: 20400, Days: 3, FillsPerDay: 300, Symbols: 12, Universe: 20,
		LateFraction: 0.1, B: 256})
	if err != nil {
		t.Fatal(err)
	}
	for d, in := range days {
		base, err := RunDay(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range []int{16, 64, 1024} {
			alt := *in
			alt.B, alt.Plan = b, nil
			alt.CarrySalts = make([]fr0, NBatches(len(in.Events), b))
			res, err := RunDay(&alt)
			if err != nil {
				t.Fatal(err)
			}
			if res.DayRoot != base.DayRoot || res.Summary.EndCum.Cmp(base.Summary.EndCum) != 0 ||
				res.Summary.DayDD.Cmp(base.Summary.DayDD) != 0 {
				t.Fatalf("day %d: batch size %d changes the result", d, b)
			}
		}
	}
}

func TestBatchPathMatchesTree(t *testing.T) {
	days, err := Synth(SynthConfig{Seed: 4, FirstDay: 20400, Days: 1, FillsPerDay: 700, Symbols: 5, Universe: 5, B: 64})
	if err != nil {
		t.Fatal(err)
	}
	in := days[0]
	leaves := make([]fr0, len(in.Events))
	for i, e := range in.Events {
		leaves[i] = e.Leaf()
	}
	root := EventsRoot(in.Events)
	for _, b := range []int{64, 256} {
		for j := 0; j < NBatches(len(leaves), b)+1; j++ {
			chunk := make([]fr0, b)
			if j*b < len(leaves) {
				copy(chunk, leaves[j*b:min((j+1)*b, len(leaves))])
			}
			cur := SubtreeRoot(chunk)
			for k, sib := range BatchPath(leaves, b, j) {
				if (j>>k)&1 == 1 {
					cur = Compress(sib, cur)
				} else {
					cur = Compress(cur, sib)
				}
			}
			if cur != root {
				t.Fatalf("b=%d j=%d: path does not lead to the events root", b, j)
			}
		}
	}
}

func TestTooManySymbolsIsReported(t *testing.T) {
	_, err := Synth(SynthConfig{Seed: 5, FirstDay: 20400, Days: 1, FillsPerDay: 2000, Symbols: 70, Universe: 70,
		B: 1024})
	if !errors.Is(err, ErrTooManySymbols) {
		t.Fatalf("want ErrTooManySymbols, got %v", err)
	}
}
