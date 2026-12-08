package circuits

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

func fv(e fr.Element) frontend.Variable { return pnl.BigOf(e) }
func sv(x *big.Int) frontend.Variable   { return pnl.BigOf(pnl.Fr(x)) }

func bv(b bool) frontend.Variable {
	if b {
		return 1
	}
	return 0
}

func stateVars(st *pnl.State) StateVars {
	v := StateVars{AccountTag: fv(st.AccountTag), DayIndex: st.DayIndex, CumRN: sv(st.CumRN), AllPeak: sv(st.AllPeak),
		AllDD: sv(st.AllDD), AllMaxEq: sv(st.AllMaxEq)}
	for j, sl := range st.Slots {
		v.Slots[j] = SlotVars{ID: sl.ID, Short: bv(sl.Short), M: sv(sl.M), C: sv(sl.C), LP: sv(sl.LP)}
	}
	return v
}

func summaryVars(s *pnl.Summary) SummaryVars {
	return SummaryVars{AccountTag: fv(s.AccountTag), DayIndex: s.DayIndex, StartStateHash: fv(s.StartStateHash),
		EndStateHash: fv(s.EndStateHash), StartCum: sv(s.StartCum), EndCum: sv(s.EndCum), DayMax: sv(s.DayMax),
		DayMin: sv(s.DayMin), DayDD: sv(s.DayDD), DayMaxEq: sv(s.DayMaxEq), Realized: sv(s.Realized), Fees: sv(s.Fees),
		Funding: sv(s.Funding), NLate: s.NLate, NEvents: s.NEvents, Salt: fv(s.Salt)}
}

func zeroSummaryVars() SummaryVars {
	return SummaryVars{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
}

func carryVars(c *pnl.Carry) CarryVars {
	return CarryVars{AccountTag: fv(c.AccountTag), DayIndex: c.DayIndex, NextBatch: c.NextBatch,
		StartStateHash: fv(c.StartStateHash), StateHash: fv(c.StateHash), StartCum: sv(c.StartCum),
		DayMax: sv(c.DayMax), DayMin: sv(c.DayMin), DayDD: sv(c.DayDD), Realized: sv(c.Realized), Fees: sv(c.Fees),
		Funding: sv(c.Funding), NLate: c.NLate, NEvents: c.NEvents, PrevTs: c.PrevTs, LateOpen: bv(c.LateOpen),
		Complete: bv(c.Complete), Salt: fv(c.Salt)}
}

func zeroCarryVars() CarryVars {
	return CarryVars{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
}

// prevLink is the InHash of the first proof of a day: the previous day's summary hash, 0 at the start of a chain.
func prevLink(in *pnl.DayInput) (frontend.Variable, SummaryVars) {
	if in.Prev == nil {
		return 0, zeroSummaryVars()
	}
	return fv(in.Prev.Hash()), summaryVars(in.Prev)
}

func eventVars(ev *pnl.Event, slotOf map[uint64]int) EventVars {
	v := EventVars{Salt: fv(ev.Salt), IsPad: bv(ev.IsPad), IsFunding: bv(ev.IsFunding), IsLate: bv(ev.IsLate),
		Buy: bv(ev.Buy), AmtNeg: bv(ev.AmtNeg), Price: sv(orZero(ev.Price)), Qty: sv(orZero(ev.Qty)),
		Amt: sv(orZero(ev.Amt)), Ts: ev.Ts, SymbolID: ev.SymbolID}
	j := slotOf[ev.SymbolID]
	for k := range v.Sel {
		v.Sel[k] = bv(k == j)
	}
	return v
}

func orZero(x *big.Int) *big.Int {
	if x == nil {
		return new(big.Int)
	}
	return x
}

// BatchAssignment builds the witness of batch j of a day. res must come from pnl.RunDay on the same input; the
// public OutHash is the carry hash the reference computed, so a satisfied circuit means circuit == reference.
func BatchAssignment(in *pnl.DayInput, res *pnl.DayResult, j int) (*BatchCircuit, error) {
	b := in.B
	if j < 0 || j >= len(res.Batches) {
		return nil, fmt.Errorf("batch %d of %d", j, len(res.Batches))
	}
	tr := res.Batches[j]
	a := NewBatchCircuit(b)
	a.DayIndex = in.Start.DayIndex
	a.DayRoot = fv(res.DayRoot)
	a.BatchIndex = j
	a.IsLast = bv(j == len(res.Batches)-1)
	if j == 0 {
		a.InHash, a.Prev = prevLink(in)
		a.InCarry = zeroCarryVars()
	} else {
		a.InHash = fv(tr.InCarry.Hash())
		a.Prev = zeroSummaryVars()
		a.InCarry = carryVars(tr.InCarry)
	}
	a.OutHash = fv(tr.OutCarry.Hash())
	a.OutSalt = fv(tr.OutCarry.Salt)
	a.StateIn = stateVars(tr.StateIn)
	slotOf := map[uint64]int{}
	for k, id := range res.Plan[j] {
		a.SlotIDs[k] = id
		slotOf[id] = k
	}
	leaves := make([]fr.Element, len(in.Events))
	for i := range in.Events {
		leaves[i] = in.Events[i].Leaf()
	}
	for i := 0; i < b; i++ {
		ev := pnl.Event{IsPad: true, SymbolID: res.Plan[j][0]}
		if k := j*b + i; k < len(in.Events) {
			ev = in.Events[k]
		}
		a.Events[i] = eventVars(&ev, slotOf)
	}
	for k, sib := range pnl.BatchPath(leaves, b, j) {
		a.Path[k] = fv(sib)
	}
	a.EquityLeaf = fv(res.EquityLeaf)
	return a, nil
}

// CloseAssignment builds the witness of a day's close proof.
func CloseAssignment(in *pnl.DayInput, res *pnl.DayResult) (*CloseCircuit, error) {
	a := NewCloseCircuit()
	a.DayIndex = in.Start.DayIndex
	a.DayRoot = fv(res.DayRoot)
	a.PriceRoot = fv(pnl.PriceRoot(in.PriceTable))
	a.SummaryHash = fv(res.Summary.Hash())
	if len(res.Batches) == 0 {
		a.NoEvents = 1
		a.InHash, a.Prev = prevLink(in)
		a.InCarry = zeroCarryVars()
	} else {
		last := res.Batches[len(res.Batches)-1].OutCarry
		a.NoEvents = 0
		a.InHash = fv(last.Hash())
		a.Prev = zeroSummaryVars()
		a.InCarry = carryVars(last)
	}
	a.StateIn = stateVars(res.CloseState)
	a.EventsRoot = fv(res.EventsRoot)
	a.MaxEquity = sv(in.MaxEquity)
	a.EquitySalt = fv(in.EquitySalt)
	a.SummarySalt = fv(in.SummarySalt)
	if len(in.PriceTable) > 1<<pnl.PriceDepth {
		return nil, fmt.Errorf("price table has %d entries, capacity %d", len(in.PriceTable), 1<<pnl.PriceDepth)
	}
	leaves := make([]fr.Element, len(in.PriceTable))
	idxOf := map[uint64]int{}
	for i, p := range in.PriceTable {
		leaves[i] = p.Leaf()
		idxOf[p.SymbolID] = i
	}
	for j := 0; j < pnl.S; j++ {
		sl := &res.CloseState.Slots[j]
		pp := PriceProof{Price: 0}
		idx := 0
		if sl.M.Sign() != 0 {
			i, ok := idxOf[sl.ID]
			if !ok {
				return nil, fmt.Errorf("no price entry for open symbol %d", sl.ID)
			}
			idx = i
			pp.Price = sv(orZero(in.PriceTable[i].Price))
		}
		path := pnl.MerklePath(leaves, pnl.PriceDepth, idx)
		for k := 0; k < pnl.PriceDepth; k++ {
			pp.Path[k] = fv(path[k])
			pp.Bits[k] = (idx >> k) & 1
		}
		a.EOD[j] = pp
	}
	return a, nil
}

// PublicHashes of a day's proof chain, in order: batch j's (InHash, OutHash), then the close's (InHash, SummaryHash).
func PublicHashes(in *pnl.DayInput, res *pnl.DayResult) [][2]fr.Element {
	var out [][2]fr.Element
	var prev fr.Element
	if in.Prev != nil {
		prev = in.Prev.Hash()
	}
	for _, tr := range res.Batches {
		h := tr.OutCarry.Hash()
		out = append(out, [2]fr.Element{prev, h})
		prev = h
	}
	return append(out, [2]fr.Element{prev, res.Summary.Hash()})
}
