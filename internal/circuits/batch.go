package circuits

import (
	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

// BatchCircuit proves B consecutive leaves of an account-day: batch j owns leaves [jB, (j+1)B) of the depth-20 events
// tree and shows its subtree sits at index j under the events root, which together with the equity leaf hashes to
// the anchored DayRoot. A day is a chain batch 0..k (each consumes the carry the previous one produced, InHash ->
// OutHash) followed by a CloseCircuit. Batch 0 continues the previous day's summary instead of a carry.
//
// The last batch of a day (IsLast) shows that every subtree to its right is empty, so a chain cannot stop before the
// day's last leaf; non-last batches carry no padding. All carries are salted: only their hashes are public.
type BatchCircuit struct {
	DayIndex frontend.Variable `gnark:",public"`
	DayRoot  frontend.Variable `gnark:",public"`
	InHash   frontend.Variable `gnark:",public"`
	OutHash  frontend.Variable `gnark:",public"`

	BatchIndex frontend.Variable
	IsLast     frontend.Variable
	Prev       SummaryVars
	InCarry    CarryVars
	StateIn    StateVars
	SlotIDs    [pnl.S]frontend.Variable
	Events     []EventVars
	Path       []frontend.Variable // siblings from the batch subtree root up to the events root
	EquityLeaf frontend.Variable
	OutSalt    frontend.Variable
}

func NewBatchCircuit(b int) *BatchCircuit {
	return &BatchCircuit{Events: make([]EventVars, b), Path: make([]frontend.Variable, pnl.EventsDepth-pnl.Log2(b))}
}

func (c *BatchCircuit) Define(api frontend.API) error {
	g, err := newGadgets(api)
	if err != nil {
		return err
	}
	logB := pnl.Log2(len(c.Events))
	dayStart := api.Mul(c.DayIndex, pnl.DayMs)
	dayLast := api.Add(dayStart, pnl.DayMs-1)

	first := api.IsZero(c.BatchIndex)
	api.AssertIsBoolean(c.IsLast)
	acc, _ := g.startOfDay(first, c.InHash, c.DayIndex, &c.Prev, &c.InCarry, &c.StateIn)
	fromCarry := api.Sub(1, first)
	g.assertIf(fromCarry, c.InCarry.NextBatch, c.BatchIndex)
	g.assertIf(fromCarry, c.InCarry.Complete, 0)

	// slots for this batch: a slot may be relabelled only while flat; ids pairwise distinct
	var sl [pnl.S]SlotVars
	for j := 0; j < pnl.S; j++ {
		sl[j] = c.StateIn.Slots[j]
		g.check(c.SlotIDs[j], pnl.SymbolBits)
		api.AssertIsEqual(api.Mul(api.Sub(c.SlotIDs[j], sl[j].ID), sl[j].M), 0)
		sl[j].ID = c.SlotIDs[j]
	}
	for i := 0; i < pnl.S; i++ {
		for j := i + 1; j < pnl.S; j++ {
			api.AssertIsDifferent(sl[i].ID, sl[j].ID)
		}
	}

	cumRN := c.StateIn.CumRN
	var uTot frontend.Variable = 0
	for j := 0; j < pnl.S; j++ {
		uTot = api.Add(uTot, g.unrealized(sl[j].Short, sl[j].M, sl[j].C, sl[j].LP))
	}

	leaves := make([]frontend.Variable, len(c.Events))
	prevLate, prevPad := acc.lateOpen, frontend.Variable(0)
	notLast := api.Sub(1, c.IsLast)
	for i := range c.Events {
		ev := &c.Events[i]
		for _, b := range []frontend.Variable{ev.IsPad, ev.IsFunding, ev.IsLate, ev.Buy, ev.AmtNeg} {
			api.AssertIsBoolean(b)
		}
		api.AssertIsEqual(api.Mul(ev.IsPad, api.Add(ev.IsFunding, ev.IsLate)), 0)
		api.AssertIsEqual(api.Mul(notLast, ev.IsPad), 0)
		// late events first (across the whole day), padding last
		api.AssertIsBoolean(api.Sub(prevLate, ev.IsLate))
		api.AssertIsBoolean(api.Sub(ev.IsPad, prevPad))
		real := api.Sub(1, ev.IsPad)
		prevLate = g.sel(real, ev.IsLate, prevLate)
		prevPad = ev.IsPad
		g.check(ev.Price, pnl.PriceBits)
		g.check(ev.Qty, pnl.QtyBits)
		g.check(ev.Amt, pnl.AmtBits)
		g.check(ev.Ts, pnl.TsBits)
		api.AssertIsEqual(api.Mul(ev.IsPad, api.Add(ev.Qty, ev.Amt)), 0)
		api.AssertIsEqual(api.Mul(ev.IsFunding, ev.Qty), 0)
		own := api.Sub(real, ev.IsLate)

		// time window: own events inside [dayStart, dayStart+1d), late events strictly before dayStart
		off := g.sel(ev.IsLate, api.Sub(api.Sub(dayStart, 1), ev.Ts), api.Sub(ev.Ts, dayStart))
		g.check(api.Mul(off, real), pnl.TsBits)
		g.check(api.Mul(api.Sub(dayLast, ev.Ts), own), pnl.TsBits)
		g.check(api.Mul(api.Sub(ev.Ts, acc.prevTs), real), pnl.TsBits)
		acc.prevTs = g.sel(real, ev.Ts, acc.prevTs)
		acc.nLate = api.Add(acc.nLate, ev.IsLate)
		acc.nEv = api.Add(acc.nEv, real)

		flags := api.Add(ev.Buy, api.Mul(ev.AmtNeg, 2), api.Mul(ev.IsFunding, 4), api.Mul(ev.IsLate, 8))
		e1 := api.Add(ev.Price, api.Mul(ev.Qty, pow72), api.Mul(ev.Amt, pow160), api.Mul(flags, pow240))
		g.check(ev.Salt, pnl.SaltBits)
		g.check(ev.SymbolID, pnl.SymbolBits)
		e2 := api.Add(ev.Ts, api.Mul(ev.SymbolID, pow48), api.Mul(ev.Salt, pow96))
		leaves[i] = api.Mul(real, g.compress(e1, e2))

		// select the symbol's slot
		var selSum, id, s, m, cb, lp frontend.Variable = 0, 0, 0, 0, 0, 0
		for j := 0; j < pnl.S; j++ {
			api.AssertIsBoolean(ev.Sel[j])
			selSum = api.Add(selSum, ev.Sel[j])
			id = api.Add(id, api.Mul(ev.Sel[j], sl[j].ID))
			s = api.Add(s, api.Mul(ev.Sel[j], sl[j].Short))
			m = api.Add(m, api.Mul(ev.Sel[j], sl[j].M))
			cb = api.Add(cb, api.Mul(ev.Sel[j], sl[j].C))
			lp = api.Add(lp, api.Mul(ev.Sel[j], sl[j].LP))
		}
		api.AssertIsEqual(selSum, 1)
		api.AssertIsEqual(id, ev.SymbolID)

		// netting. Flat slots always have short=0, so a sell on a flat slot is a "flip" from size 0.
		buy, q, p := ev.Buy, ev.Qty, ev.Price
		same := api.Sub(api.Add(buy, s), api.Mul(api.Mul(buy, s), 2))
		qGtM := g.geq(q, api.Add(m, 1), pnl.QtyBits+2)
		closed := api.Mul(api.Sub(1, same), g.sel(qGtM, m, q))
		isFlat := api.IsZero(m)
		den := api.Add(m, isFlat)
		num := api.Mul(cb, closed)
		dr, err := api.Compiler().NewHint(DivModHint, 2, num, den)
		if err != nil {
			return err
		}
		rel, rem := dr[0], dr[1]
		api.AssertIsEqual(api.Add(api.Mul(rel, den), rem), num)
		g.check(rem, pnl.QtyBits)
		g.check(api.Sub(api.Sub(den, 1), rem), pnl.QtyBits)
		g.check(rel, pnl.NotionalBits)
		diffClose := api.Sub(api.Mul(p, closed), rel)
		realizedDelta := api.Sub(diffClose, api.Mul(api.Mul(s, 2), diffClose))
		flip := api.Mul(api.Sub(1, same), qGtM)
		m2 := g.sel(same, api.Add(m, q), g.sel(qGtM, api.Sub(q, m), api.Sub(m, q)))
		c2 := g.sel(same, api.Add(cb, api.Mul(p, q)), g.sel(qGtM, api.Mul(p, api.Sub(q, m)), api.Sub(cb, rel)))
		s2 := api.Add(s, api.Mul(flip, api.Sub(1, api.Mul(s, 2))))
		s2 = api.Mul(s2, api.Sub(1, api.IsZero(m2)))
		g.check(m2, pnl.QtyBits)
		g.check(c2, pnl.NotionalBits)
		isFill := api.Sub(real, ev.IsFunding)
		lp2 := api.Add(lp, api.Mul(isFill, api.Sub(p, lp)))
		uTot = api.Add(uTot, api.Sub(g.unrealized(s2, m2, c2, lp2), g.unrealized(s, m, cb, lp)))

		amt := api.Mul(ev.Amt, pnl.AmtToMoney)
		signedAmt := api.Sub(amt, api.Mul(api.Mul(ev.AmtNeg, 2), amt))
		fundD := api.Mul(ev.IsFunding, signedAmt)
		feeD := api.Sub(signedAmt, fundD)
		cumRN = api.Add(cumRN, api.Sub(realizedDelta, feeD), fundD)
		acc.realized = api.Add(acc.realized, realizedDelta)
		acc.fees = api.Add(acc.fees, feeD)
		acc.funding = api.Add(acc.funding, fundD)

		ds, dm, dc, dl := api.Sub(s2, s), api.Sub(m2, m), api.Sub(c2, cb), api.Sub(lp2, lp)
		for j := 0; j < pnl.S; j++ {
			sl[j].Short = api.Add(sl[j].Short, api.Mul(ev.Sel[j], ds))
			sl[j].M = api.Add(sl[j].M, api.Mul(ev.Sel[j], dm))
			sl[j].C = api.Add(sl[j].C, api.Mul(ev.Sel[j], dc))
			sl[j].LP = api.Add(sl[j].LP, api.Mul(ev.Sel[j], dl))
		}
		g.point(&acc, api.Add(cumRN, uTot))
	}

	// subtree at index BatchIndex under the events root; the last batch has only empty subtrees to its right
	cur := g.subtreeRoot(leaves)
	bits := api.ToBinary(c.BatchIndex, len(c.Path))
	for k := range c.Path {
		sib := c.Path[k]
		l := g.sel(bits[k], sib, cur)
		r := g.sel(bits[k], cur, sib)
		cur = g.compress(l, r)
		g.assertIf(api.Mul(c.IsLast, api.Sub(1, bits[k])), sib, zeroHashes[logB+k])
	}
	api.AssertIsEqual(g.compress(cur, c.EquityLeaf), c.DayRoot)

	end := StateVars{AccountTag: c.StateIn.AccountTag, DayIndex: c.DayIndex, CumRN: cumRN, AllPeak: c.StateIn.AllPeak,
		AllDD: c.StateIn.AllDD, AllMaxEq: c.StateIn.AllMaxEq, Slots: sl}
	out := CarryVars{AccountTag: c.StateIn.AccountTag, DayIndex: c.DayIndex, NextBatch: api.Add(c.BatchIndex, 1),
		StartStateHash: acc.startStateHash, StateHash: g.stateHash(&end), StartCum: acc.startCum, DayMax: acc.dayMax,
		DayMin: acc.dayMin, DayDD: acc.dd, Realized: acc.realized, Fees: acc.fees, Funding: acc.funding,
		NLate: acc.nLate, NEvents: acc.nEv, PrevTs: acc.prevTs, LateOpen: prevLate, Complete: c.IsLast,
		Salt: c.OutSalt}
	api.AssertIsEqual(g.carryHash(&out), c.OutHash)
	return nil
}
