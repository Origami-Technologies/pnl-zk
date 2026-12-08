package circuits

import (
	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

type SlotVars struct{ ID, Short, M, C, LP frontend.Variable }

type StateVars struct {
	AccountTag, DayIndex, CumRN, AllPeak, AllDD, AllMaxEq frontend.Variable
	Slots                                                 [pnl.S]SlotVars
}

// packSlot mirrors pnl.PackSlot; injective only for range-checked components.
func packSlot(api frontend.API, sl *SlotVars) frontend.Variable {
	return api.Add(sl.ID, api.Mul(sl.Short, pow48), api.Mul(sl.M, pow49), api.Mul(sl.LP, pow137))
}

func (g *gadgets) stateHash(s *StateVars) frontend.Variable {
	xs := []frontend.Variable{tagState, s.AccountTag, s.DayIndex, s.CumRN, s.AllPeak, s.AllDD, s.AllMaxEq}
	for j := range s.Slots {
		xs = append(xs, packSlot(g.api, &s.Slots[j]), s.Slots[j].C)
	}
	return g.hash(xs...)
}

// checkStateIn range-checks a state taken as a private input, so that its packed hash is injective.
func (g *gadgets) checkStateIn(s *StateVars) {
	for j := range s.Slots {
		sl := &s.Slots[j]
		g.check(sl.ID, pnl.SymbolBits)
		g.api.AssertIsBoolean(sl.Short)
		g.check(sl.M, pnl.QtyBits)
		g.check(sl.LP, pnl.PriceBits)
		g.check(sl.C, pnl.NotionalBits)
	}
}

type CarryVars struct {
	AccountTag, DayIndex, NextBatch, StartStateHash, StateHash, StartCum, DayMax, DayMin, DayDD, Realized, Fees,
	Funding, NLate, NEvents, PrevTs, LateOpen, Complete, Salt frontend.Variable
}

func (g *gadgets) carryHash(c *CarryVars) frontend.Variable {
	return g.hash(tagCarry, c.AccountTag, c.DayIndex, c.NextBatch, c.StartStateHash, c.StateHash, c.StartCum, c.DayMax,
		c.DayMin, c.DayDD, c.Realized, c.Fees, c.Funding, c.NLate, c.NEvents, c.PrevTs, c.LateOpen, c.Complete, c.Salt)
}

type SummaryVars struct {
	AccountTag, DayIndex, StartStateHash, EndStateHash, StartCum, EndCum, DayMax, DayMin, DayDD, DayMaxEq,
	Realized, Fees, Funding, NLate, NEvents, Salt frontend.Variable
}

func (s *SummaryVars) elements() []frontend.Variable {
	return []frontend.Variable{tagSummary, s.AccountTag, s.DayIndex, s.StartStateHash, s.EndStateHash, s.StartCum,
		s.EndCum, s.DayMax, s.DayMin, s.DayDD, s.DayMaxEq, s.Realized, s.Fees, s.Funding, s.NLate, s.NEvents, s.Salt}
}

type EventVars struct {
	Salt, IsPad, IsFunding, IsLate, Buy, AmtNeg, Price, Qty, Amt, Ts, SymbolID frontend.Variable
	Sel                                                                        [pnl.S]frontend.Variable
}

type PriceProof struct {
	Price frontend.Variable
	Path  [pnl.PriceDepth]frontend.Variable
	Bits  [pnl.PriceDepth]frontend.Variable // leaf index, little-endian
}

// dayAcc is the running per-day accumulator a batch or the close continues.
type dayAcc struct {
	startStateHash, startCum, dayMax, dayMin, dd, realized, fees, funding, nLate, nEv, prevTs, lateOpen frontend.Variable
}

// startOfDay binds the start of a proof to what came before: the previous day's summary (or, at the start of the
// chain, the genesis rules) when `first`, else the carry of the previous batch. It returns the accumulator to
// continue and the hash of stateIn.
//
// inHash == 0 marks the first day of an account's chain. A genesis state carries no history and holds its opening
// positions at their own cost (zero unrealized PnL), so the curve starts at exactly zero.
func (g *gadgets) startOfDay(first, inHash, dayIndex frontend.Variable, prev *SummaryVars, in *CarryVars,
	st *StateVars) (dayAcc, frontend.Variable) {
	api := g.api
	g.checkStateIn(st)
	api.AssertIsEqual(st.DayIndex, dayIndex)
	stHash := g.stateHash(st)

	zeroIn := api.IsZero(inHash)
	isGenesis := api.Mul(first, zeroIn)
	fromPrev := api.Sub(first, isGenesis)
	fromCarry := api.Sub(1, first)

	for _, v := range []frontend.Variable{st.CumRN, st.AllPeak, st.AllDD, st.AllMaxEq} {
		g.assertIf(isGenesis, v, 0)
	}
	for j := range st.Slots {
		sl := &st.Slots[j]
		g.assertIf(isGenesis, sl.C, api.Mul(sl.M, sl.LP))
		g.assertIf(isGenesis, api.Mul(sl.Short, api.IsZero(sl.M)), 0)
	}

	g.assertIf(fromPrev, g.hash(prev.elements()...), inHash)
	g.assertIf(fromPrev, prev.EndStateHash, stHash)

	g.assertIf(fromCarry, g.carryHash(in), inHash)
	g.assertIf(fromCarry, in.StateHash, stHash)
	g.assertIf(fromCarry, in.DayIndex, dayIndex)
	g.assertIf(fromCarry, in.AccountTag, st.AccountTag)

	var uTot frontend.Variable = 0
	for j := range st.Slots {
		sl := &st.Slots[j]
		uTot = api.Add(uTot, g.unrealized(sl.Short, sl.M, sl.C, sl.LP))
	}
	startCum := api.Add(st.CumRN, uTot)
	notFirst := fromCarry
	acc := dayAcc{
		startStateHash: g.sel(first, stHash, in.StartStateHash),
		startCum:       g.sel(first, startCum, in.StartCum),
		dayMax:         g.sel(first, startCum, in.DayMax),
		dayMin:         g.sel(first, startCum, in.DayMin),
		dd:             api.Mul(notFirst, in.DayDD),
		realized:       api.Mul(notFirst, in.Realized),
		fees:           api.Mul(notFirst, in.Fees),
		funding:        api.Mul(notFirst, in.Funding),
		nLate:          api.Mul(notFirst, in.NLate),
		nEv:            api.Mul(notFirst, in.NEvents),
		prevTs:         api.Mul(notFirst, in.PrevTs),
		lateOpen:       g.sel(first, 1, in.LateOpen),
	}
	return acc, stHash
}

func (g *gadgets) point(acc *dayAcc, cum frontend.Variable) {
	acc.dayMax = g.max(acc.dayMax, cum, pnl.SignedBits)
	acc.dayMin = g.min(acc.dayMin, cum, pnl.SignedBits)
	acc.dd = g.max(acc.dd, g.api.Sub(acc.dayMax, cum), pnl.SignedBits)
}
