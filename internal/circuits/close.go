package circuits

import (
	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

// CloseCircuit ends an account-day: it consumes the carry of the day's last batch (or, on a day without events, the
// previous day's summary), marks open positions at the public end-of-day prices, binds the day's maximum equity and
// the events root to DayRoot, and outputs the salted summary hash.
//
// A price-table entry with price 0 means the platform had no candle for the symbol: the position then keeps the mark
// it had (its last fill, or the previous end-of-day price).
type CloseCircuit struct {
	DayIndex    frontend.Variable `gnark:",public"`
	DayRoot     frontend.Variable `gnark:",public"`
	PriceRoot   frontend.Variable `gnark:",public"` // public table of candle closes at 00:00 UTC
	InHash      frontend.Variable `gnark:",public"`
	SummaryHash frontend.Variable `gnark:",public"`

	NoEvents    frontend.Variable
	Prev        SummaryVars
	InCarry     CarryVars
	StateIn     StateVars
	EventsRoot  frontend.Variable
	MaxEquity   frontend.Variable
	EquitySalt  frontend.Variable
	EOD         [pnl.S]PriceProof
	SummarySalt frontend.Variable
}

func NewCloseCircuit() *CloseCircuit { return &CloseCircuit{} }

func (c *CloseCircuit) Define(api frontend.API) error {
	g, err := newGadgets(api)
	if err != nil {
		return err
	}
	api.AssertIsBoolean(c.NoEvents)
	acc, stHash := g.startOfDay(c.NoEvents, c.InHash, c.DayIndex, &c.Prev, &c.InCarry, &c.StateIn)
	_ = stHash
	g.assertIf(api.Sub(1, c.NoEvents), c.InCarry.Complete, 1)
	g.assertIf(c.NoEvents, c.EventsRoot, zeroHashes[pnl.EventsDepth])

	sl := c.StateIn.Slots
	var uEnd frontend.Variable = 0
	for j := 0; j < pnl.S; j++ {
		pp := &c.EOD[j]
		g.check(pp.Price, pnl.PriceBits)
		cur := g.hash(sl[j].ID, pp.Price)
		for k := 0; k < pnl.PriceDepth; k++ {
			api.AssertIsBoolean(pp.Bits[k])
			l := g.sel(pp.Bits[k], pp.Path[k], cur)
			r := g.sel(pp.Bits[k], cur, pp.Path[k])
			cur = g.compress(l, r)
		}
		open := api.Sub(1, api.IsZero(sl[j].M))
		g.assertIf(open, cur, c.PriceRoot)
		hasPrice := api.Sub(1, api.IsZero(pp.Price))
		sl[j].LP = api.Mul(open, g.sel(hasPrice, pp.Price, sl[j].LP))
		uEnd = api.Add(uEnd, g.unrealized(sl[j].Short, sl[j].M, sl[j].C, sl[j].LP))
	}
	endCum := api.Add(c.StateIn.CumRN, uEnd)
	g.point(&acc, endCum)

	g.check(c.MaxEquity, pnl.EquityBits)
	api.AssertIsEqual(g.compress(c.EventsRoot, g.compress(c.MaxEquity, c.EquitySalt)), c.DayRoot)

	end := StateVars{AccountTag: c.StateIn.AccountTag, DayIndex: api.Add(c.DayIndex, 1), CumRN: c.StateIn.CumRN,
		Slots: sl}
	end.AllDD = g.max(g.max(c.StateIn.AllDD, acc.dd, pnl.SignedBits), api.Sub(c.StateIn.AllPeak, acc.dayMin),
		pnl.SignedBits)
	end.AllPeak = g.max(c.StateIn.AllPeak, acc.dayMax, pnl.SignedBits)
	end.AllMaxEq = g.max(c.StateIn.AllMaxEq, c.MaxEquity, pnl.EquityBits+2)
	sum := SummaryVars{AccountTag: c.StateIn.AccountTag, DayIndex: c.DayIndex, StartStateHash: acc.startStateHash,
		EndStateHash: g.stateHash(&end), StartCum: acc.startCum, EndCum: endCum, DayMax: acc.dayMax,
		DayMin: acc.dayMin, DayDD: acc.dd, DayMaxEq: c.MaxEquity, Realized: acc.realized, Fees: acc.fees,
		Funding: acc.funding, NLate: acc.nLate, NEvents: acc.nEv, Salt: c.SummarySalt}
	api.AssertIsEqual(g.hash(sum.elements()...), c.SummaryHash)
	return nil
}
