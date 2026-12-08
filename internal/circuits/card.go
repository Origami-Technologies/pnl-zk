package circuits

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

// CardCircuit is one segment of a card: up to N consecutive day summaries (private) whose salted hashes are public.
// Segments chain through a salted carry (CarryIn = 0 starts the card); a non-final segment reveals nothing but the
// hash of the carry it hands on, the final one (CarryOut = 0) reveals the card values.
type CardCircuit struct {
	AccountTag  frontend.Variable   `gnark:",public"`
	FirstDay    frontend.Variable   `gnark:",public"`
	NDays       frontend.Variable   `gnark:",public"`
	SummaryHash []frontend.Variable `gnark:",public"` // 0 past NDays
	CarryIn     frontend.Variable   `gnark:",public"`
	CarryOut    frontend.Variable   `gnark:",public"`
	Final       frontend.Variable   `gnark:",public"`
	PnlNeg      frontend.Variable   `gnark:",public"`
	PnlAbs      frontend.Variable   `gnark:",public"` // money units
	DD          frontend.Variable   `gnark:",public"` // money units
	MaxEq       frontend.Variable   `gnark:",public"` // AmtScale units
	NLate       frontend.Variable   `gnark:",public"`

	Days    []SummaryVars
	Active  []frontend.Variable
	InCarry CardCarryVars
	OutSalt frontend.Variable
}

type CardCarryVars struct {
	AccountTag, StartCum, Peak, DD, MaxEq, EndCum, LastDay, LastEndStateHash, NLate, Salt frontend.Variable
}

var tagCardCarry = constOf(&pnl.TagCardCarry)

func (g *gadgets) cardCarryHash(c *CardCarryVars) frontend.Variable {
	return g.hash(tagCardCarry, c.AccountTag, c.StartCum, c.Peak, c.DD, c.MaxEq, c.EndCum, c.LastDay,
		c.LastEndStateHash, c.NLate, c.Salt)
}

func NewCardCircuit(n int) *CardCircuit {
	return &CardCircuit{SummaryHash: make([]frontend.Variable, n), Days: make([]SummaryVars, n),
		Active: make([]frontend.Variable, n)}
}

func (c *CardCircuit) Define(api frontend.API) error {
	g, err := newGadgets(api)
	if err != nil {
		return err
	}
	in, d0 := &c.InCarry, &c.Days[0]
	// a Poseidon2 output is 0 only with negligible probability, so 0 can mark the first segment
	first := api.IsZero(c.CarryIn)
	cont := api.Sub(1, first)
	g.assertIf(cont, g.cardCarryHash(in), c.CarryIn)
	g.assertIf(cont, in.AccountTag, c.AccountTag)
	g.assertIf(cont, d0.DayIndex, api.Add(in.LastDay, 1))
	g.assertIf(cont, d0.StartStateHash, in.LastEndStateHash)
	g.assertIf(cont, d0.StartCum, in.EndCum)

	api.AssertIsEqual(c.Active[0], 1)
	api.AssertIsEqual(d0.DayIndex, c.FirstDay)
	startCum := g.sel(first, d0.StartCum, in.StartCum)
	peak := g.sel(first, d0.StartCum, in.Peak)
	dd := api.Mul(cont, in.DD)
	maxEq := api.Mul(cont, in.MaxEq)
	nLate := api.Mul(cont, in.NLate)
	endCum, lastDay, lastEnd := d0.EndCum, d0.DayIndex, d0.EndStateHash
	var count frontend.Variable = 0
	for i := range c.Days {
		d := &c.Days[i]
		act := c.Active[i]
		api.AssertIsBoolean(act)
		if i > 0 {
			api.AssertIsBoolean(api.Sub(c.Active[i-1], act))
			p := &c.Days[i-1]
			g.assertIf(act, d.DayIndex, api.Add(p.DayIndex, 1))
			g.assertIf(act, d.StartStateHash, p.EndStateHash)
		}
		count = api.Add(count, act)
		api.AssertIsEqual(c.SummaryHash[i], api.Mul(act, g.hash(d.elements()...)))
		g.assertIf(act, d.AccountTag, c.AccountTag)

		dd = g.sel(act, g.max(g.max(dd, d.DayDD, pnl.SignedBits), api.Sub(peak, d.DayMin), pnl.SignedBits), dd)
		peak = g.sel(act, g.max(peak, d.DayMax, pnl.SignedBits), peak)
		maxEq = g.sel(act, g.max(maxEq, d.DayMaxEq, pnl.EquityBits+2), maxEq)
		nLate = api.Add(nLate, api.Mul(act, d.NLate))
		endCum = g.sel(act, d.EndCum, endCum)
		lastDay = g.sel(act, d.DayIndex, lastDay)
		lastEnd = g.sel(act, d.EndStateHash, lastEnd)
	}
	api.AssertIsEqual(count, c.NDays)

	api.AssertIsBoolean(c.Final)
	notFinal := api.Sub(1, c.Final)
	out := CardCarryVars{AccountTag: c.AccountTag, StartCum: startCum, Peak: peak, DD: dd, MaxEq: maxEq,
		EndCum: endCum, LastDay: lastDay, LastEndStateHash: lastEnd, NLate: nLate, Salt: c.OutSalt}
	api.AssertIsEqual(c.CarryOut, api.Mul(notFinal, g.cardCarryHash(&out)))

	// PnlNeg = 1 only with a non-zero PnlAbs, so every PnL has exactly one public encoding
	api.AssertIsBoolean(c.PnlNeg)
	g.check(c.PnlAbs, pnl.SignedBits)
	api.AssertIsEqual(api.Mul(c.PnlNeg, api.IsZero(c.PnlAbs)), 0)
	signedPnl := api.Sub(c.PnlAbs, api.Mul(api.Mul(c.PnlNeg, 2), c.PnlAbs))
	api.AssertIsEqual(signedPnl, api.Mul(c.Final, api.Sub(endCum, startCum)))
	api.AssertIsEqual(c.DD, api.Mul(c.Final, dd))
	api.AssertIsEqual(c.MaxEq, api.Mul(c.Final, maxEq))
	api.AssertIsEqual(c.NLate, api.Mul(c.Final, nLate))
	return nil
}

func cardCarryVars(c *pnl.CardCarry) CardCarryVars {
	return CardCarryVars{AccountTag: fv(c.AccountTag), StartCum: sv(c.StartCum), Peak: sv(c.Peak), DD: sv(c.DD),
		MaxEq: sv(c.MaxEq), EndCum: sv(c.EndCum), LastDay: c.LastDay, LastEndStateHash: fv(c.LastEndStateHash),
		NLate: c.NLate, Salt: fv(c.Salt)}
}

// CardAssignment builds the witness of one segment for capacity n.
func CardAssignment(seg *pnl.CardSegment, n int) (*CardCircuit, error) {
	if len(seg.Days) == 0 || len(seg.Days) > n {
		return nil, fmt.Errorf("need 1..%d days, got %d", n, len(seg.Days))
	}
	a := NewCardCircuit(n)
	a.AccountTag = fv(seg.Days[0].AccountTag)
	a.FirstDay = seg.Days[0].DayIndex
	a.NDays = len(seg.Days)
	a.CarryIn, a.InCarry = 0, CardCarryVars{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if seg.In != nil {
		a.CarryIn, a.InCarry = fv(seg.In.Hash()), cardCarryVars(seg.In)
	}
	a.OutSalt = fv(seg.Out.Salt)
	a.Final = bv(seg.Final)
	a.CarryOut, a.PnlNeg, a.PnlAbs, a.DD, a.MaxEq, a.NLate = 0, 0, 0, 0, 0, 0
	if seg.Final {
		card := seg.Out.Card()
		a.PnlNeg, a.PnlAbs = bv(card.PnL.Sign() < 0), new(big.Int).Abs(card.PnL)
		a.DD, a.MaxEq, a.NLate = sv(card.DD), sv(card.MaxEq), card.NLate
	} else {
		a.CarryOut = fv(seg.Out.Hash())
	}
	for i := 0; i < n; i++ {
		a.Days[i], a.SummaryHash[i], a.Active[i] = zeroSummaryVars(), 0, 0
		if i < len(seg.Days) {
			a.Days[i], a.SummaryHash[i], a.Active[i] = summaryVars(seg.Days[i]), fv(seg.Days[i].Hash()), 1
		}
	}
	return a, nil
}
