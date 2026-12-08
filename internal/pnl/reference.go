package pnl

import (
	"errors"
	"fmt"
	"math/big"
	"sort"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// ErrTooManySymbols means a batch needs more distinct symbols than there are slots: open positions plus the symbols
// the batch touches. Such an account-day cannot be proven with this circuit.
var ErrTooManySymbols = errors.New("more symbols than slots")

func errTooManySymbols(n int) error { return fmt.Errorf("%w: %d > %d", ErrTooManySymbols, n, S) }

// DayInput is everything the platform holds for one account-day.
type DayInput struct {
	Start       *State
	Prev        *Summary // previous day's summary; nil on the first day of the account's chain
	Events      []Event  // late events first, then the day's own, time ordered; no padding
	B           int      // batch size (power of two); unused when there are no events
	MaxEquity   *big.Int // AmtScale units
	EquitySalt  fr.Element
	PriceTable  []PriceEntry
	SummarySalt fr.Element
	CarrySalts  []fr.Element // one per batch
	// Plan holds the slot ids of each batch. Nil asks RunDay to plan; the plan it returns must be stored with the
	// day, so that a proof made later by another release meets exactly the end state that was sealed.
	Plan [][S]uint64
}

// NBatches of a day with n events at batch size b.
func NBatches(n, b int) int { return (n + b - 1) / b }

// BatchTrace is what one batch proof consumes and produces.
type BatchTrace struct {
	StateIn  *State // before this batch's slot relabelling
	InCarry  *Carry // nil for the first batch (it continues the previous summary)
	OutCarry *Carry
}

// DayResult is the reference's verdict on a day.
type DayResult struct {
	Summary    *Summary
	End        *State
	Plan       [][S]uint64
	Batches    []BatchTrace
	CloseState *State // state entering the close proof
	EventsRoot fr.Element
	EquityLeaf fr.Element
	DayRoot    fr.Element
	Curve      []*big.Int // every point of the day's cumulative-PnL curve, only with RunDayCurve
}

// Unrealized PnL of a slot marked at price, money units.
func Unrealized(sl *Slot, price *big.Int) *big.Int {
	v := new(big.Int).Mul(price, sl.M)
	v.Sub(v, sl.C)
	if sl.Short {
		v.Neg(v)
	}
	return v
}

// applyFill nets a fill into a one-way (signed) position with an exact cost basis and returns realized PnL.
// Partial closes release floor(C*closed/|pos|) of the basis; the rounding remainder stays in the basis, so a full
// close always releases the whole basis and nothing drifts.
func applyFill(sl *Slot, buy bool, p, q *big.Int) *big.Int {
	pos := new(big.Int).Set(sl.M)
	if sl.Short {
		pos.Neg(pos)
	}
	dq := new(big.Int).Set(q)
	if !buy {
		dq.Neg(dq)
	}
	realized := new(big.Int)
	if pos.Sign() == 0 || pos.Sign() == dq.Sign() {
		pos.Add(pos, dq)
		sl.C.Add(sl.C, new(big.Int).Mul(p, q))
	} else {
		m := new(big.Int).Abs(pos)
		long := pos.Sign() > 0
		if q.Cmp(m) <= 0 {
			rel := new(big.Int).Div(new(big.Int).Mul(sl.C, q), m)
			pq := new(big.Int).Mul(p, q)
			if long {
				realized.Sub(pq, rel)
			} else {
				realized.Sub(rel, pq)
			}
			sl.C.Sub(sl.C, rel)
		} else {
			pm := new(big.Int).Mul(p, m)
			if long {
				realized.Sub(pm, sl.C)
			} else {
				realized.Sub(sl.C, pm)
			}
			sl.C = new(big.Int).Mul(p, new(big.Int).Sub(q, m))
		}
		pos.Add(pos, dq)
	}
	sl.M = new(big.Int).Abs(pos)
	sl.Short = pos.Sign() < 0
	return realized
}

func maxBig(a, b *big.Int) *big.Int {
	if a.Cmp(b) >= 0 {
		return new(big.Int).Set(a)
	}
	return new(big.Int).Set(b)
}

func minBig(a, b *big.Int) *big.Int {
	if a.Cmp(b) <= 0 {
		return new(big.Int).Set(a)
	}
	return new(big.Int).Set(b)
}

// planBatch relabels flat slots for the symbols a batch touches that have no slot yet. Slots holding a position,
// or labelled with a symbol the batch needs, keep their ids; new symbols take the free slots in index order.
func planBatch(st *State, events []Event) ([S]uint64, error) {
	var ids [S]uint64
	have := map[uint64]bool{}
	for j, sl := range st.Slots {
		ids[j] = sl.ID
		have[sl.ID] = true
	}
	needed := map[uint64]bool{}
	for _, e := range events {
		needed[e.SymbolID] = true
	}
	var missing []uint64
	for id := range needed {
		if !have[id] {
			missing = append(missing, id)
		}
	}
	sort.Slice(missing, func(a, b int) bool { return missing[a] < missing[b] })
	j := 0
	for _, id := range missing {
		for j < S && (st.Slots[j].M.Sign() != 0 || needed[ids[j]]) {
			j++
		}
		if j == S {
			open := 0
			for _, sl := range st.Slots {
				if sl.M.Sign() != 0 {
					open++
				}
			}
			return ids, fmt.Errorf("%w: %d open positions, %d symbols in the batch", ErrTooManySymbols, open, len(needed))
		}
		ids[j] = id
		j++
	}
	return ids, nil
}

// RunDay is the reference: it replays the day's events over the start state and returns the summary, the end state
// and the per-batch carries. It enforces the same input rules as the circuits.
func RunDay(in *DayInput) (*DayResult, error) { return runDay(in, false) }

// RunDayCurve also records every point of the day's cumulative-PnL curve (start, each event, end of day).
func RunDayCurve(in *DayInput) (*DayResult, error) { return runDay(in, true) }

func runDay(in *DayInput, withCurve bool) (*DayResult, error) {
	res := &DayResult{}
	st := in.Start.Clone()
	day := st.DayIndex
	dayStart := day * DayMs
	if in.Prev != nil && (in.Prev.EndStateHash != in.Start.Hash() || in.Prev.DayIndex+1 != day) {
		return nil, fmt.Errorf("start state does not continue the previous summary")
	}
	if in.Prev == nil {
		if err := checkGenesis(in.Start); err != nil {
			return nil, err
		}
	}
	cum := func() *big.Int {
		v := new(big.Int).Set(st.CumRN)
		for j := range st.Slots {
			v.Add(v, Unrealized(&st.Slots[j], st.Slots[j].LP))
		}
		return v
	}
	sum := &Summary{AccountTag: st.AccountTag, DayIndex: day, StartStateHash: in.Start.Hash(), Salt: in.SummarySalt,
		Realized: new(big.Int), Fees: new(big.Int), Funding: new(big.Int), DayDD: new(big.Int)}
	sum.StartCum = cum()
	sum.DayMax = new(big.Int).Set(sum.StartCum)
	sum.DayMin = new(big.Int).Set(sum.StartCum)
	point := func() {
		c := cum()
		if withCurve {
			res.Curve = append(res.Curve, new(big.Int).Set(c))
		}
		sum.DayMax = maxBig(sum.DayMax, c)
		sum.DayMin = minBig(sum.DayMin, c)
		sum.DayDD = maxBig(sum.DayDD, new(big.Int).Sub(sum.DayMax, c))
	}
	if withCurve {
		res.Curve = append(res.Curve, new(big.Int).Set(sum.StartCum))
	}

	n := len(in.Events)
	nb := 0
	if n > 0 {
		if in.B <= 0 || in.B&(in.B-1) != 0 || in.B > 1<<EventsDepth {
			return nil, fmt.Errorf("batch size %d is not a power of two", in.B)
		}
		nb = NBatches(n, in.B)
	}
	if len(in.CarrySalts) < nb {
		return nil, fmt.Errorf("%d carry salts for %d batches", len(in.CarrySalts), nb)
	}
	if in.Plan != nil && len(in.Plan) != nb {
		return nil, fmt.Errorf("plan has %d batches, day has %d", len(in.Plan), nb)
	}
	var prevTs uint64
	lateOpen := true
	var inCarry *Carry
	for b := 0; b < nb; b++ {
		batch := in.Events[b*in.B : min((b+1)*in.B, n)]
		tr := BatchTrace{StateIn: st.Clone(), InCarry: inCarry}
		var ids [S]uint64
		if in.Plan != nil {
			ids = in.Plan[b]
		} else {
			var err error
			if ids, err = planBatch(st, batch); err != nil {
				return nil, fmt.Errorf("batch %d: %w", b, err)
			}
		}
		res.Plan = append(res.Plan, ids)
		slotOf := map[uint64]int{}
		for j := range st.Slots {
			if ids[j] != st.Slots[j].ID {
				if st.Slots[j].M.Sign() != 0 {
					return nil, fmt.Errorf("batch %d: slot %d relabelled while holding a position", b, j)
				}
				st.Slots[j].ID = ids[j]
			}
			if ids[j] >= 1<<SymbolBits {
				return nil, fmt.Errorf("batch %d: slot id %d out of range", b, ids[j])
			}
			if _, dup := slotOf[ids[j]]; dup {
				return nil, fmt.Errorf("batch %d: duplicate slot id %d", b, ids[j])
			}
			slotOf[ids[j]] = j
		}
		for i, ev := range batch {
			if ev.IsPad {
				return nil, fmt.Errorf("event %d: padding inside the day", b*in.B+i)
			}
			if err := checkEventRanges(&ev); err != nil {
				return nil, fmt.Errorf("event %d: %w", b*in.B+i, err)
			}
			if ev.IsLate {
				if !lateOpen || ev.Ts >= dayStart {
					return nil, fmt.Errorf("event %d: late event out of place", b*in.B+i)
				}
				sum.NLate++
			} else {
				if ev.Ts < dayStart || ev.Ts >= dayStart+DayMs {
					return nil, fmt.Errorf("event %d: outside the day window", b*in.B+i)
				}
				lateOpen = false
			}
			if ev.Ts < prevTs {
				return nil, fmt.Errorf("event %d: timestamps not ordered", b*in.B+i)
			}
			prevTs = ev.Ts
			sum.NEvents++
			j, ok := slotOf[ev.SymbolID]
			if !ok {
				return nil, fmt.Errorf("event %d: symbol %d has no slot", b*in.B+i, ev.SymbolID)
			}
			sl := &st.Slots[j]
			amt := new(big.Int).Mul(ev.Amt, AmtToMoneyBig)
			if ev.AmtNeg {
				amt.Neg(amt)
			}
			if ev.IsFunding {
				if ev.Qty.Sign() != 0 {
					return nil, fmt.Errorf("event %d: funding with quantity", b*in.B+i)
				}
				sum.Funding.Add(sum.Funding, amt)
				st.CumRN.Add(st.CumRN, amt)
			} else {
				r := applyFill(sl, ev.Buy, ev.Price, ev.Qty)
				if sl.M.BitLen() > QtyBits || sl.C.BitLen() > NotionalBits {
					return nil, fmt.Errorf("event %d: position out of range", b*in.B+i)
				}
				sum.Realized.Add(sum.Realized, r)
				sum.Fees.Add(sum.Fees, amt)
				st.CumRN.Add(st.CumRN, r)
				st.CumRN.Sub(st.CumRN, amt)
				sl.LP = new(big.Int).Set(ev.Price)
			}
			point()
		}
		out := &Carry{AccountTag: st.AccountTag, DayIndex: day, NextBatch: uint64(b + 1),
			StartStateHash: sum.StartStateHash, StateHash: st.Hash(), StartCum: new(big.Int).Set(sum.StartCum),
			DayMax: new(big.Int).Set(sum.DayMax), DayMin: new(big.Int).Set(sum.DayMin),
			DayDD: new(big.Int).Set(sum.DayDD), Realized: new(big.Int).Set(sum.Realized),
			Fees: new(big.Int).Set(sum.Fees), Funding: new(big.Int).Set(sum.Funding), NLate: sum.NLate,
			NEvents: sum.NEvents, PrevTs: prevTs, LateOpen: lateOpen, Complete: b == nb-1, Salt: in.CarrySalts[b]}
		tr.OutCarry = out
		res.Batches = append(res.Batches, tr)
		inCarry = out
	}

	// end of day: mark open positions at the public candle close (or keep the last mark without one)
	res.CloseState = st.Clone()
	prices := map[uint64]*big.Int{}
	for _, p := range in.PriceTable {
		if _, dup := prices[p.SymbolID]; dup {
			return nil, fmt.Errorf("price table has symbol %d twice", p.SymbolID)
		}
		prices[p.SymbolID] = orZero(p.Price)
	}
	for j := range st.Slots {
		sl := &st.Slots[j]
		if sl.M.Sign() == 0 {
			sl.LP = new(big.Int)
			continue
		}
		p, ok := prices[sl.ID]
		if !ok {
			return nil, fmt.Errorf("no end-of-day price entry for symbol %d", sl.ID)
		}
		if p.Sign() != 0 {
			sl.LP = new(big.Int).Set(p)
		}
	}
	point()
	sum.EndCum = cum()
	if in.MaxEquity == nil || in.MaxEquity.Sign() < 0 || in.MaxEquity.BitLen() > EquityBits {
		return nil, fmt.Errorf("max equity out of range")
	}
	sum.DayMaxEq = new(big.Int).Set(in.MaxEquity)
	st.AllDD = maxBig(maxBig(st.AllDD, sum.DayDD), new(big.Int).Sub(st.AllPeak, sum.DayMin))
	st.AllPeak = maxBig(st.AllPeak, sum.DayMax)
	st.AllMaxEq = maxBig(st.AllMaxEq, sum.DayMaxEq)
	st.DayIndex++
	sum.EndStateHash = st.Hash()

	res.Summary = sum
	res.End = st
	res.EventsRoot = EventsRoot(in.Events)
	res.EquityLeaf = EquityLeaf(in.MaxEquity, in.EquitySalt)
	res.DayRoot = DayRoot(res.EventsRoot, res.EquityLeaf)
	return res, nil
}

// checkGenesis enforces what the circuits accept as the first state of a chain: no history, and every position
// marked at its own cost (zero unrealized PnL).
func checkGenesis(st *State) error {
	for _, v := range []*big.Int{st.CumRN, st.AllPeak, st.AllDD, st.AllMaxEq} {
		if v.Sign() != 0 {
			return fmt.Errorf("genesis state carries history")
		}
	}
	for j := range st.Slots {
		sl := &st.Slots[j]
		if sl.C.Cmp(new(big.Int).Mul(sl.M, sl.LP)) != 0 || (sl.M.Sign() == 0 && sl.Short) {
			return fmt.Errorf("genesis slot %d is not marked at its cost", j)
		}
		if sl.M.BitLen() > QtyBits || sl.LP.BitLen() > PriceBits {
			return fmt.Errorf("genesis slot %d out of range", j)
		}
	}
	return nil
}

func checkEventRanges(ev *Event) error {
	switch {
	case ev.Price == nil || ev.Qty == nil || ev.Amt == nil:
		return fmt.Errorf("missing value")
	case ev.Price.Sign() < 0 || ev.Price.BitLen() > PriceBits:
		return fmt.Errorf("price out of range")
	case ev.Qty.Sign() < 0 || ev.Qty.BitLen() > QtyBits:
		return fmt.Errorf("quantity out of range")
	case ev.Amt.Sign() < 0 || ev.Amt.BitLen() > AmtBits:
		return fmt.Errorf("amount out of range")
	case ev.Ts >= 1<<TsBits:
		return fmt.Errorf("timestamp out of range")
	case ev.SymbolID >= 1<<SymbolBits:
		return fmt.Errorf("symbol id out of range")
	case BigOf(ev.Salt).BitLen() > SaltBits:
		return fmt.Errorf("salt wider than %d bits", SaltBits)
	case !ev.IsFunding && ev.Qty.Sign() == 0:
		return fmt.Errorf("fill without quantity")
	}
	return nil
}
