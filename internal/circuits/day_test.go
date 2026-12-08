package circuits

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

var field = ecc.BLS12_381.ScalarField()

func synthDays(t *testing.T, cfg pnl.SynthConfig) []*pnl.DayInput {
	t.Helper()
	if cfg.FirstDay == 0 {
		cfg.FirstDay = 20400
	}
	days, err := pnl.Synth(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return days
}

func run(t *testing.T, in *pnl.DayInput) *pnl.DayResult {
	t.Helper()
	res, err := pnl.RunDay(in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func solved(c, a frontend.Circuit) error { return test.IsSolved(c, a, field) }

// proveDay checks every batch and the close of a day against the reference.
func proveDay(t *testing.T, in *pnl.DayInput) *pnl.DayResult {
	t.Helper()
	res := run(t, in)
	for j := range res.Batches {
		a, err := BatchAssignment(in, res, j)
		if err != nil {
			t.Fatal(err)
		}
		if err := solved(NewBatchCircuit(in.B), a); err != nil {
			t.Fatalf("day %d batch %d/%d: %v", in.Start.DayIndex, j, len(res.Batches), err)
		}
	}
	a, err := CloseAssignment(in, res)
	if err != nil {
		t.Fatal(err)
	}
	if err := solved(NewCloseCircuit(), a); err != nil {
		t.Fatalf("day %d close: %v", in.Start.DayIndex, err)
	}
	return res
}

// A chain of days with multi-batch days, 40 symbols, late events, opening positions, an empty day and a symbol
// without a public price: every proof accepts exactly the reference's hashes.
func TestDayChainMatchesReference(t *testing.T) {
	days := synthDays(t, pnl.SynthConfig{Seed: 1, Days: 5, FillsPerDay: 70, Symbols: 40, Universe: 48,
		LateFraction: 0.1, B: 16, Opening: 6, EmptyDays: []int{2}, NoPrice: []int{0, 1, 2, 3, 4, 5, 6, 7}})
	maxBatches, lateSeen, distinct := 0, false, map[uint64]bool{}
	for d, in := range days {
		res := proveDay(t, in)
		maxBatches = max(maxBatches, len(res.Batches))
		lateSeen = lateSeen || res.Summary.NLate > 0
		for _, ev := range in.Events {
			distinct[ev.SymbolID] = true
		}
		if d == 2 && len(res.Batches) != 0 {
			t.Fatal("empty day produced batches")
		}
	}
	if maxBatches < 3 || !lateSeen || len(distinct) <= 8 {
		t.Fatalf("synthetic chain misses a case: %d batches, late %v, %d symbols", maxBatches, lateSeen, len(distinct))
	}
}

// patchBatch edits a batch witness and recomputes the public hashes so that only the rule under test can fail.
func patchBatch(t *testing.T, in *pnl.DayInput, j int, edit func(evs []pnl.Event)) error {
	t.Helper()
	mod := *in
	mod.Events = append([]pnl.Event(nil), in.Events...)
	edit(mod.Events)
	res := run(t, in)
	a, err := BatchAssignment(in, res, j)
	if err != nil {
		t.Fatal(err)
	}
	slotOf := map[uint64]int{}
	for k, id := range res.Plan[j] {
		slotOf[id] = k
	}
	for i := range a.Events {
		if k := j*in.B + i; k < len(mod.Events) {
			a.Events[i] = eventVars(&mod.Events[k], slotOf)
		}
	}
	a.DayRoot = fv(pnl.DayRoot(pnl.EventsRoot(mod.Events), res.EquityLeaf))
	leaves := make([]fr0, len(mod.Events))
	for i := range mod.Events {
		leaves[i] = mod.Events[i].Leaf()
	}
	for k, sib := range pnl.BatchPath(leaves, in.B, j) {
		a.Path[k] = fv(sib)
	}
	return solved(NewBatchCircuit(in.B), a)
}

func TestBatchRejects(t *testing.T) {
	days := synthDays(t, pnl.SynthConfig{Seed: 11, Days: 3, FillsPerDay: 40, Symbols: 10, Universe: 12,
		LateFraction: 0.15, B: 64})
	in := days[1]
	if !in.Events[0].IsLate {
		t.Fatal("expected late events at the head of day 1")
	}
	dayStart := in.Start.DayIndex * pnl.DayMs
	i := 0
	for in.Events[i].IsLate || in.Events[i].IsFunding {
		i++
	}
	last := len(in.Events) - 1
	if err := patchBatch(t, in, 0, func([]pnl.Event) {}); err != nil {
		t.Fatalf("control witness must pass: %v", err)
	}
	cases := map[string]func(e []pnl.Event){
		"own event before the day":            func(e []pnl.Event) { e[i].Ts = dayStart - 1 },
		"own event after the day":             func(e []pnl.Event) { e[last].Ts = dayStart + pnl.DayMs },
		"late flag on an in-day event":        func(e []pnl.Event) { e[i].IsLate = true },
		"late event with an in-day timestamp": func(e []pnl.Event) { e[0].Ts = dayStart },
		"late event after an own event":       func(e []pnl.Event) { e[last].IsLate = true; e[last].Ts = dayStart - 5 },
		"fill price changed (carry from the original)": func(e []pnl.Event) {
			e[i].Price.Add(e[i].Price, pnl.PriceScaleBig)
		},
	}
	for name, edit := range cases {
		cp := func(e []pnl.Event) {
			for k := range e {
				ev := e[k]
				ev.Price = new(bigInt).Set(ev.Price)
				e[k] = ev
			}
			edit(e)
		}
		if err := patchBatch(t, in, 0, cp); err == nil {
			t.Errorf("%s: circuit accepted an invalid witness", name)
		}
	}
}

// A chain cannot stop early: a batch that claims to be the day's last must show only empty subtrees to its right,
// and only the last batch may carry padding.
func TestBatchChainCannotBeTruncated(t *testing.T) {
	days := synthDays(t, pnl.SynthConfig{Seed: 12, Days: 1, FillsPerDay: 60, Symbols: 5, Universe: 5, B: 16})
	in := days[0]
	res := run(t, in)
	if len(res.Batches) < 3 {
		t.Fatalf("want >= 3 batches, got %d", len(res.Batches))
	}
	a, err := BatchAssignment(in, res, 0)
	if err != nil {
		t.Fatal(err)
	}
	early := *res.Batches[0].OutCarry
	early.Complete = true
	a.IsLast = 1
	a.OutHash = fv(early.Hash())
	if solved(NewBatchCircuit(in.B), a) == nil {
		t.Fatal("first batch accepted as the last one while leaves follow")
	}

	k := len(res.Batches) - 1
	a, err = BatchAssignment(in, res, k)
	if err != nil {
		t.Fatal(err)
	}
	if res.Batches[k].OutCarry.NEvents == uint64(in.B*(k+1)) {
		t.Skip("last batch happens to be full")
	}
	notLast := *res.Batches[k].OutCarry
	notLast.Complete = false
	a.IsLast = 0
	a.OutHash = fv(notLast.Hash())
	if solved(NewBatchCircuit(in.B), a) == nil {
		t.Fatal("a non-last batch with padding was accepted")
	}

	// a batch fed with the carry of the wrong predecessor
	a, err = BatchAssignment(in, res, 2)
	if err != nil {
		t.Fatal(err)
	}
	a.InCarry = carryVars(res.Batches[0].OutCarry)
	a.InHash = fv(res.Batches[0].OutCarry.Hash())
	if solved(NewBatchCircuit(in.B), a) == nil {
		t.Fatal("batch 2 accepted the carry of batch 0")
	}
}

// The close must use the public price where there is one, and the summary binds the result.
func TestCloseRejectsWrongEndPrice(t *testing.T) {
	days := synthDays(t, pnl.SynthConfig{Seed: 13, Days: 2, FillsPerDay: 30, Symbols: 6, Universe: 8, B: 32,
		Opening: 3})
	in := days[0]
	res := run(t, in)
	a, err := CloseAssignment(in, res)
	if err != nil {
		t.Fatal(err)
	}
	for j := range a.EOD {
		if res.CloseState.Slots[j].M.Sign() != 0 {
			a.EOD[j].Price = sv(new(bigInt).Add(pnlPrice(in, res.CloseState.Slots[j].ID), pnl.PriceScaleBig))
			break
		}
	}
	if solved(NewCloseCircuit(), a) == nil {
		t.Fatal("close accepted a price outside the public table")
	}
}

func TestGenesisMustStartAtZero(t *testing.T) {
	days := synthDays(t, pnl.SynthConfig{Seed: 14, Days: 1, FillsPerDay: 10, Symbols: 3, Universe: 3, B: 16,
		Opening: 2})
	start := days[0].Start
	probe := func(edit func(*StateVars)) error {
		a := &genesisProbe{DayIndex: start.DayIndex, Prev: zeroSummaryVars(), In: zeroCarryVars(),
			State: stateVars(start)}
		edit(&a.State)
		return solved(&genesisProbe{}, a)
	}
	if err := probe(func(*StateVars) {}); err != nil {
		t.Fatalf("control genesis must pass: %v", err)
	}
	open := -1
	for j := range start.Slots {
		if start.Slots[j].M.Sign() != 0 {
			open = j
			break
		}
	}
	cases := map[string]func(*StateVars){
		// an opening position with a cost below its mark would book a gain that never happened
		"opening position with unrealized PnL": func(s *StateVars) {
			s.Slots[open].C = sv(new(bigInt).Sub(start.Slots[open].C, pnl.PriceScaleBig))
		},
		"history before the first day": func(s *StateVars) { s.CumRN = 5 },
		"peak before the first day":    func(s *StateVars) { s.AllPeak = 5 },
		"short flag on a flat slot":    func(s *StateVars) { s.Slots[pnl.S-1].Short = 1 },
	}
	for name, edit := range cases {
		if probe(edit) == nil {
			t.Errorf("%s: genesis accepted", name)
		}
	}
}
