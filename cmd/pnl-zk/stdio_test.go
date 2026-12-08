package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark/test/unsafekzg"

	"github.com/Origami-Technologies/pnl-zk/internal/contract"
	"github.com/Origami-Technologies/pnl-zk/internal/keys"
	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

func salt(i int) string { return fmt.Sprintf("%032x", 1000+i) }

func price(usd float64) string {
	v, _ := new(big.Float).SetFloat64(usd * 1e12).Int(nil)
	return v.String()
}

// day builds a contract day the way the Python caller does: integers pre-scaled, every salt supplied.
func day(n int, symbols int) *contract.Day {
	d := &contract.Day{DayIndex: 20791, Genesis: &contract.Genesis{AccountTag: salt(0),
		Opening: []contract.Opening{{Symbol: "BTC-USDT", Qty: "1000000000000", Price: price(80000)},
			{Symbol: "ETH-USDT", Short: true, Qty: "2000000000000", Price: price(3000)}}},
		MaxEquity: price(100000), EquitySalt: salt(1), SummarySalt: salt(2)}
	start := uint64(20791) * 86_400_000
	for i := 0; i < n; i++ {
		sym := fmt.Sprintf("S%02d-USDT", i%symbols)
		d.Events = append(d.Events, contract.Event{Symbol: sym, Salt: salt(10 + i), Buy: i%3 != 0, Price: price(1 + float64(i%7)),
			Qty: "5000000000000", Amt: "1000000000", Ts: start + uint64(i)*1000})
	}
	d.Events = append(d.Events, contract.Event{Symbol: "BTC-USDT", Salt: salt(9), Funding: true, AmtNeg: true,
		Price: "0", Qty: "0", Amt: price(3), Ts: start + uint64(n)*1000})
	d.B = keys.SmallBatch
	for b := 0; b < (len(d.Events)+d.B-1)/d.B; b++ {
		d.CarrySalts = append(d.CarrySalts, salt(500+b))
	}
	for i := 0; i < symbols; i++ {
		d.PriceTable = append(d.PriceTable, contract.PriceEntry{Symbol: fmt.Sprintf("S%02d-USDT", i), Price: price(2)})
	}
	d.PriceTable = append(d.PriceTable, contract.PriceEntry{Symbol: "BTC-USDT", Price: price(81000)},
		contract.PriceEntry{Symbol: "ETH-USDT", Price: "0"})
	return d
}

// testKeys, when set, serve the range circuit of capacity testCardDays instead of range90.
var testKeys *keys.Keys

const testCardDays = 4

func exchange(t *testing.T, reqs ...contract.Request) []contract.Response {
	t.Helper()
	var in bytes.Buffer
	for _, r := range reqs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		in.Write(append(b, '\n'))
	}
	var out bytes.Buffer
	s := &server{keys: map[string]*keys.Keys{}, out: json.NewEncoder(&out), cardDays: pnl.CardDays}
	if testKeys != nil {
		s.cardDays = testCardDays
		s.keys[testKeys.Kind.Name] = testKeys
	}
	if err := s.run(&in); err != nil {
		t.Fatal(err)
	}
	var res []contract.Response
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r contract.Response
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		res = append(res, r)
	}
	return res
}

func TestSealChainOverStdio(t *testing.T) {
	d1 := day(700, 40)
	res := exchange(t, contract.Request{Version: contract.Version, ID: "d1", Op: "seal", Day: d1})
	r := res[0]
	if !r.OK || r.Seal == nil {
		t.Fatalf("seal failed: %+v", r.Error)
	}
	s := r.Seal
	if s.B != 256 || s.NBatches != 3 || len(s.Chain) != 4 || s.Chain[3].OutHash != s.SummaryHash {
		t.Fatalf("unexpected chain: b=%d batches=%d chain=%+v", s.B, s.NBatches, s.Chain)
	}
	if root, err := hex.DecodeString(s.DayRoot); err != nil || len(root) != 32 {
		t.Fatalf("day root %q is not 32 bytes", s.DayRoot)
	}
	if s.Chain[0].InHash != strings.Repeat("0", 64) {
		t.Fatal("genesis chain must start from a zero hash")
	}
	// the next day starts from the stored end state and summary, with no events: close only
	d2 := day(0, 40)
	d2.DayIndex, d2.Genesis, d2.Events, d2.CarrySalts = 20792, nil, nil, nil
	d2.Start, d2.Prev = &s.EndState, &s.Summary
	d2.B = 256
	r2 := exchange(t, contract.Request{Version: contract.Version, ID: "d2", Op: "seal", Day: d2})[0]
	if !r2.OK || r2.Seal.NBatches != 0 || len(r2.Seal.Chain) != 1 || r2.Seal.Chain[0].InHash != s.SummaryHash {
		t.Fatalf("empty day does not continue the chain: %+v", r2)
	}
	// sealing the same input twice gives the same roots: the caller may retry
	again := exchange(t, contract.Request{Version: contract.Version, ID: "d1", Op: "seal", Day: d1})[0]
	if again.Seal.DayRoot != s.DayRoot || again.Seal.SummaryHash != s.SummaryHash {
		t.Fatal("seal is not deterministic")
	}
}

func TestErrorsOverStdio(t *testing.T) {
	tooMany := day(600, 70)
	noPlan := day(10, 2)
	res := exchange(t,
		contract.Request{Version: 1, ID: "v", Op: "seal", Day: day(1, 1)},
		contract.Request{Version: contract.Version, ID: "s", Op: "seal", Day: tooMany},
		contract.Request{Version: contract.Version, ID: "p", Op: "prove", Day: noPlan},
		contract.Request{Version: contract.Version, ID: "u", Op: "nope"},
	)
	want := []string{contract.CodeUnsupported, contract.CodeTooManySymbols, contract.CodeBadRequest,
		contract.CodeBadRequest}
	for i, r := range res {
		if r.OK || r.Error == nil || r.Error.Code != want[i] {
			t.Errorf("request %s: want %s, got %+v", r.ID, want[i], r.Error)
		}
	}
}

func TestCardOverStdio(t *testing.T) {
	kind := keys.Range(testCardDays)
	ccs, _, err := keys.Compile(kind)
	if err != nil {
		t.Fatal(err)
	}
	canon, lag, err := unsafekzg.NewSRS(ccs)
	if err != nil {
		t.Fatal(err)
	}
	if testKeys, err = keys.Setup(kind, canon, lag); err != nil {
		t.Fatal(err)
	}
	defer func() { testKeys = nil }()

	var sums []contract.Summary
	d := day(300, 20)
	for i := 0; i < 6; i++ {
		r := exchange(t, contract.Request{Version: contract.Version, ID: "s", Op: "seal", Day: d})[0]
		if !r.OK {
			t.Fatalf("seal day %d: %+v", i, r.Error)
		}
		sums = append(sums, r.Seal.Summary)
		next := day(0, 20)
		next.DayIndex, next.Genesis, next.Events, next.CarrySalts = d.DayIndex+1, nil, nil, nil
		next.Start, next.Prev = &r.Seal.EndState, &r.Seal.Summary
		d = next
	}
	res := exchange(t,
		contract.Request{Version: contract.Version, ID: "c", Op: "card",
			Card: &contract.CardReq{Summaries: sums, CarrySalts: []string{salt(700)}}},
		contract.Request{Version: contract.Version, ID: "bad", Op: "card",
			Card: &contract.CardReq{Summaries: sums}},
		contract.Request{Version: contract.Version, ID: "gap", Op: "card",
			Card: &contract.CardReq{Summaries: append(sums[:1:1], sums[2:]...), CarrySalts: []string{salt(700)}}},
	)
	if len(res) != 6 {
		t.Fatalf("want 2 proofs, card, done and 2 failures, got %+v", res)
	}
	zero := strings.Repeat("0", 64)
	p0, p1 := res[0].Proof, res[1].Proof
	if p0 == nil || p1 == nil || p0.Circuit != kind.Name || p0.InHash != zero || p1.InHash != p0.OutHash ||
		p0.OutHash == zero || p1.OutHash != zero {
		t.Fatalf("segments do not chain: %+v %+v", res[0], res[1])
	}
	for _, p := range []*contract.ProofResult{p0, p1} {
		v := exchange(t, contract.Request{Version: contract.Version, ID: "v", Op: "verify",
			Verify: &contract.VerifyReq{Circuit: kind.Name, Proof: p.Proof, PublicWitness: p.PublicWitness}})[0]
		if !v.Verified {
			t.Fatalf("segment %d does not verify", p.Seq)
		}
	}
	var dec []*pnl.Summary
	for i := range sums {
		segs, err := (&contract.CardReq{Summaries: sums[i : i+1]}).Segments(testCardDays)
		if err != nil {
			t.Fatal(err)
		}
		dec = append(dec, segs[0].Days[0])
	}
	want, err := pnl.ComposeCard(dec)
	if err != nil {
		t.Fatal(err)
	}
	c := res[2].Card
	if c == nil || c.PnL != want.PnL.String() || c.DD != want.DD.String() || c.MaxEq != want.MaxEq.String() ||
		c.NDays != 6 || !res[3].Done {
		t.Fatalf("card %+v, reference %+v", c, want)
	}
	for _, r := range res[4:] {
		if r.OK || r.Error.Code != contract.CodeBadRequest {
			t.Errorf("request %s: want bad_request, got %+v", r.ID, r)
		}
	}
}
