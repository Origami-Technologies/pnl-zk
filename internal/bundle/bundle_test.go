package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test/unsafekzg"

	"github.com/Origami-Technologies/pnl-zk/internal/circuits"
	"github.com/Origami-Technologies/pnl-zk/internal/contract"
	"github.com/Origami-Technologies/pnl-zk/internal/keys"
	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

var field = ecc.BLS12_381.ScalarField()

// Vector from python/apps/pnl-anchor (merkle.build): day 2026-12-04, account tags of 16 bytes 0x01, 0x02, 0x03,
// 0x07, 0xff with daily roots of 32 bytes 0x11, 0x22, 0x33, 0x77, 0x79; tag 0xff is the odd leaf promoted twice.
func TestAnchorPathMatchesPython(t *testing.T) {
	const root = "1b517d6a730f1d68f4cf38fe129b595a62ed31c56f829e5ea9b0fc3caae1a495"
	const (
		l1  = "61f54ad9e0534f6920b834e047bcaf4bf6e1fd446d19ec508bc4c93e7cc7ed42"
		l2  = "4eb122d4c0e0b9d8f4b857c1b3cf5415999b20d0697be5eebdc2f6e31b159d71"
		l3  = "b7f55df014fc76306a2a6b2efdc95bd91d7e2ed7350907e658b4b81a5bdf4062"
		l7  = "ddf9315ce2c3680826ff077cbf4b59a09293bc68205ff6729717ec0d473c8d0b"
		n12 = "91131b7f1867d39993c89cc4a42f7997bf0bfd9c7571daca2911a0bad67736f8"
		n37 = "51b0084084ffb4d205120dca26585baa8c5b279564164741492c786366113fd0"
		lff = "4c192b269a20082ea79b14c5cc20107e077773ca5dc77cc22c54928a2ae30ceb"
		n4  = "4e53b9f30d08312d9a2097d3aec59a2a4c470cf9f46219c256f1814fe37bf53e"
	)
	cases := []struct {
		tag, root byte
		path      []Step
	}{
		{0x01, 0x11, []Step{{"right", l2}, {"right", n37}, {"right", lff}}},
		{0x02, 0x22, []Step{{"left", l1}, {"right", n37}, {"right", lff}}},
		{0x03, 0x33, []Step{{"right", l7}, {"left", n12}, {"right", lff}}},
		{0x07, 0x77, []Step{{"left", l3}, {"left", n12}, {"right", lff}}},
		{0xff, 0x79, []Step{{"left", n4}}},
	}
	day, _ := dayIndex("2026-12-04")
	for _, c := range cases {
		var tag [TagSize]byte
		var dr [32]byte
		copy(tag[:], bytes.Repeat([]byte{c.tag}, TagSize))
		copy(dr[:], bytes.Repeat([]byte{c.root}, 32))
		got, err := anchorRoot(tag, day, dr, c.path)
		if err != nil || hex.EncodeToString(got[:]) != root {
			t.Errorf("tag %x: root %x (%v), python %s", c.tag, got, err, root)
		}
		if got, _ := anchorRoot(tag, day+1, dr, c.path); hex.EncodeToString(got[:]) == root {
			t.Errorf("tag %x: the path verifies on another day", c.tag)
		}
	}
}

// fake proofs bind the public witness to the key, so a swapped or edited proof fails as a real one would; the
// plonk check itself is covered by TestPlonkCheck.
func fakeProof(vk []byte, public []byte) []byte {
	h := sha256.Sum256(append(append([]byte{}, vk...), public...))
	return h[:]
}

func witnessBytes(public fr.Vector) []byte {
	var b bytes.Buffer
	w := make([]byte, 12)
	w[3], w[11] = byte(len(public)), byte(len(public))
	b.Write(w)
	for i := range public {
		x := public[i].Bytes()
		b.Write(x[:])
	}
	return b.Bytes()
}

func fakeCheck() proofCheck {
	return func(vk, proof []byte, public fr.Vector) error {
		if !bytes.Equal(proof, fakeProof(vk, witnessBytes(public))) {
			return errors.New("fake proof does not match")
		}
		return nil
	}
}

const testCap = 4

type fixture struct {
	b *Bundle
	v verifier
}

func publicBytes(t *testing.T, a frontend.Circuit) []byte {
	t.Helper()
	w, err := frontend.NewWitness(a, field, frontend.PublicOnly())
	if err != nil {
		t.Fatal(err)
	}
	b, err := w.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newFixture: 6 days from the chain's genesis, the card over the last 4 (one segment), all time in two segments.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	const b = 32
	ins, err := pnl.Synth(pnl.SynthConfig{Seed: 4, FirstDay: 20791, Days: 6, FillsPerDay: 40, Symbols: 4,
		Universe: 6, LateFraction: 0.1, B: b, EmptyDays: []int{3}})
	if err != nil {
		t.Fatal(err)
	}
	batch := fmt.Sprintf("batch%d", b)
	card := fmt.Sprintf("range%d", testCap)
	vks := map[string][]byte{}
	pins := map[string]string{}
	for _, name := range []string{batch, "close", card} {
		vks[name] = []byte("vk of " + name)
		h := sha256.Sum256(vks[name])
		pins[name] = hex.EncodeToString(h[:])
	}
	f := &fixture{v: verifier{pins: pins, card: card, cardDays: testCap, newCheck: fakeCheck}}
	tag := ins[0].Start.AccountTag.Marshal()
	if !bytes.Equal(tag[:fr.Bytes-TagSize], make([]byte, fr.Bytes-TagSize)) {
		t.Fatal("synthetic account tag is wider than 128 bits")
	}
	var tagKey [TagSize]byte
	copy(tagKey[:], tag[fr.Bytes-TagSize:])
	bd := &Bundle{Version: Version, CardID: "c1", Exchange: "bybit",
		AccountTag: hex.EncodeToString(tagKey[:]), GenesisDay: "2026-12-04",
		FirstDay: "2026-12-06", LastDay: "2026-12-09", VerifyingKeys: vks, PriceTables: map[string][]contract.PriceEntry{}}
	var sums []*pnl.Summary
	for i, in := range ins {
		res, err := pnl.RunDay(in)
		if err != nil {
			t.Fatal(err)
		}
		sums = append(sums, res.Summary)
		name := dayName(in.Start.DayIndex)
		d := Day{Day: name, DayRoot: contract.FrHex(res.DayRoot), PriceRoot: contract.FrHex(pnl.PriceRoot(in.PriceTable))}
		for j := range res.Batches {
			a, err := circuits.BatchAssignment(in, res, j)
			if err != nil {
				t.Fatal(err)
			}
			pub := publicBytes(t, a)
			d.Proofs = append(d.Proofs, Proof{Seq: j, Circuit: batch, Proof: fakeProof(vks[batch], pub), PublicWitness: pub})
		}
		a, err := circuits.CloseAssignment(in, res)
		if err != nil {
			t.Fatal(err)
		}
		pub := publicBytes(t, a)
		d.Proofs = append(d.Proofs, Proof{Seq: len(res.Batches), Circuit: "close",
			Proof: fakeProof(vks["close"], pub), PublicWitness: pub})
		sib := sha256.Sum256([]byte{byte(i)})
		d.Anchor = Anchor{Path: []Step{{"left", hex.EncodeToString(sib[:])}}, TxHash: fmt.Sprintf("tx%d", i)}
		var dr [32]byte
		copy(dr[:], res.DayRoot.Marshal())
		root, _ := anchorRoot(tagKey, in.Start.DayIndex, dr, d.Anchor.Path)
		d.Anchor.CombinedRoot = hex.EncodeToString(root[:])
		for _, p := range in.PriceTable {
			bd.PriceTables[name] = append(bd.PriceTables[name], contract.PriceEntry{Symbol: p.Symbol,
				Price: p.Price.String()})
		}
		bd.Days = append(bd.Days, d)
	}
	chain := func(days []*pnl.Summary) []CardProof {
		segs, err := pnl.CardSegments(days, testCap, []fr.Element{pnl.FrU(1), pnl.FrU(2)}[:(len(days)-1)/testCap])
		if err != nil {
			t.Fatal(err)
		}
		var out []CardProof
		for k := range segs {
			a, err := circuits.CardAssignment(&segs[k], testCap)
			if err != nil {
				t.Fatal(err)
			}
			pub := publicBytes(t, a)
			out = append(out, CardProof{Seq: k, Proof: fakeProof(vks[card], pub), PublicWitness: pub})
		}
		return out
	}
	bd.Chains.Period = chain(sums[2:])
	bd.Chains.AllTime = chain(sums)
	f.b = bd
	return f
}

func TestHonestBundle(t *testing.T) {
	f := newFixture(t)
	r, err := f.v.verify(f.b)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.b.Days[0].Proofs) < 3 {
		t.Fatal("the fixture should have a day with several batches")
	}
	if r.Period.Days != 4 || r.AllTime.Days != 6 || len(r.Anchors) != 6 || r.AllTime.NLate == 0 {
		t.Fatalf("unexpected result %+v %+v", r.Period, r.AllTime)
	}
	if r.Period.PnL == r.AllTime.PnL {
		t.Fatal("period and all time should differ")
	}
}

func TestTamperedBundle(t *testing.T) {
	cases := map[string]struct {
		edit func(b *Bundle)
		want string
	}{
		"swapped proof": {func(b *Bundle) {
			b.Days[1].Proofs[0].Proof, b.Days[2].Proofs[0].Proof = b.Days[2].Proofs[0].Proof, b.Days[1].Proofs[0].Proof
		}, "day 2026-12-05 proof 0"},
		"broken day link": {func(b *Bundle) {
			// a valid proof of the day started from another previous summary
			p := &b.Days[2].Proofs[0]
			in, _ := publicInputs(p.PublicWitness, batchPublic)
			in[2].SetUint64(77)
			p.PublicWitness = witnessBytes(in)
			p.Proof = fakeProof(b.VerifyingKeys[p.Circuit], p.PublicWitness)
		}, "day 2026-12-06 proof 0 (batch32): does not continue"},
		"dropped batch": {func(b *Bundle) {
			b.Days[0].Proofs = b.Days[0].Proofs[1:]
			for i := range b.Days[0].Proofs {
				b.Days[0].Proofs[i].Seq = i
			}
		}, "does not continue the previous proof"},
		"wrong path": {func(b *Bundle) { b.Days[4].Anchor.Path[0].Side = "right" }, "day 2026-12-08 anchor"},
		"wrong combined root": {func(b *Bundle) { b.Days[5].Anchor.CombinedRoot = strings.Repeat("0", 64) },
			"day 2026-12-09 anchor"},
		"wrong price": {func(b *Bundle) {
			b.PriceTables["2026-12-07"][0].Price += "1"
		}, "day 2026-12-07: price table does not hash"},
		"wrong period span":           {func(b *Bundle) { b.FirstDay = "2026-12-07" }, "period segment 0: starts on"},
		"period shorter than claimed": {func(b *Bundle) { b.FirstDay = "2026-12-05" }, "period segment 0: starts on"},
		"chains swapped": {func(b *Bundle) { b.Chains.Period, b.Chains.AllTime = b.Chains.AllTime, b.Chains.Period },
			"period segment 0"},
		"segment dropped": {func(b *Bundle) { b.Chains.AllTime = b.Chains.AllTime[1:] }, "all_time segment 0"},
		"another account tag": {func(b *Bundle) { b.AccountTag = strings.Repeat("01", TagSize) },
			"day 2026-12-04 anchor: path does not lead"},
		"another account tag, the cards": {func(b *Bundle) { b.AccountTag = strings.Repeat("01", TagSize) },
			"account tag differs"},
		"short account tag": {func(b *Bundle) { b.AccountTag = "01" }, "is not 16 bytes"},
		"unpinned key":      {func(b *Bundle) { b.VerifyingKeys["close"] = []byte("other") }, "not the pinned one"},
		"unknown circuit":   {func(b *Bundle) { b.Days[0].Proofs[0].Circuit = "batch64" }, "batch64"},
	}
	for name, tc := range cases {
		f := newFixture(t)
		tc.edit(f.b)
		r, err := f.v.verify(f.b)
		if err == nil || r.OK {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", name, err, tc.want)
		}
	}
}

// TestPlonkCheck runs the real verifier on a small range circuit with a throwaway SRS.
func TestPlonkCheck(t *testing.T) {
	kind := keys.Range(testCap)
	ccs, _, err := keys.Compile(kind)
	if err != nil {
		t.Fatal(err)
	}
	canon, lag, err := unsafekzg.NewSRS(ccs)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keys.Setup(kind, canon, lag)
	if err != nil {
		t.Fatal(err)
	}
	ins, err := pnl.Synth(pnl.SynthConfig{Seed: 6, FirstDay: 20791, Days: 5, FillsPerDay: 10, Symbols: 3,
		Universe: 4, B: 16})
	if err != nil {
		t.Fatal(err)
	}
	var sums []*pnl.Summary
	for _, in := range ins {
		res, err := pnl.RunDay(in)
		if err != nil {
			t.Fatal(err)
		}
		sums = append(sums, res.Summary)
	}
	segs, err := pnl.CardSegments(sums, testCap, []fr.Element{pnl.FrU(9)})
	if err != nil {
		t.Fatal(err)
	}
	var proofs, publics [][]byte
	for k := range segs {
		a, err := circuits.CardAssignment(&segs[k], testCap)
		if err != nil {
			t.Fatal(err)
		}
		p, pub, err := ks.Prove(a)
		if err != nil {
			t.Fatal(err)
		}
		proofs, publics = append(proofs, p), append(publics, pub)
	}
	check := plonkCheck()
	for k := range segs {
		in, err := publicInputs(publics[k], cardFixed+testCap)
		if err != nil {
			t.Fatal(err)
		}
		if err := check(ks.VKBytes, proofs[k], in); err != nil {
			t.Fatalf("segment %d: %v", k, err)
		}
		other, _ := publicInputs(publics[1-k], cardFixed+testCap)
		if check(ks.VKBytes, proofs[k], other) == nil {
			t.Fatalf("segment %d: proof accepted with another segment's inputs", k)
		}
	}
}
