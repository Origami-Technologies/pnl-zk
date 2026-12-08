// Package contract is the versioned I/O of pnl-zk: JSON Lines on stdin and stdout, one request per line, one or more
// response lines per request. The caller owns all data and state, including every salt; pnl-zk only computes.
// Integers are decimal strings (values already scaled by the caller), field elements and salts are hex.
// The contract is described for callers in docs/verified-pnl/prover.md; any change to it bumps Version.
package contract

import (
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

// Version of the contract; requests with another version are refused.
const Version = 2

// Error codes of a failed response.
const (
	CodeBadRequest      = "bad_request"
	CodeUnsupported     = "unsupported_version"
	CodeTooManySymbols  = "too_many_symbols"
	CodeInvalidDay      = "invalid_day"
	CodeSymbolCollision = "symbol_id_collision"
	CodeInternal        = "internal"
)

type Request struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	// Op is seal (roots and summary of a day), prove (its proof chain), card (range proofs over sealed days), verify
	// (one proof) or keys (verifying keys).
	Op   string `json:"op"`
	Day  *Day   `json:"day,omitempty"`
	Seqs []int  `json:"seqs,omitempty"` // prove: the proofs to make; empty means all
	// keys: the circuits to build or load (batch256, batch1024, close, range90) and report the verifying keys of
	Circuits []string   `json:"circuits,omitempty"`
	Verify   *VerifyReq `json:"verify,omitempty"`
	Card     *CardReq   `json:"card,omitempty"`
}

// CardReq is a run of consecutive days of one account, as seal returned their summaries. Days are cut into
// segments of the range circuit's capacity from the start; each segment but the last hands a carry salted with
// its own CarrySalts entry to the next.
type CardReq struct {
	Summaries  []Summary `json:"summaries"`
	CarrySalts []string  `json:"carry_salts"`
}

// Segments decodes the request into the segments of a card of capacity n days per proof.
func (r *CardReq) Segments(n int) ([]pnl.CardSegment, error) {
	var d decoder
	sums := make([]*pnl.Summary, len(r.Summaries))
	for i := range r.Summaries {
		sums[i] = d.summary(&r.Summaries[i])
	}
	salts := make([]fr.Element, len(r.CarrySalts))
	for i, s := range r.CarrySalts {
		salts[i] = d.salt(s)
	}
	if d.err != nil {
		return nil, d.err
	}
	return pnl.CardSegments(sums, n, salts)
}

// CardResult is what the final segment reveals; Return = PnL / MaxEq is left to the reader (none when MaxEq is 0).
type CardResult struct {
	PnL   string `json:"pnl"`    // 1e-24 USD, signed
	DD    string `json:"dd"`     // 1e-24 USD
	MaxEq string `json:"max_eq"` // 1e-12 USD
	NLate uint64 `json:"n_late"`
	NDays int    `json:"n_days"`
}

// Day is one account-day. Exactly one of Start (the previous day's end_state, passed back verbatim) and Genesis.
type Day struct {
	DayIndex    uint64       `json:"day_index"` // days since 1970-01-01
	Start       *State       `json:"start,omitempty"`
	Genesis     *Genesis     `json:"genesis,omitempty"`
	Prev        *Summary     `json:"prev,omitempty"` // the previous day's summary; absent with Genesis
	Events      []Event      `json:"events"`         // late events first, then the day's own, time ordered
	B           int          `json:"b"`              // batch size: 256 or 1024, chosen by the caller
	MaxEquity   string       `json:"max_equity"`     // 1e-12 USD
	EquitySalt  string       `json:"equity_salt"`
	SummarySalt string       `json:"summary_salt"`
	CarrySalts  []string     `json:"carry_salts"` // one per batch: ceil(len(events) / b)
	PriceTable  []PriceEntry `json:"price_table"`
	// Plan is the slot plan seal returned. Pass it back to prove: a later release then proves exactly what was sealed.
	Plan [][]uint64 `json:"plan,omitempty"`
}

// Genesis starts an account's chain: no history, opening positions marked at their own price.
type Genesis struct {
	AccountTag string    `json:"account_tag"` // 128-bit pseudonym of the account in proofs
	Opening    []Opening `json:"opening"`
}

type Opening struct {
	Symbol string `json:"symbol"`
	Short  bool   `json:"short,omitempty"`
	Qty    string `json:"qty"`   // base units, 1e-12
	Price  string `json:"price"` // 1e-12 USD
}

type Event struct {
	Symbol  string `json:"symbol"`
	Salt    string `json:"salt"`
	Funding bool   `json:"funding,omitempty"`
	Late    bool   `json:"late,omitempty"`
	Buy     bool   `json:"buy,omitempty"`
	AmtNeg  bool   `json:"amt_neg,omitempty"` // rebate (fill) or funding paid
	Price   string `json:"price"`             // 1e-12 USD per base unit; "0" for funding
	Qty     string `json:"qty"`               // base units, 1e-12; "0" for funding
	Amt     string `json:"amt"`               // fee or funding, 1e-12 USD, unsigned
	Ts      uint64 `json:"ts"`                // ms since epoch
}

// PriceEntry is a row of the exchange's public end-of-day table; price "0" when there was no candle.
type PriceEntry struct {
	Symbol string `json:"symbol"`
	Price  string `json:"price"`
}

type Slot struct {
	ID    uint64 `json:"id"`
	Short bool   `json:"short,omitempty"`
	M     string `json:"m"`
	C     string `json:"c"`
	LP    string `json:"lp"`
}

// State is opaque to the caller: stored as returned and passed back as the next day's start.
type State struct {
	AccountTag string `json:"account_tag"`
	DayIndex   uint64 `json:"day_index"`
	CumRN      string `json:"cum_rn"`
	AllPeak    string `json:"all_peak"`
	AllDD      string `json:"all_dd"`
	AllMaxEq   string `json:"all_max_eq"`
	Slots      []Slot `json:"slots"`
}

// Summary is the private day result (money in 1e-24 USD, equity in 1e-12); its hash is public.
type Summary struct {
	AccountTag     string `json:"account_tag"`
	DayIndex       uint64 `json:"day_index"`
	StartStateHash string `json:"start_state_hash"`
	EndStateHash   string `json:"end_state_hash"`
	StartCum       string `json:"start_cum"`
	EndCum         string `json:"end_cum"`
	DayMax         string `json:"day_max"`
	DayMin         string `json:"day_min"`
	DayDD          string `json:"day_dd"`
	DayMaxEq       string `json:"day_max_eq"`
	Realized       string `json:"realized"`
	Fees           string `json:"fees"`
	Funding        string `json:"funding"`
	NLate          uint64 `json:"n_late"`
	NEvents        uint64 `json:"n_events"`
	Salt           string `json:"salt"`
}

type VerifyReq struct {
	Circuit       string `json:"circuit"`
	Proof         []byte `json:"proof"`          // base64 in JSON
	PublicWitness []byte `json:"public_witness"` // base64 in JSON
}

type Response struct {
	Version  int          `json:"version"`
	ID       string       `json:"id"`
	Op       string       `json:"op"`
	OK       bool         `json:"ok"`
	Error    *Error       `json:"error,omitempty"`
	Seal     *SealResult  `json:"seal,omitempty"`
	Proof    *ProofResult `json:"proof,omitempty"`
	Card     *CardResult  `json:"card,omitempty"`
	Done     bool         `json:"done,omitempty"` // prove, card: the last line of the request
	Verified bool         `json:"verified,omitempty"`
	Keys     []KeyInfo    `json:"keys,omitempty"`
}

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// SealResult is everything the caller stores for a sealed day; DayRoot goes to the anchor (32 bytes, big-endian).
type SealResult struct {
	B           int        `json:"b"`
	NBatches    int        `json:"n_batches"`
	Plan        [][]uint64 `json:"plan"`
	EventsRoot  string     `json:"events_root"`
	EquityLeaf  string     `json:"equity_leaf"`
	DayRoot     string     `json:"day_root"`
	PriceRoot   string     `json:"price_root"`
	Summary     Summary    `json:"summary"`
	SummaryHash string     `json:"summary_hash"`
	StartState  State      `json:"start_state"`
	EndState    State      `json:"end_state"`
	Chain       []Link     `json:"chain"` // the proofs this day needs, in order
}

// Link is one proof of the chain: batches 0..k-1, then the close (seq k). InHash of the first is the previous
// summary hash (zero at genesis), OutHash of the close is the summary hash.
type Link struct {
	Seq     int    `json:"seq"`
	Circuit string `json:"circuit"`
	InHash  string `json:"in_hash"`
	OutHash string `json:"out_hash"`
}

type ProofResult struct {
	Link
	Proof         []byte  `json:"proof"`
	PublicWitness []byte  `json:"public_witness"`
	Seconds       float64 `json:"seconds"`
}

type KeyInfo struct {
	Circuit     string `json:"circuit"`
	CCSHash     string `json:"ccs_hash"`
	VK          []byte `json:"vk"`
	Constraints int    `json:"constraints"`
	DomainLog   int    `json:"domain_log2"`
}

// FrHex is a field element as 32 bytes big-endian, hex.
func FrHex(e fr.Element) string {
	b := e.Bytes()
	return hex.EncodeToString(b[:])
}

type decoder struct{ err error }

func (d *decoder) fail(format string, args ...any) {
	if d.err == nil {
		d.err = fmt.Errorf(format, args...)
	}
}

func (d *decoder) big(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		d.fail("bad integer %q", s)
		return new(big.Int)
	}
	return v
}

func (d *decoder) uint(s string) *big.Int {
	v := d.big(s)
	if v.Sign() < 0 {
		d.fail("negative value %q", s)
	}
	return v
}

func (d *decoder) fr(s string) fr.Element {
	var e fr.Element
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != fr.Bytes {
		d.fail("bad field element %q", s)
		return e
	}
	if err := e.SetBytesCanonical(b); err != nil {
		d.fail("field element %q: %v", s, err)
	}
	return e
}

// salt reads a 128-bit salt: 16 bytes of hex.
func (d *decoder) salt(s string) fr.Element {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		d.fail("salt must be 16 bytes of hex, got %q", s)
		return fr.Element{}
	}
	return pnl.Fr(new(big.Int).SetBytes(b))
}

func bigStr(x *big.Int) string {
	if x == nil {
		return "0"
	}
	return x.String()
}

func FromState(st *pnl.State) State {
	r := State{AccountTag: FrHex(st.AccountTag), DayIndex: st.DayIndex, CumRN: bigStr(st.CumRN),
		AllPeak: bigStr(st.AllPeak), AllDD: bigStr(st.AllDD), AllMaxEq: bigStr(st.AllMaxEq)}
	for _, sl := range st.Slots {
		r.Slots = append(r.Slots, Slot{ID: sl.ID, Short: sl.Short, M: bigStr(sl.M), C: bigStr(sl.C), LP: bigStr(sl.LP)})
	}
	return r
}

func (d *decoder) state(r *State) *pnl.State {
	if len(r.Slots) != pnl.S {
		d.fail("state with %d slots, circuit has %d", len(r.Slots), pnl.S)
		return pnl.FlatState(fr.Element{}, 0)
	}
	st := &pnl.State{AccountTag: d.fr(r.AccountTag), DayIndex: r.DayIndex, CumRN: d.big(r.CumRN),
		AllPeak: d.big(r.AllPeak), AllDD: d.big(r.AllDD), AllMaxEq: d.big(r.AllMaxEq)}
	for j, sl := range r.Slots {
		st.Slots[j] = pnl.Slot{ID: sl.ID, Short: sl.Short, M: d.uint(sl.M), C: d.uint(sl.C), LP: d.uint(sl.LP)}
	}
	return st
}

func FromSummary(s *pnl.Summary) Summary {
	return Summary{AccountTag: FrHex(s.AccountTag), DayIndex: s.DayIndex, StartStateHash: FrHex(s.StartStateHash),
		EndStateHash: FrHex(s.EndStateHash), StartCum: bigStr(s.StartCum), EndCum: bigStr(s.EndCum),
		DayMax: bigStr(s.DayMax), DayMin: bigStr(s.DayMin), DayDD: bigStr(s.DayDD), DayMaxEq: bigStr(s.DayMaxEq),
		Realized: bigStr(s.Realized), Fees: bigStr(s.Fees), Funding: bigStr(s.Funding), NLate: s.NLate,
		NEvents: s.NEvents, Salt: FrHex(s.Salt)}
}

func (d *decoder) summary(r *Summary) *pnl.Summary {
	return &pnl.Summary{AccountTag: d.fr(r.AccountTag), DayIndex: r.DayIndex, StartStateHash: d.fr(r.StartStateHash),
		EndStateHash: d.fr(r.EndStateHash), StartCum: d.big(r.StartCum), EndCum: d.big(r.EndCum),
		DayMax: d.big(r.DayMax), DayMin: d.big(r.DayMin), DayDD: d.big(r.DayDD), DayMaxEq: d.big(r.DayMaxEq),
		Realized: d.big(r.Realized), Fees: d.big(r.Fees), Funding: d.big(r.Funding), NLate: r.NLate,
		NEvents: r.NEvents, Salt: d.fr(r.Salt)}
}

// PriceTable resolves symbol ids; two names with one id cannot share a table.
func PriceTable(entries []PriceEntry) ([]pnl.PriceEntry, error) {
	var d decoder
	if len(entries) > 1<<pnl.PriceDepth {
		return nil, fmt.Errorf("price table has %d entries, capacity %d", len(entries), 1<<pnl.PriceDepth)
	}
	byID := map[uint64]string{}
	out := make([]pnl.PriceEntry, len(entries))
	for i, p := range entries {
		id := pnl.SymbolID(p.Symbol)
		if other, dup := byID[id]; dup {
			return nil, &CollisionError{A: other, B: p.Symbol}
		}
		byID[id] = p.Symbol
		out[i] = pnl.PriceEntry{Symbol: p.Symbol, SymbolID: id, Price: d.uint(p.Price)}
	}
	return out, d.err
}

// CollisionError: two symbols of one table hash to the same id.
type CollisionError struct{ A, B string }

func (e *CollisionError) Error() string {
	return fmt.Sprintf("symbols %s and %s share an id", e.A, e.B)
}

// DayInput converts a request day into the reference input.
func (r *Day) DayInput() (*pnl.DayInput, error) {
	var d decoder
	if (r.Start == nil) == (r.Genesis == nil) {
		return nil, fmt.Errorf("exactly one of start and genesis")
	}
	if (r.Genesis != nil) != (r.Prev == nil) {
		return nil, fmt.Errorf("prev is required with start and forbidden with genesis")
	}
	table, err := PriceTable(r.PriceTable)
	if err != nil {
		return nil, err
	}
	in := &pnl.DayInput{B: r.B, MaxEquity: d.uint(r.MaxEquity), EquitySalt: d.salt(r.EquitySalt),
		SummarySalt: d.salt(r.SummarySalt), PriceTable: table}
	if r.Start != nil {
		in.Start = d.state(r.Start)
		in.Prev = d.summary(r.Prev)
		if in.Start.DayIndex != r.DayIndex {
			d.fail("start state is for day %d, request for day %d", in.Start.DayIndex, r.DayIndex)
		}
	} else {
		var open []pnl.OpeningPosition
		for _, o := range r.Genesis.Opening {
			open = append(open, pnl.OpeningPosition{SymbolID: pnl.SymbolID(o.Symbol), Short: o.Short, Qty: d.uint(o.Qty),
				Price: d.uint(o.Price)})
		}
		if d.err == nil {
			if in.Start, err = pnl.GenesisState(d.salt(r.Genesis.AccountTag), r.DayIndex, open); err != nil {
				return nil, err
			}
		}
	}
	for _, e := range r.Events {
		in.Events = append(in.Events, pnl.Event{Salt: d.salt(e.Salt), IsFunding: e.Funding, IsLate: e.Late, Buy: e.Buy,
			AmtNeg: e.AmtNeg, Price: d.uint(e.Price), Qty: d.uint(e.Qty), Amt: d.uint(e.Amt), Ts: e.Ts,
			SymbolID: pnl.SymbolID(e.Symbol)})
	}
	for _, s := range r.CarrySalts {
		in.CarrySalts = append(in.CarrySalts, d.salt(s))
	}
	if len(in.Events) > 0 && len(r.CarrySalts) != pnl.NBatches(len(in.Events), r.B) {
		d.fail("%d carry salts for %d batches", len(r.CarrySalts), pnl.NBatches(len(in.Events), r.B))
	}
	for _, p := range r.Plan {
		if len(p) != pnl.S {
			d.fail("plan row with %d slots", len(p))
			break
		}
		var ids [pnl.S]uint64
		copy(ids[:], p)
		in.Plan = append(in.Plan, ids)
	}
	return in, d.err
}

func FromPlan(plan [][pnl.S]uint64) [][]uint64 {
	out := make([][]uint64, len(plan))
	for i, p := range plan {
		out[i] = append([]uint64(nil), p[:]...)
	}
	return out
}
