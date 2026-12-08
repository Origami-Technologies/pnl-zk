// Package pnl holds the data model, the leaf/state/summary encodings and the plain-Go reference of the daily
// account PnL computation. The circuits must reproduce the reference bit for bit: a proof is built against the
// summary hash the reference computed when the day was sealed.
package pnl

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Fixed-point units. Prices are per base unit, quantities in base units (contracts already multiplied by the
// contract value). Money inside the circuit is price*qty, i.e. 1e-24 USD, so nothing but a partial close ever
// divides. Fees, funding and equity arrive with at most 12 decimals in ClickHouse (measured 2026-12-04).
const (
	PriceScale = 1_000_000_000_000
	QtyScale   = 1_000_000_000_000
	AmtScale   = 1_000_000_000_000
	AmtToMoney = PriceScale * QtyScale / AmtScale

	DayMs = 86_400_000

	S           = 64 // symbol slots carried in the account state
	EventsDepth = 20 // events tree is always 2^20 leaves wide, so the day root does not depend on the batch size
	PriceDepth  = 12 // public end-of-day price table of one exchange: up to 4096 symbols

	TsBits       = 48
	PriceBits    = 72  // < 4.7e9 USD per base unit
	QtyBits      = 88  // < 3.1e14 base units
	AmtBits      = 80  // < 1.2e12 USD per fee or funding payment
	EquityBits   = 96  // < 7.9e16 USD
	NotionalBits = 162 // cost basis: a sum of price*qty products
	SignedBits   = 128 // |any PnL-curve value or difference| < 3.4e14 USD; comparisons are sound below it
	SymbolBits   = 48
	SaltBits     = 128
)

// Domain tags keep the three hashed records apart: a carry can never pass for a summary and vice versa.
var (
	TagState   = FrU(0x50534e4c5354) // "PSNLST"
	TagCarry   = FrU(0x50534e4c4341) // "PSNLCA"
	TagSummary = FrU(0x50534e4c5355) // "PSNLSU"
)

var (
	PriceScaleBig = big.NewInt(PriceScale)
	AmtToMoneyBig = new(big.Int).SetUint64(AmtToMoney)
	Pow48         = new(big.Int).Lsh(big.NewInt(1), 48)
	Pow49         = new(big.Int).Lsh(big.NewInt(1), 49)
	Pow72         = new(big.Int).Lsh(big.NewInt(1), 72)
	Pow96         = new(big.Int).Lsh(big.NewInt(1), 96)
	Pow137        = new(big.Int).Lsh(big.NewInt(1), 137)
	Pow160        = new(big.Int).Lsh(big.NewInt(1), 160)
	Pow240        = new(big.Int).Lsh(big.NewInt(1), 240)
)

// DummyIDBase starts the ids of never-used slots. Real symbol ids are below 2^47 (SymbolID), so the two never meet.
const DummyIDBase = uint64(1) << 47

// Event is one leaf of the day's event stream: a fill, a funding payment, or padding.
// Amt is the fee (fills; AmtNeg = rebate) or the funding amount (AmtNeg = paid by the account).
type Event struct {
	Salt      fr.Element // 128-bit
	IsPad     bool
	IsFunding bool
	IsLate    bool // arrived after its own day was sealed; carries its original timestamp
	Buy       bool
	AmtNeg    bool
	Price     *big.Int
	Qty       *big.Int
	Amt       *big.Int
	Ts        uint64 // ms since epoch
	SymbolID  uint64
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func orZero(x *big.Int) *big.Int {
	if x == nil {
		return new(big.Int)
	}
	return x
}

// Packed returns the two words of a leaf:
// e1 = price | qty<<72 | amt<<160 | flags<<240, e2 = ts | symbol<<48 | salt<<96.
func (e Event) Packed() (e1, e2 *big.Int) {
	flags := b2u(e.Buy) | b2u(e.AmtNeg)<<1 | b2u(e.IsFunding)<<2 | b2u(e.IsLate)<<3
	e1 = new(big.Int).Set(orZero(e.Price))
	e1.Add(e1, new(big.Int).Mul(orZero(e.Qty), Pow72))
	e1.Add(e1, new(big.Int).Mul(orZero(e.Amt), Pow160))
	e1.Add(e1, new(big.Int).Mul(new(big.Int).SetUint64(flags), Pow240))
	e2 = new(big.Int).SetUint64(e.Ts)
	e2.Add(e2, new(big.Int).Lsh(new(big.Int).SetUint64(e.SymbolID), 48))
	e2.Add(e2, new(big.Int).Lsh(BigOf(e.Salt), 96))
	return
}

// Leaf is one Poseidon2 compression of the two packed words; the salt sits in the top of the second.
// The events tree has a fixed depth, so a leaf can never be read as an inner node.
func (e Event) Leaf() fr.Element {
	if e.IsPad {
		return fr.Element{}
	}
	e1, e2 := e.Packed()
	return Compress(Fr(e1), Fr(e2))
}

// EquityLeaf commits to the day's maximum wallet balance (one record per account-day).
func EquityLeaf(maxEquity *big.Int, salt fr.Element) fr.Element { return Compress(Fr(maxEquity), salt) }

// Slot is one symbol position: magnitude M (qty units), Short flag, exact cost basis C (money units) and LP, the
// price the position is currently marked at (last fill, or the previous end-of-day price).
type Slot struct {
	ID    uint64
	Short bool
	M     *big.Int
	C     *big.Int
	LP    *big.Int
}

// State is carried from day to day; its hash links consecutive days.
type State struct {
	AccountTag fr.Element
	DayIndex   uint64   // the day this state is the start of
	CumRN      *big.Int // realized + funding - fees since the account's first anchored day, money units
	AllPeak    *big.Int
	AllDD      *big.Int
	AllMaxEq   *big.Int // AmtScale units
	Slots      [S]Slot
}

// PackSlot puts id | short<<48 | m<<49 | lp<<137 into one field element (209 bits); C goes separately.
func PackSlot(sl *Slot) *big.Int {
	v := new(big.Int).SetUint64(sl.ID)
	v.Add(v, new(big.Int).Mul(new(big.Int).SetUint64(b2u(sl.Short)), Pow48))
	v.Add(v, new(big.Int).Mul(sl.M, Pow49))
	v.Add(v, new(big.Int).Mul(sl.LP, Pow137))
	return v
}

func (s *State) Elements() []fr.Element {
	xs := []fr.Element{TagState, s.AccountTag, FrU(s.DayIndex), Fr(s.CumRN), Fr(s.AllPeak), Fr(s.AllDD), Fr(s.AllMaxEq)}
	for j := range s.Slots {
		xs = append(xs, Fr(PackSlot(&s.Slots[j])), Fr(s.Slots[j].C))
	}
	return xs
}

func (s *State) Hash() fr.Element { return Hash(s.Elements()...) }

// FlatState is an account with no positions and no history: every slot empty, labelled with a dummy id.
func FlatState(tag fr.Element, day uint64) *State {
	st := &State{AccountTag: tag, DayIndex: day, CumRN: new(big.Int), AllPeak: new(big.Int), AllDD: new(big.Int),
		AllMaxEq: new(big.Int)}
	for j := range st.Slots {
		st.Slots[j] = Slot{ID: DummyIDBase + uint64(j), M: new(big.Int), C: new(big.Int), LP: new(big.Int)}
	}
	return st
}

// OpeningPosition is a position the account already held when its chain started.
type OpeningPosition struct {
	SymbolID uint64
	Short    bool
	Qty      *big.Int // QtyScale
	Price    *big.Int // PriceScale: the mark it opens at, so its unrealized PnL starts at zero
}

// GenesisState is the first state of an account's chain: no history, and the positions it already held marked at
// their opening price (cost basis = qty * price), so the PnL curve starts at exactly zero.
func GenesisState(tag fr.Element, day uint64, open []OpeningPosition) (*State, error) {
	st := FlatState(tag, day)
	if len(open) > S {
		return nil, errTooManySymbols(len(open))
	}
	for j, p := range open {
		st.Slots[j] = Slot{ID: p.SymbolID, Short: p.Short, M: new(big.Int).Set(p.Qty), LP: new(big.Int).Set(p.Price),
			C: new(big.Int).Mul(p.Qty, p.Price)}
	}
	return st, nil
}

func (s *State) Clone() *State {
	c := *s
	c.CumRN = new(big.Int).Set(s.CumRN)
	c.AllPeak = new(big.Int).Set(s.AllPeak)
	c.AllDD = new(big.Int).Set(s.AllDD)
	c.AllMaxEq = new(big.Int).Set(s.AllMaxEq)
	for j := range s.Slots {
		c.Slots[j].M = new(big.Int).Set(s.Slots[j].M)
		c.Slots[j].C = new(big.Int).Set(s.Slots[j].C)
		c.Slots[j].LP = new(big.Int).Set(s.Slots[j].LP)
	}
	return &c
}

// Summary is the private day result; only its salted hash is public.
type Summary struct {
	AccountTag     fr.Element
	DayIndex       uint64
	StartStateHash fr.Element
	EndStateHash   fr.Element
	StartCum       *big.Int // cumulative PnL (marked to market) at day start, money units
	EndCum         *big.Int
	DayMax         *big.Int
	DayMin         *big.Int
	DayDD          *big.Int
	DayMaxEq       *big.Int // AmtScale units
	Realized       *big.Int
	Fees           *big.Int
	Funding        *big.Int
	NLate          uint64
	NEvents        uint64
	Salt           fr.Element
}

func (s *Summary) Elements() []fr.Element {
	return []fr.Element{TagSummary, s.AccountTag, FrU(s.DayIndex), s.StartStateHash, s.EndStateHash, Fr(s.StartCum),
		Fr(s.EndCum), Fr(s.DayMax), Fr(s.DayMin), Fr(s.DayDD), Fr(s.DayMaxEq), Fr(s.Realized), Fr(s.Fees),
		Fr(s.Funding), FrU(s.NLate), FrU(s.NEvents), s.Salt}
}

func (s *Summary) Hash() fr.Element { return Hash(s.Elements()...) }

// Carry is the state handed from one batch proof of a day to the next (and from the last batch to the close).
// Only its salted hash is public: it holds the account's positions.
type Carry struct {
	AccountTag     fr.Element
	DayIndex       uint64
	NextBatch      uint64 // index of the batch that consumes this carry
	StartStateHash fr.Element
	StateHash      fr.Element // hash of the running state (positions, cumulative PnL) after the batch
	StartCum       *big.Int
	DayMax         *big.Int
	DayMin         *big.Int
	DayDD          *big.Int
	Realized       *big.Int
	Fees           *big.Int
	Funding        *big.Int
	NLate          uint64
	NEvents        uint64
	PrevTs         uint64
	LateOpen       bool // no own event seen yet, late events may still follow
	Complete       bool // the batch that produced it proved that no leaves follow
	Salt           fr.Element
}

func (c *Carry) Elements() []fr.Element {
	return []fr.Element{TagCarry, c.AccountTag, FrU(c.DayIndex), FrU(c.NextBatch), c.StartStateHash, c.StateHash,
		Fr(c.StartCum), Fr(c.DayMax), Fr(c.DayMin), Fr(c.DayDD), Fr(c.Realized), Fr(c.Fees), Fr(c.Funding),
		FrU(c.NLate), FrU(c.NEvents), FrU(c.PrevTs), FrU(b2u(c.LateOpen)), FrU(b2u(c.Complete)), c.Salt}
}

func (c *Carry) Hash() fr.Element { return Hash(c.Elements()...) }

// PriceEntry is a public end-of-day price: the exchange's candle close at 00:00 UTC of the next day.
// Price 0 means the platform had no candle for the symbol; an open position then keeps its last mark.
type PriceEntry struct {
	Symbol   string
	SymbolID uint64
	Price    *big.Int
}

func (p PriceEntry) Leaf() fr.Element { return Hash(FrU(p.SymbolID), Fr(orZero(p.Price))) }

func PriceRoot(table []PriceEntry) fr.Element {
	leaves := make([]fr.Element, len(table))
	for i, p := range table {
		leaves[i] = p.Leaf()
	}
	return MerkleRoot(leaves, PriceDepth)
}
