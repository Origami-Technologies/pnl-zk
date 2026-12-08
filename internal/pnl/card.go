package pnl

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// CardDays is the capacity of the card's range circuit; longer cards chain segments.
const CardDays = 90

// TagCardCarry keeps a card carry apart from the day records: it can never pass for a state, a batch carry or a
// summary.
var TagCardCarry = FrU(0x50534e4c4343) // "PSNLCC"

// CardCarry is handed from one card segment proof to the next. Only its salted hash is public: the peak and the
// cumulative PnL of a cut point would otherwise leak values the card does not reveal.
type CardCarry struct {
	AccountTag       fr.Element
	StartCum         *big.Int // cumulative PnL at the start of the card's first segment, money units
	Peak             *big.Int
	DD               *big.Int
	MaxEq            *big.Int // AmtScale units
	EndCum           *big.Int
	LastDay          uint64
	LastEndStateHash fr.Element
	NLate            uint64
	Salt             fr.Element
}

func (c *CardCarry) Elements() []fr.Element {
	return []fr.Element{TagCardCarry, c.AccountTag, Fr(c.StartCum), Fr(c.Peak), Fr(c.DD), Fr(c.MaxEq), Fr(c.EndCum),
		FrU(c.LastDay), c.LastEndStateHash, FrU(c.NLate), c.Salt}
}

func (c *CardCarry) Hash() fr.Element { return Hash(c.Elements()...) }

// Card is what consecutive day summaries compose to.
type Card struct {
	PnL   *big.Int // money units, signed
	DD    *big.Int // money units
	MaxEq *big.Int // AmtScale units
	NLate uint64
}

func (c *CardCarry) Card() *Card {
	return &Card{PnL: new(big.Int).Sub(c.EndCum, c.StartCum), DD: c.DD, MaxEq: c.MaxEq, NLate: c.NLate}
}

// CheckCardDays is what the range circuit enforces on a segment: the days are consecutive, of one account, and
// continue the carry `in` (nil: the first segment).
func CheckCardDays(in *CardCarry, days []*Summary) error {
	if len(days) == 0 {
		return fmt.Errorf("empty segment")
	}
	d0 := days[0]
	if in != nil && (in.AccountTag != d0.AccountTag || d0.DayIndex != in.LastDay+1 ||
		d0.StartStateHash != in.LastEndStateHash || d0.StartCum.Cmp(in.EndCum) != 0) {
		return fmt.Errorf("day %d does not continue the carry ending on day %d", d0.DayIndex, in.LastDay)
	}
	for i, d := range days {
		if i > 0 && (d.DayIndex != days[i-1].DayIndex+1 || d.StartStateHash != days[i-1].EndStateHash) {
			return fmt.Errorf("day %d does not continue day %d", d.DayIndex, days[i-1].DayIndex)
		}
		if d.AccountTag != d0.AccountTag {
			return fmt.Errorf("day %d belongs to another account", d.DayIndex)
		}
	}
	return nil
}

// ContinueCard folds a non-empty run of days into a carry, starting from `in` (nil: values start at the first
// day). Drawdown is glued the way the circuits do it:
// dd = max(dd before the day, dd inside the day, peak before the day - day minimum).
func ContinueCard(in *CardCarry, days []*Summary, salt fr.Element) *CardCarry {
	d0 := days[0]
	c := &CardCarry{AccountTag: d0.AccountTag, StartCum: d0.StartCum, Peak: d0.StartCum, DD: new(big.Int),
		MaxEq: new(big.Int), Salt: salt}
	if in != nil {
		c.StartCum, c.Peak, c.DD, c.MaxEq, c.NLate = in.StartCum, in.Peak, in.DD, in.MaxEq, in.NLate
	}
	for _, d := range days {
		c.DD = maxBig(maxBig(c.DD, d.DayDD), new(big.Int).Sub(c.Peak, d.DayMin))
		c.Peak = maxBig(c.Peak, d.DayMax)
		c.MaxEq = maxBig(c.MaxEq, d.DayMaxEq)
		c.NLate += d.NLate
	}
	last := days[len(days)-1]
	c.EndCum, c.LastDay, c.LastEndStateHash = last.EndCum, last.DayIndex, last.EndStateHash
	return c
}

// ComposeCard is the card of one unbroken run of days.
func ComposeCard(days []*Summary) (*Card, error) {
	if err := CheckCardDays(nil, days); err != nil {
		return nil, err
	}
	return ContinueCard(nil, days, fr.Element{}).Card(), nil
}

// CardSegment is what one range proof covers: its days, the carry it continues (nil for the first) and the carry
// it hands on (Out.Salt is the next segment's secret; for the final segment Out is only the reference result).
type CardSegment struct {
	Days  []*Summary
	In    *CardCarry
	Out   *CardCarry
	Final bool
}

// CardSegments splits days into segments of up to n days from the start and chains them; salts[k] salts the carry
// segment k hands to k+1, so there is one salt per segment but the last.
func CardSegments(days []*Summary, n int, salts []fr.Element) ([]CardSegment, error) {
	k := (len(days) + n - 1) / n
	if k == 0 {
		return nil, fmt.Errorf("no days")
	}
	if len(salts) != k-1 {
		return nil, fmt.Errorf("%d carry salts for %d segments", len(salts), k)
	}
	segs := make([]CardSegment, k)
	var in *CardCarry
	for i := range segs {
		var salt fr.Element
		if i < k-1 {
			salt = salts[i]
		}
		part := days[i*n : min((i+1)*n, len(days))]
		if err := CheckCardDays(in, part); err != nil {
			return nil, err
		}
		out := ContinueCard(in, part, salt)
		segs[i] = CardSegment{Days: part, In: in, Out: out, Final: i == k-1}
		in = out
	}
	return segs, nil
}
