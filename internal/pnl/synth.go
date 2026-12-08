package pnl

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"sort"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// RandomSalt returns a fresh 128-bit salt from the system CSPRNG.
func RandomSalt() (fr.Element, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fr.Element{}, err
	}
	return Fr(new(big.Int).SetBytes(b[:])), nil
}

// SynthConfig drives the synthetic account generator used by tests and benchmarks. No real user data is involved.
type SynthConfig struct {
	Seed         uint64
	FirstDay     uint64
	Days         int
	FillsPerDay  int     // approximate; real counts vary +-30%
	Symbols      int     // symbols the account trades
	Universe     int     // symbols in the public price table (>= Symbols)
	LateFraction float64 // share of a day's fills that arrive after the day was sealed (moved to the next day)
	B            int     // batch size
	Opening      int     // positions held before the chain starts
	EmptyDays    []int   // day offsets with no events at all
	NoPrice      []int   // symbol indexes the price table carries with price 0
}

// SynthSymbol is the internal name of synthetic symbol i.
func SynthSymbol(i int) string { return fmt.Sprintf("SYN%03d-USDT", i) }

func seededSalt(r *mrand.Rand) fr.Element {
	v := new(big.Int).SetUint64(r.Uint64())
	v.Lsh(v, 64)
	v.Or(v, new(big.Int).SetUint64(r.Uint64()))
	return Fr(v)
}

func scaled(x float64, scale float64) *big.Int {
	v, _ := new(big.Float).SetFloat64(x * scale).Int(nil)
	return v
}

// Synth generates a chain of day inputs with their plans; every day's start state is the reference's end state of
// the day before, so the chain is exactly what the platform would seal.
func Synth(cfg SynthConfig) ([]*DayInput, error) {
	r := mrand.New(mrand.NewPCG(cfg.Seed, cfg.Seed^0x9e3779b97f4a7c15))
	if cfg.Universe < cfg.Symbols {
		cfg.Universe = cfg.Symbols
	}
	if cfg.B == 0 {
		cfg.B = 256
	}
	prices := make([]float64, cfg.Universe)
	for i := range prices {
		prices[i] = 0.0005 + r.Float64()*r.Float64()*60000
	}
	traded := r.Perm(cfg.Universe)[:cfg.Symbols]
	ids := make([]uint64, cfg.Universe)
	for i := range ids {
		ids[i] = SymbolID(SynthSymbol(i))
	}
	noPrice := map[int]bool{}
	for _, i := range cfg.NoPrice {
		noPrice[i] = true
	}
	empty := map[int]bool{}
	for _, d := range cfg.EmptyDays {
		empty[d] = true
	}
	pos := map[int]float64{} // only to bias sides toward closes and flips; the truth is the reference
	var opening []OpeningPosition
	for i := 0; i < cfg.Opening && i < len(traded); i++ {
		k := traded[i]
		q := (10 + r.Float64()*1000) / prices[k]
		short := r.IntN(2) == 0
		pos[k] = q
		if short {
			pos[k] = -q
		}
		opening = append(opening, OpeningPosition{SymbolID: ids[k], Short: short, Qty: scaled(q, QtyScale),
			Price: scaled(prices[k], PriceScale)})
	}
	state, err := GenesisState(seededSalt(r), cfg.FirstDay, opening)
	if err != nil {
		return nil, err
	}
	var out []*DayInput
	var carry []Event
	var prev *Summary
	for d := 0; d < cfg.Days; d++ {
		day := cfg.FirstDay + uint64(d)
		dayStart := day * DayMs
		n := cfg.FillsPerDay * (70 + r.IntN(61)) / 100
		if empty[d] {
			n = 0
		}
		ts := make([]uint64, n)
		for i := range ts {
			ts[i] = dayStart + uint64(r.Int64N(DayMs))
		}
		sort.Slice(ts, func(a, b int) bool { return ts[a] < ts[b] })
		var own []Event
		fundingAt := []uint64{dayStart, dayStart + 8*3600_000, dayStart + 16*3600_000}
		fi := 0
		step := func() {
			for i := range prices {
				prices[i] *= 1 + r.NormFloat64()*0.01
				prices[i] = math.Max(prices[i], 1e-6)
			}
		}
		for i := 0; i < n; i++ {
			for fi < len(fundingAt) && fundingAt[fi] <= ts[i] {
				for _, k := range traded {
					if pos[k] != 0 && r.IntN(4) != 0 {
						own = append(own, Event{Salt: seededSalt(r), IsFunding: true, AmtNeg: r.IntN(2) == 0,
							Price: new(big.Int), Qty: new(big.Int), Amt: scaled(0.01+r.Float64()*50, AmtScale),
							Ts: fundingAt[fi], SymbolID: ids[k]})
					}
				}
				fi++
			}
			if i%16 == 0 {
				step()
			}
			k := traded[r.IntN(len(traded))]
			p := prices[k]
			q := (10 + r.Float64()*r.Float64()*20000) / p
			buy := r.IntN(2) == 0
			switch x := r.IntN(10); {
			case x < 3 && pos[k] != 0: // partial or full close
				buy = pos[k] < 0
				q = math.Abs(pos[k]) * []float64{0.25, 0.5, 1}[r.IntN(3)]
			case x < 4 && pos[k] != 0: // flip
				buy = pos[k] < 0
				q = math.Abs(pos[k]) * (1.2 + r.Float64())
			}
			qty := scaled(q, QtyScale)
			if qty.Sign() == 0 {
				qty = big.NewInt(1)
			}
			qf, _ := new(big.Float).SetInt(qty).Float64()
			if buy {
				pos[k] += qf / QtyScale
			} else {
				pos[k] -= qf / QtyScale
			}
			price := scaled(p, PriceScale)
			if price.Sign() == 0 {
				price = big.NewInt(1)
			}
			own = append(own, Event{Salt: seededSalt(r), Buy: buy, Price: price, Qty: qty,
				Amt: scaled(p*q*0.0004, AmtScale), AmtNeg: r.IntN(8) == 0, Ts: ts[i], SymbolID: ids[k]})
		}
		step()
		nLate := int(float64(len(own)) * cfg.LateFraction)
		var moved []Event
		if d+1 < cfg.Days && nLate > 0 && !empty[d+1] {
			moved = append(moved, own[len(own)-nLate:]...)
			own = own[:len(own)-nLate]
			for i := range moved {
				moved[i].IsLate = true
			}
		}
		events := append(append([]Event{}, carry...), own...)
		carry = moved

		table := make([]PriceEntry, cfg.Universe)
		for i := range table {
			table[i] = PriceEntry{Symbol: SynthSymbol(i), SymbolID: ids[i], Price: scaled(prices[i], PriceScale)}
			if table[i].Price.Sign() == 0 {
				table[i].Price = big.NewInt(1)
			}
			if noPrice[i] {
				table[i].Price = new(big.Int)
			}
		}
		in := &DayInput{Start: state, Prev: prev, Events: events, B: cfg.B,
			MaxEquity: scaled(20000+r.Float64()*80000, AmtScale), EquitySalt: seededSalt(r), PriceTable: table,
			SummarySalt: seededSalt(r)}
		for b := 0; b < NBatches(len(events), cfg.B); b++ {
			in.CarrySalts = append(in.CarrySalts, seededSalt(r))
		}
		res, err := RunDay(in)
		if err != nil {
			return nil, fmt.Errorf("synthetic day %d: %w", d, err)
		}
		in.Plan = res.Plan
		out = append(out, in)
		state = res.End
		prev = res.Summary
	}
	return out, nil
}
