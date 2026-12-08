package circuits

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

type (
	fr0    = fr.Element
	bigInt = big.Int
)

func pnlPrice(in *pnl.DayInput, id uint64) *big.Int {
	for _, p := range in.PriceTable {
		if p.SymbolID == id {
			return p.Price
		}
	}
	return new(big.Int)
}

// genesisProbe runs only the start-of-chain rules over a state.
type genesisProbe struct {
	DayIndex frontend.Variable
	Prev     SummaryVars
	In       CarryVars
	State    StateVars
}

func (c *genesisProbe) Define(api frontend.API) error {
	g, err := newGadgets(api)
	if err != nil {
		return err
	}
	g.startOfDay(1, 0, c.DayIndex, &c.Prev, &c.In, &c.State)
	return nil
}
