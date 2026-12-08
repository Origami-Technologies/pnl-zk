package bundle

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Wallet is an anchor address and the days it anchored (YYYY-MM-DD, inclusive); To is empty while it is in use.
type Wallet struct {
	Address string `json:"address"`
	From    string `json:"from"`
	To      string `json:"to"`
}

func (w Wallet) ValidOn(day string) bool { return w.From <= day && (w.To == "" || day <= w.To) }

// AnchorLabel and AnchorVersion: the metadata record of an anchor transaction (docs/verified-pnl/anchor.md).
const (
	AnchorLabel   = "6765"
	AnchorVersion = 2
)

type AnchorRecord struct {
	V    int    `json:"v"`
	Day  string `json:"day"`
	Root string `json:"root"`
}

// ChainTx is what the network says about one transaction.
type ChainTx struct {
	Hash        string
	BlockHeight int64
	BlockIndex  int           // position within its block
	Senders     []string      // addresses of the inputs it spends
	Anchor      *AnchorRecord // its AnchorLabel record, nil without one
}

func (tx *ChainTx) sentFrom(ws []Wallet, day string) bool {
	for _, s := range tx.Senders {
		for _, w := range ws {
			if s == w.Address && w.ValidOn(day) {
				return true
			}
		}
	}
	return false
}

// CheckAnchors checks the anchors of a verified bundle against the network: txs must hold the anchors' own
// transactions and every transaction sent from the wallets in ws. Anyone can write under the label, so an anchor
// counts only when sent from a wallet valid on its day. Of a day's anchors only the first on chain (block height,
// then index in the block) counts, and it must be the bundle's: otherwise the platform could publish two roots for a
// day and show each verifier the one that suits it. Any other anchor of the day fails the day, earlier or later.
func CheckAnchors(anchors []AnchorRef, ws []Wallet, txs []ChainTx) []string {
	ordered := slices.Clone(txs)
	slices.SortFunc(ordered, func(a, b ChainTx) int {
		return cmp.Or(cmp.Compare(a.BlockHeight, b.BlockHeight), cmp.Compare(a.BlockIndex, b.BlockIndex))
	})
	byHash := map[string]*ChainTx{}
	ours := map[string][]*ChainTx{} // day -> its anchors, in chain order
	for i := range ordered {
		tx := &ordered[i]
		byHash[tx.Hash] = tx
		if a := tx.Anchor; a != nil && a.V == AnchorVersion && tx.sentFrom(ws, a.Day) {
			ours[a.Day] = append(ours[a.Day], tx)
		}
	}
	var errs []string
	for _, a := range anchors {
		tx, ok := byHash[a.TxHash]
		if !ok {
			errs = append(errs, fmt.Sprintf("day %s: transaction %s not found", a.Day, a.TxHash))
			continue
		}
		rec := tx.Anchor
		if rec == nil || rec.V != AnchorVersion || rec.Day != a.Day || rec.Root != strings.ToLower(a.CombinedRoot) {
			errs = append(errs, fmt.Sprintf("day %s: transaction %s does not anchor this day's root", a.Day, a.TxHash))
		}
		if !tx.sentFrom(ws, a.Day) {
			errs = append(errs, fmt.Sprintf("day %s: transaction %s is not sent from an anchor wallet of that day",
				a.Day, a.TxHash))
		}
		if tx.BlockHeight != a.BlockHeight {
			errs = append(errs, fmt.Sprintf("day %s: transaction %s is in block %d, the bundle says %d", a.Day,
				a.TxHash, tx.BlockHeight, a.BlockHeight))
		}
		for _, other := range ours[a.Day] {
			switch {
			case other == tx:
			case other.BlockHeight < tx.BlockHeight ||
				other.BlockHeight == tx.BlockHeight && other.BlockIndex < tx.BlockIndex:
				errs = append(errs, fmt.Sprintf("day %s: %s (block %d) anchored this day before %s", a.Day,
					other.Hash, other.BlockHeight, a.TxHash))
			default:
				errs = append(errs, fmt.Sprintf("day %s: the anchor wallet anchored this day again in %s (block %d)",
					a.Day, other.Hash, other.BlockHeight))
			}
		}
	}
	return errs
}
