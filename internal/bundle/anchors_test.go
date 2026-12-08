package bundle

import (
	"strings"
	"testing"
)

func TestCheckAnchors(t *testing.T) {
	const day = "2026-12-04"
	root := strings.Repeat("ab", 32)
	ws := []Wallet{{Address: "addr_ours", From: "2026-12-01"},
		{Address: "addr_old", From: "2026-11-01", To: "2026-12-03"}}
	anchor := func(hash string, height int64, index int, sender, r string) ChainTx {
		return ChainTx{Hash: hash, BlockHeight: height, BlockIndex: index, Senders: []string{"addr_x", sender},
			Anchor: &AnchorRecord{V: AnchorVersion, Day: day, Root: r}}
	}
	ref := AnchorRef{Day: day, TxHash: "ours", CombinedRoot: strings.ToUpper(root), BlockHeight: 100}
	cases := map[string]struct {
		txs  []ChainTx
		want string // "" when the day holds
	}{
		"the only anchor": {[]ChainTx{anchor("ours", 100, 1, "addr_ours", root),
			{Hash: "funding", BlockHeight: 99, Senders: []string{"addr_x"}}}, ""},
		"earlier anchor of the day": {[]ChainTx{anchor("ours", 100, 1, "addr_ours", root),
			anchor("first", 100, 0, "addr_ours", strings.Repeat("cd", 32))}, "first (block 100) anchored this day before"},
		"later anchor of the day": {[]ChainTx{anchor("ours", 100, 1, "addr_ours", root),
			anchor("again", 140, 0, "addr_ours", root)}, "anchored this day again in again"},
		"earlier one from an address not in the list": {[]ChainTx{anchor("ours", 100, 1, "addr_ours", root),
			anchor("stranger", 90, 0, "addr_y", strings.Repeat("cd", 32))}, ""},
		"earlier one from an address past its window": {[]ChainTx{anchor("ours", 100, 1, "addr_ours", root),
			anchor("leaked", 90, 0, "addr_old", strings.Repeat("cd", 32))}, ""},
		"earlier one of another version": {[]ChainTx{anchor("ours", 100, 1, "addr_ours", root),
			{Hash: "v1", BlockHeight: 90, Senders: []string{"addr_ours"},
				Anchor: &AnchorRecord{V: 1, Day: day, Root: root}}}, ""},
		"bundle anchor from an address past its window": {[]ChainTx{anchor("ours", 100, 1, "addr_old", root)},
			"not sent from an anchor wallet of that day"},
		"other root":   {[]ChainTx{anchor("ours", 100, 1, "addr_ours", strings.Repeat("cd", 32))}, "does not anchor"},
		"other block":  {[]ChainTx{anchor("ours", 101, 1, "addr_ours", root)}, "is in block 101"},
		"not on chain": {nil, "not found"},
	}
	for name, tc := range cases {
		errs := strings.Join(CheckAnchors([]AnchorRef{ref}, ws, tc.txs), "; ")
		if tc.want == "" && errs != "" || tc.want != "" && !strings.Contains(errs, tc.want) {
			t.Errorf("%s: errors %q, want %q", name, errs, tc.want)
		}
	}
}
