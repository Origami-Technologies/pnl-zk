package bundle

import "strings"

// Network is a Cardano network Origami anchors on, with its published anchor wallets. An anchor counts only when
// sent from one of them on its day; on a key rotation the old wallet gets its last day in To and stays listed
// forever, since old days are verified against it. Origami's verify page carries the same list.
type Network struct {
	Name     string   `json:"name"`
	Testnet  bool     `json:"testnet"`
	Koios    string   `json:"koios"`
	Explorer string   `json:"explorer"` // transaction URL prefix
	Wallets  []Wallet `json:"wallets"`
}

var Networks = []Network{
	{
		Name:     "Cardano mainnet",
		Koios:    "https://api.koios.rest/api/v1",
		Explorer: "https://cardanoscan.io/transaction/",
		Wallets:  []Wallet{{Address: "addr1v9v5fjppxtvnldkdalywnaqtk2l5ac74wr3u5pf087re0hgfq2ren", From: "2026-12-09"}},
	},
	{
		Name:     "Cardano preprod",
		Testnet:  true,
		Koios:    "https://preprod.koios.rest/api/v1",
		Explorer: "https://preprod.cardanoscan.io/transaction/",
		Wallets:  []Wallet{{Address: "addr_test1vz5vykljse08mjzzjckgl8ec3tdga2uf4z0ncmpaa96arvgul6ad0", From: "2026-12-01"}},
	},
}

// NetworkOf picks the network by the address format (CIP-19: test networks use the addr_test prefix). The address
// only chooses the list: an anchor still has to be sent from a wallet of that list.
func NetworkOf(address string) Network {
	if strings.HasPrefix(address, "addr_test1") {
		return Networks[1]
	}
	return Networks[0]
}
