package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Origami-Technologies/pnl-zk/internal/bundle"
)

// TestChainTxs: the wallets' transactions page by page, then tx_info in batches of 50 for them and the bundle's own.
func TestChainTxs(t *testing.T) {
	var ours []string
	for i := range koiosPage + 30 {
		ours = append(ours, fmt.Sprintf("t%04d", i))
	}
	var batches []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Addresses []string `json:"_addresses"`
			Hashes    []string `json:"_tx_hashes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch r.URL.Path {
		case "/address_txs":
			if !slices.Equal(req.Addresses, []string{"addr_ours"}) {
				http.Error(w, "addresses", http.StatusBadRequest)
				return
			}
			var offset int
			_, _ = fmt.Sscan(r.URL.Query().Get("offset"), &offset)
			var page []any
			for _, h := range ours[min(offset, len(ours)):min(offset+koiosPage, len(ours))] {
				page = append(page, map[string]any{"tx_hash": h})
			}
			_ = json.NewEncoder(w).Encode(page)
		case "/tx_info":
			batches = append(batches, len(req.Hashes))
			var txs []any
			for i, h := range req.Hashes {
				txs = append(txs, map[string]any{"tx_hash": h, "block_height": 7, "tx_block_index": i,
					"inputs":   []any{map[string]any{"payment_addr": map[string]any{"bech32": "addr_ours"}}},
					"metadata": map[string]any{"6765": map[string]any{"v": 2, "day": "2026-12-04", "root": h}}})
			}
			_ = json.NewEncoder(w).Encode(txs)
		}
	}))
	defer srv.Close()
	ws := []bundle.Wallet{{Address: "addr_ours", From: "2026-12-01"}, {Address: "addr_old", To: "2026-11-30"}}
	txs, err := chainTxs(context.Background(), srv.Client(), srv.URL, ws,
		[]bundle.AnchorRef{{Day: "2026-12-04", TxHash: "elsewhere"}, {Day: "2026-12-05", TxHash: "t0001"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != len(ours)+1 || len(batches) != 21 || batches[0] != koiosBatch || batches[20] != 31 {
		t.Fatalf("%d transactions in batches %v", len(txs), batches)
	}
	if tx := txs[0]; tx.Hash != "elsewhere" || tx.Anchor == nil || tx.Anchor.Root != "elsewhere" ||
		!slices.Equal(tx.Senders, []string{"addr_ours"}) {
		t.Fatalf("parsed %+v", tx)
	}
}
