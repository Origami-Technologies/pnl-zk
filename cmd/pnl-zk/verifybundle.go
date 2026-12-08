package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Origami-Technologies/pnl-zk/internal/bundle"
)

// verifyBundle prints the check of a card bundle as JSON and fails when the card does not hold. With -koios it also
// checks the anchor transactions on chain.
func verifyBundle(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify-bundle", flag.ExitOnError)
	path := fs.String("bundle", "", "bundle JSON file")
	koios := fs.String("koios", "", "Koios API base, e.g. https://api.koios.rest/api/v1")
	walletsPath := fs.String("wallets", "",
		`anchor wallets: [{"address": "addr1…", "from": "YYYY-MM-DD", "to": "…"}]; default: the published ones`)
	_ = fs.Parse(args)
	raw, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var b bundle.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	res, _ := bundle.Verify(&b)
	if *koios != "" && res.OK && len(res.Anchors) > 0 {
		ws := bundle.NetworkOf(res.Anchors[0].WalletAddress).Wallets
		if *walletsPath != "" {
			if raw, err = os.ReadFile(*walletsPath); err == nil {
				err = json.Unmarshal(raw, &ws)
			}
			if err != nil {
				return fmt.Errorf("wallets: %w", err)
			}
		}
		txs, err := chainTxs(ctx, &http.Client{Timeout: 8 * time.Second}, *koios, ws, res.Anchors)
		if err != nil {
			return fmt.Errorf("koios: %w", err)
		}
		res.Errors = bundle.CheckAnchors(res.Anchors, ws, txs)
		res.OK = len(res.Errors) == 0
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	if !res.OK {
		return errors.New("the card does not verify")
	}
	return nil
}

type koiosTx struct {
	TxHash      string `json:"tx_hash"`
	BlockHeight int64  `json:"block_height"`
	BlockIndex  int    `json:"tx_block_index"`
	Inputs      []struct {
		PaymentAddr struct {
			Bech32 string `json:"bech32"`
		} `json:"payment_addr"`
	} `json:"inputs"`
	Metadata map[string]json.RawMessage `json:"metadata"`
}

const (
	koiosBatch = 50
	koiosPage  = 1000
)

// chainTxs fetches the anchors' transactions and every transaction of the wallets valid on any of their days:
// bundle.CheckAnchors needs all of a day's anchors from our wallets, not only the one in the bundle.
func chainTxs(ctx context.Context, hc *http.Client, base string, ws []bundle.Wallet,
	anchors []bundle.AnchorRef) ([]bundle.ChainTx, error) {
	seen := map[string]bool{}
	var addrs, hashes []string
	add := func(list *[]string, v string) {
		if !seen[v] {
			seen[v] = true
			*list = append(*list, v)
		}
	}
	for _, a := range anchors {
		add(&hashes, a.TxHash)
		for _, w := range ws {
			if w.ValidOn(a.Day) {
				add(&addrs, w.Address)
			}
		}
	}
	for offset := 0; len(addrs) > 0; offset += koiosPage {
		var page []struct {
			TxHash string `json:"tx_hash"`
		}
		path := fmt.Sprintf("/address_txs?offset=%d&limit=%d", offset, koiosPage)
		if err := koiosPost(ctx, hc, base, path, map[string]any{"_addresses": addrs}, &page); err != nil {
			return nil, err
		}
		for _, tx := range page {
			add(&hashes, tx.TxHash)
		}
		if len(page) < koiosPage {
			break
		}
	}
	var out []bundle.ChainTx
	for lo := 0; lo < len(hashes); lo += koiosBatch {
		var got []koiosTx
		body := map[string]any{"_tx_hashes": hashes[lo:min(lo+koiosBatch, len(hashes))], "_inputs": true,
			"_metadata": true, "_assets": false, "_withdrawals": false, "_certs": false, "_scripts": false,
			"_bytecode": false}
		if err := koiosPost(ctx, hc, base, "/tx_info", body, &got); err != nil {
			return nil, err
		}
		for _, tx := range got {
			c := bundle.ChainTx{Hash: tx.TxHash, BlockHeight: tx.BlockHeight, BlockIndex: tx.BlockIndex}
			for _, in := range tx.Inputs {
				c.Senders = append(c.Senders, in.PaymentAddr.Bech32)
			}
			var rec bundle.AnchorRecord
			if raw, ok := tx.Metadata[bundle.AnchorLabel]; ok && json.Unmarshal(raw, &rec) == nil {
				c.Anchor = &rec
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func koiosPost(ctx context.Context, hc *http.Client, base, path string, body, out any) error {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+path,
		bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if raw, err = io.ReadAll(io.LimitReader(resp.Body, 32<<20)); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return json.Unmarshal(raw, out)
}
