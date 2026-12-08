# pnl-zk

Zero-knowledge proofs of a trading account's PnL, and the verifier for Origami's verified PnL cards.

A PnL card states an account's PnL, return, max drawdown and max equity over a span of days. Every day of the
account's history is proven with PLONK proofs (gnark, BLS12-381) over its fills, funding and end-of-day prices; the
card proof chains the days from the account's first day; the root of every day is anchored on Cardano. The daily
figures stay private: only their salted hashes and the card's totals are public.

This repository is the code that proves the cards and the code that checks them. The verify page of a card
(`https://app.origami.tech/verify/<card id>`) runs the same verifier, compiled to WebAssembly, in the browser.
Running it yourself lets you check a card without trusting Origami's page or servers.

## Install

Go 1.27.4 or newer:

```sh
go install github.com/Origami-Technologies/pnl-zk/cmd/pnl-zk@latest
```

## Verify a card

1. On the card's verify page, under "Verify without trusting Origami", download the card bundle
   (`pnl-card-<id>.json`) and `wallets.json`, the Cardano wallets that anchor the days.
2. Run:

   ```sh
   pnl-zk verify-bundle -bundle pnl-card-<id>.json \
     -koios https://api.koios.rest/api/v1 -wallets wallets.json
   ```

   Cards issued on the Origami stage environment are anchored on Cardano preprod: use
   `-koios https://preprod.koios.rest/api/v1`.

The command prints the result as JSON and exits non-zero when the card does not verify. It checks:

- every proof against the verifying keys pinned in the code (`internal/bundle/pins.go`);
- that the days follow one another from the account's first day, and the card's segments chain over them;
- that the end-of-day prices in the bundle are the ones the proofs commit to;
- that each day's data is part of the root anchored that day;
- with `-koios` and `-wallets`: that each anchor transaction is on chain, sent from a wallet valid on that day,
  and carries the day and its root under metadata label 6765, one anchor per day.

Without `-koios` only the proofs and the bundle are checked. Koios is a public Cardano API; any Koios instance of
the right network will do, and so will opening each anchor transaction in a Cardano explorer.

## Layout

| Path | What |
|---|---|
| `cmd/pnl-zk` | CLI: `verify-bundle`, and the prover's commands (`stdio`, `keys`, `srs-fetch`, `bench`) |
| `cmd/pnl-verify-wasm` | the verifier compiled to WebAssembly for the verify page |
| `internal/circuits` | the circuits: day batches, day close, card segments |
| `internal/pnl` | the reference PnL computation the circuits are tested against |
| `internal/bundle` | bundle verification, pinned verifying keys, anchor checks |
| `internal/srs` | the Midnight structured reference string, checked against sha256 pins |

## Tests

```sh
go vet ./... && go test ./...
```
