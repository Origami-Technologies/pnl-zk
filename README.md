# pnl-zk

Zero-knowledge proofs of a trading account's PnL, and the verifier for Origami's verified PnL cards.

A PnL card states an account's PnL, return, max drawdown and max equity over a span of days. Every day of the
account's history is proven with PLONK proofs (gnark, BLS12-381) over its fills, funding and end-of-day prices; the
card proof chains the days from the account's first day; the root of every day is anchored on Cardano. The daily
figures stay private: only their salted hashes and the card's totals are public.

This repository is the code that proves the cards and the code that checks them. The verify page of a card
(`https://app.origami.tech/verify/<card id>`) runs the same verifier, compiled to WebAssembly, in the browser.
Running it yourself lets you check a card without trusting Origami's page or servers.

## Verify a card in your browser, offline

1. On the card's verify page, under "Verify without trusting Origami", download the card bundle
   (`pnl-card-<id>.json`).
2. Open [origami-technologies.github.io/pnl-zk](https://origami-technologies.github.io/pnl-zk/), served by GitHub
   from this repository's latest release, and drop the card file on it. To run it fully offline, download
   `pnl-verify.html` from the [latest release](https://github.com/Origami-Technologies/pnl-zk/releases/latest) and
   open it from disk: it is the same file.

The page makes no network requests. It runs this repository's verifier (`internal/bundle`), compiled to
WebAssembly and embedded in the page, and checks every proof and the figures they prove. The anchors on Cardano
it lists with a link to each transaction and the record the transaction must carry: a browser cannot read Cardano
here, the public Koios API sends no CORS headers. The CLI below checks the anchors automatically.

The page is one file of readable HTML and JavaScript plus the embedded verifier, so you can have it reviewed, by
hand or with an AI assistant. To check that the embedded verifier is built from this code, rebuild the page with
the Go version shown at its bottom and compare the verifier sha256:

```sh
git clone https://github.com/Origami-Technologies/pnl-zk && cd pnl-zk
go run ./cmd/pnl-verify-page -o pnl-verify.html
```

Release files also carry GitHub build provenance: `gh attestation verify pnl-verify.html -R Origami-Technologies/pnl-zk`.

## Verify a card with the CLI

Download `pnl-zk` for your platform from the [latest release](https://github.com/Origami-Technologies/pnl-zk/releases/latest),
or build it with Go 1.27.4 or newer:

```sh
go install github.com/Origami-Technologies/pnl-zk/cmd/pnl-zk@latest
```

Then, with the card bundle downloaded as above:

```sh
pnl-zk verify-bundle -bundle pnl-card-<id>.json -koios https://api.koios.rest/api/v1
```

Cards issued on the Origami stage environment are anchored on Cardano preprod, a test network: use
`-koios https://preprod.koios.rest/api/v1`.

The command prints the result as JSON and exits non-zero when the card does not verify. It checks:

- every proof against the verifying keys pinned in the code (`internal/bundle/pins.go`);
- that the days follow one another from the account's first day, and the card's segments chain over them;
- that the end-of-day prices in the bundle are the ones the proofs commit to;
- that each day's data is part of the root anchored that day;
- with `-koios`: that each anchor transaction is on chain, sent from a published anchor wallet valid on that day
  (`internal/bundle/networks.go`; `-wallets FILE` replaces the list), and carries the day and its root under
  metadata label 6765, one anchor per day.

Without `-koios` only the proofs and the bundle are checked. Any Koios instance of the right network will do, and
so will opening each anchor transaction in a Cardano explorer.

## Layout

| Path | What |
|---|---|
| `cmd/pnl-zk` | CLI: `verify-bundle`, and the prover's commands (`stdio`, `keys`, `srs-fetch`, `bench`) |
| `cmd/pnl-verify-wasm` | the verifier compiled to WebAssembly for the verify pages |
| `cmd/pnl-verify-page` | builds `pnl-verify.html`, the offline verify page (`verify.html` is its source) |
| `internal/circuits` | the circuits: day batches, day close, card segments |
| `internal/pnl` | the reference PnL computation the circuits are tested against |
| `internal/bundle` | bundle verification, pinned verifying keys, anchor checks, published anchor wallets |
| `internal/srs` | the Midnight structured reference string, checked against sha256 pins |

## Tests

```sh
go vet ./... && go test ./...
```
