// pnl-zk is the prover of verifiable account PnL: day input in, day root, summary hash and proof chain out.
// It holds no state and reads no database: the caller (python/apps/pnl-prover) owns data, salts and storage.
// Contract and design: docs/verified-pnl/prover.md.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/consensys/gnark/logger"

	"github.com/Origami-Technologies/pnl-zk/internal/keys"
	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
	"github.com/Origami-Technologies/pnl-zk/internal/srs"
)

const usage = `usage: pnl-zk <command> [flags]

  stdio       answer contract requests: JSON Lines on stdin, responses on stdout (-keys DIR -srs DIR)
  srs-fetch   download the pinned prefix of the Midnight powers-of-tau (-out DIR -k LOG2)
  keys        build the proving keys into the cache (-keys DIR -srs DIR -circuits batch256,close)
  bench       measure one circuit on synthetic data (-circuit, -phase count|prove)
  verify-bundle  check a card bundle and print the result (-bundle FILE [-koios URL -wallets FILE])
`

func dirFlags(fs *flag.FlagSet) (keyDir, srsDir *string) {
	keyDir = fs.String("keys", envOr("PNL_ZK_KEY_DIR", "keys"), "key cache dir")
	srsDir = fs.String("srs", envOr("PNL_ZK_SRS_DIR", "srs"), "dir with the fetched SRS prefix")
	return
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	// stdout carries the contract; logs go to stderr
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	logger.Disable()
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "stdio":
		fs := flag.NewFlagSet("stdio", flag.ExitOnError)
		keyDir, srsDir := dirFlags(fs)
		_ = fs.Parse(os.Args[2:])
		s := &server{keyDir: *keyDir, srsDir: *srsDir, cardDays: pnl.CardDays, keys: map[string]*keys.Keys{},
			out: json.NewEncoder(os.Stdout)}
		err = s.run(os.Stdin)
	case "srs-fetch":
		fs := flag.NewFlagSet("srs-fetch", flag.ExitOnError)
		out := fs.String("out", "srs", "output dir")
		k := fs.Int("k", 20, "largest PLONK domain, log2: 20 for batch256, 22 for batch1024")
		_ = fs.Parse(os.Args[2:])
		err = srs.Fetch(ctx, *out, *k)
	case "keys":
		fs := flag.NewFlagSet("keys", flag.ExitOnError)
		keyDir, srsDir := dirFlags(fs)
		names := fs.String("circuits", "batch256,close", "comma-separated circuits")
		_ = fs.Parse(os.Args[2:])
		for _, name := range strings.Split(*names, ",") {
			kind, kerr := kindByName(name)
			if kerr != nil {
				err = kerr
				break
			}
			t := time.Now()
			ks, kerr := keys.Load(kind, *keyDir, *srsDir)
			if kerr != nil {
				err = kerr
				break
			}
			slog.Info("keys ready", "circuit", kind.Name, "constraints", ks.Constraints, "domain_log2", ks.DomainLog,
				"seconds", time.Since(t).Seconds(), "vk_sha256", fmt.Sprintf("%x", sha256.Sum256(ks.VKBytes)))
		}
	case "bench":
		err = bench(os.Args[2:])
	case "verify-bundle":
		err = verifyBundle(ctx, os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error("pnl-zk failed", "command", os.Args[1], "error", err)
		os.Exit(1)
	}
}
