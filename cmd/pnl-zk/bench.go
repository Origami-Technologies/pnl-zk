package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/circuits"
	"github.com/Origami-Technologies/pnl-zk/internal/keys"
	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

// bench measures one circuit on synthetic data: `count` compiles only; `prove` sets up (or loads cached) keys and
// proves. Run each phase in its own process so the peak RSS is that phase's own.
func bench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	kindName := fs.String("circuit", "batch1024", "batch<B> | close | range<N>")
	phase := fs.String("phase", "count", "count | prove")
	keyDir := fs.String("keys", "keys", "key cache dir")
	srsDir := fs.String("srs", "srs", "dir with the fetched SRS prefix (or the full powers-of-tau file)")
	_ = fs.Parse(args)
	kind, err := kindByName(*kindName)
	if err != nil {
		return err
	}
	res := map[string]any{"circuit": kind.Name, "phase": *phase, "threads": runtime.GOMAXPROCS(0)}
	t := time.Now()
	switch *phase {
	case "count":
		ccs, k, err := keys.Compile(kind)
		if err != nil {
			return err
		}
		res["compile_s"] = time.Since(t).Seconds()
		res["constraints"] = ccs.GetNbConstraints()
		res["domain_log2"] = k
	case "prove":
		ks, err := keys.Load(kind, *keyDir, *srsDir)
		if err != nil {
			return err
		}
		res["load_or_setup_s"] = time.Since(t).Seconds()
		res["constraints"] = ks.Constraints
		res["domain_log2"] = ks.DomainLog
		a, info, err := benchAssignment(kind)
		if err != nil {
			return err
		}
		res["input"] = info
		runtime.GC()
		t = time.Now()
		proof, _, err := ks.Prove(a)
		if err != nil {
			return err
		}
		res["prove_s"] = time.Since(t).Seconds()
		res["proof_bytes"] = len(proof)
	default:
		return fmt.Errorf("unknown phase %q", *phase)
	}
	res["peak_rss_mb"] = peakRSSMB()
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(b))
	return nil
}

func kindByName(name string) (keys.Kind, error) {
	var n int
	switch {
	case name == "close":
		return keys.Close, nil
	case strings.HasPrefix(name, "batch"):
		if _, err := fmt.Sscanf(name, "batch%d", &n); err != nil || n <= 0 || n&(n-1) != 0 {
			return keys.Kind{}, fmt.Errorf("bad batch size in %q", name)
		}
		return keys.Batch(n), nil
	case strings.HasPrefix(name, "range"):
		if _, err := fmt.Sscanf(name, "range%d", &n); err != nil || n <= 0 {
			return keys.Kind{}, fmt.Errorf("bad range size in %q", name)
		}
		return keys.Range(n), nil
	}
	return keys.Kind{}, fmt.Errorf("unknown circuit %q", name)
}

// benchAssignment is a synthetic day whose batch is full and whose state uses all 64 slots.
func benchAssignment(kind keys.Kind) (frontend.Circuit, map[string]any, error) {
	info := map[string]any{}
	var b int
	if _, err := fmt.Sscanf(kind.Name, "batch%d", &b); err == nil || kind.Name == "close" {
		if b == 0 {
			b = keys.SmallBatch
		}
		days, err := pnl.Synth(pnl.SynthConfig{Seed: 42, FirstDay: 20400, Days: 2, FillsPerDay: b * 3, Symbols: 60,
			Universe: 400, LateFraction: 0.03, B: b, Opening: 40})
		if err != nil {
			return nil, nil, err
		}
		in := days[1]
		res, err := pnl.RunDay(in)
		if err != nil {
			return nil, nil, err
		}
		info["events"], info["late"], info["batches"] = res.Summary.NEvents, res.Summary.NLate, len(res.Batches)
		if kind.Name == "close" {
			a, err := circuits.CloseAssignment(in, res)
			return a, info, err
		}
		a, err := circuits.BatchAssignment(in, res, 1)
		return a, info, err
	}
	var n int
	if _, err := fmt.Sscanf(kind.Name, "range%d", &n); err != nil {
		return nil, nil, err
	}
	days, err := pnl.Synth(pnl.SynthConfig{Seed: 43, FirstDay: 20000, Days: n, FillsPerDay: 6, Symbols: 4,
		Universe: 30, B: 16})
	if err != nil {
		return nil, nil, err
	}
	var sums []*pnl.Summary
	for _, in := range days {
		res, err := pnl.RunDay(in)
		if err != nil {
			return nil, nil, err
		}
		sums = append(sums, res.Summary)
	}
	segs, err := pnl.CardSegments(sums, n, nil)
	if err != nil {
		return nil, nil, err
	}
	a, err := circuits.CardAssignment(&segs[0], n)
	return a, info, err
}

func peakRSSMB() float64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmHWM:") {
			var kb float64
			_, _ = fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, "VmHWM:")), "%f", &kb)
			return kb / 1024
		}
	}
	return 0
}
