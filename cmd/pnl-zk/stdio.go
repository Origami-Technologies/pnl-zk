package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"

	"github.com/Origami-Technologies/pnl-zk/internal/bundle"
	"github.com/Origami-Technologies/pnl-zk/internal/circuits"
	"github.com/Origami-Technologies/pnl-zk/internal/contract"
	"github.com/Origami-Technologies/pnl-zk/internal/keys"
	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

// server answers contract requests; keys are loaded on first use and kept for the life of the process.
type server struct {
	keyDir, srsDir string
	cardDays       int // capacity of the range circuit
	mu             sync.Mutex
	keys           map[string]*keys.Keys
	out            *json.Encoder
}

func (s *server) keysFor(kind keys.Kind) (*keys.Keys, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.keys[kind.Name]; ok {
		return k, nil
	}
	// one circuit's keys in memory at a time: the prover runs in a pod with ~3.5 GB, and a batch key plus the close
	// key together would not leave room for the proof itself
	clear(s.keys)
	runtime.GC()
	debug.FreeOSMemory()
	k, err := keys.Load(kind, s.keyDir, s.srsDir)
	if err != nil {
		return nil, err
	}
	// a key the browser verifier does not pin would make every proof built with it unverifiable there
	if err := bundle.CheckPinned(kind.Name, k.VKBytes); err != nil {
		return nil, err
	}
	s.keys[kind.Name] = k
	return k, nil
}

// run reads requests line by line until EOF; one bad request does not stop the process.
func (s *server) run(in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<30) // a day of 50k events is tens of megabytes of JSON
	for sc.Scan() {
		var req contract.Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			if err := s.fail(&req, contract.CodeBadRequest, err); err != nil {
				return err
			}
			continue
		}
		if err := s.handle(&req); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *server) send(r *contract.Response) error { return s.out.Encode(r) }

func (s *server) fail(req *contract.Request, code string, err error) error {
	return s.send(&contract.Response{Version: contract.Version, ID: req.ID, Op: req.Op,
		Error: &contract.Error{Code: code, Message: err.Error()}})
}

func codeOf(err error) string {
	var col *contract.CollisionError
	switch {
	case errors.Is(err, pnl.ErrTooManySymbols):
		return contract.CodeTooManySymbols
	case errors.As(err, &col):
		return contract.CodeSymbolCollision
	}
	return contract.CodeInvalidDay
}

// handle answers one request; only a failure to write the answer is returned.
func (s *server) handle(req *contract.Request) error {
	if req.Version != contract.Version {
		return s.fail(req, contract.CodeUnsupported, fmt.Errorf("contract version %d, this binary speaks %d",
			req.Version, contract.Version))
	}
	ok := &contract.Response{Version: contract.Version, ID: req.ID, Op: req.Op, OK: true}
	switch req.Op {
	case "seal", "prove":
		if req.Day == nil {
			return s.fail(req, contract.CodeBadRequest, errors.New("day is required"))
		}
		in, err := req.Day.DayInput()
		if err != nil {
			return s.fail(req, codeOf(err), err)
		}
		if len(in.Events) > 0 && in.B != keys.SmallBatch && in.B != keys.LargeBatch {
			return s.fail(req, contract.CodeBadRequest, fmt.Errorf("batch size %d: supported %d and %d", in.B,
				keys.SmallBatch, keys.LargeBatch))
		}
		res, err := pnl.RunDay(in)
		if err != nil {
			return s.fail(req, codeOf(err), err)
		}
		if req.Op == "seal" {
			ok.Seal = sealResult(in, res)
			return s.send(ok)
		}
		return s.prove(req, in, res)
	case "card":
		if req.Card == nil {
			return s.fail(req, contract.CodeBadRequest, errors.New("card is required"))
		}
		segs, err := req.Card.Segments(s.cardDays)
		if err != nil {
			return s.fail(req, contract.CodeBadRequest, err)
		}
		return s.card(req, segs)
	case "verify":
		if req.Verify == nil {
			return s.fail(req, contract.CodeBadRequest, errors.New("verify is required"))
		}
		kind, err := kindByName(req.Verify.Circuit)
		if err != nil {
			return s.fail(req, contract.CodeBadRequest, err)
		}
		ks, err := s.keysFor(kind)
		if err != nil {
			return s.fail(req, contract.CodeInternal, err)
		}
		ok.Verified = ks.Verify(req.Verify.Proof, req.Verify.PublicWitness) == nil
		return s.send(ok)
	case "keys":
		if len(req.Circuits) == 0 {
			return s.fail(req, contract.CodeBadRequest, errors.New("circuits are required"))
		}
		for _, name := range req.Circuits {
			kind, err := kindByName(name)
			if err != nil {
				return s.fail(req, contract.CodeBadRequest, err)
			}
			ks, err := s.keysFor(kind)
			if err != nil {
				return s.fail(req, contract.CodeInternal, err)
			}
			ok.Keys = append(ok.Keys, contract.KeyInfo{Circuit: kind.Name, CCSHash: ks.CCSHash, VK: ks.VKBytes,
				Constraints: ks.Constraints, DomainLog: ks.DomainLog})
		}
		return s.send(ok)
	}
	return s.fail(req, contract.CodeBadRequest, fmt.Errorf("unknown op %q", req.Op))
}

func circuitOf(in *pnl.DayInput, seq, nBatches int) keys.Kind {
	if seq < nBatches {
		return keys.Batch(in.B)
	}
	return keys.Close
}

func sealResult(in *pnl.DayInput, res *pnl.DayResult) *contract.SealResult {
	r := &contract.SealResult{B: in.B, NBatches: len(res.Batches), Plan: contract.FromPlan(res.Plan),
		EventsRoot: contract.FrHex(res.EventsRoot), EquityLeaf: contract.FrHex(res.EquityLeaf),
		DayRoot: contract.FrHex(res.DayRoot), PriceRoot: contract.FrHex(pnl.PriceRoot(in.PriceTable)),
		Summary: contract.FromSummary(res.Summary), SummaryHash: contract.FrHex(res.Summary.Hash()),
		StartState: contract.FromState(in.Start), EndState: contract.FromState(res.End)}
	if r.Plan == nil {
		r.Plan = [][]uint64{}
	}
	for seq, h := range circuits.PublicHashes(in, res) {
		r.Chain = append(r.Chain, contract.Link{Seq: seq, Circuit: circuitOf(in, seq, len(res.Batches)).Name,
			InHash: contract.FrHex(h[0]), OutHash: contract.FrHex(h[1])})
	}
	return r
}

// prove makes the requested proofs in chain order, one response line each, then a final done line. Each proof is
// verified before it is written, so a line on stdout is always a proof a verifier accepts.
func (s *server) prove(req *contract.Request, in *pnl.DayInput, res *pnl.DayResult) error {
	if len(in.Events) > 0 && len(req.Day.Plan) == 0 {
		return s.fail(req, contract.CodeBadRequest, errors.New("prove needs the plan seal returned"))
	}
	hashes := circuits.PublicHashes(in, res)
	want := map[int]bool{}
	for _, seq := range req.Seqs {
		if seq < 0 || seq >= len(hashes) {
			return s.fail(req, contract.CodeBadRequest, fmt.Errorf("seq %d of a %d-proof chain", seq, len(hashes)))
		}
		want[seq] = true
	}
	for seq := range hashes {
		if len(want) > 0 && !want[seq] {
			continue
		}
		kind := circuitOf(in, seq, len(res.Batches))
		var a frontend.Circuit
		var err error
		if seq < len(res.Batches) {
			a, err = circuits.BatchAssignment(in, res, seq)
		} else {
			a, err = circuits.CloseAssignment(in, res)
		}
		if err != nil {
			return s.fail(req, contract.CodeInvalidDay, err)
		}
		link := contract.Link{Seq: seq, Circuit: kind.Name, InHash: contract.FrHex(hashes[seq][0]),
			OutHash: contract.FrHex(hashes[seq][1])}
		if ok, err := s.proveOne(req, kind, a, link); !ok || err != nil {
			return err
		}
	}
	return s.send(&contract.Response{Version: contract.Version, ID: req.ID, Op: req.Op, OK: true, Done: true})
}

// proveOne proves and writes one proof line; ok is false when a failure line was written instead.
func (s *server) proveOne(req *contract.Request, kind keys.Kind, a frontend.Circuit, link contract.Link) (bool,
	error) {
	ks, err := s.keysFor(kind)
	if err != nil {
		return false, s.fail(req, contract.CodeInternal, err)
	}
	t := time.Now()
	proof, public, err := ks.Prove(a)
	if err != nil {
		return false, s.fail(req, contract.CodeInternal, fmt.Errorf("%s #%d: %w", kind.Name, link.Seq, err))
	}
	return true, s.send(&contract.Response{Version: contract.Version, ID: req.ID, Op: req.Op, OK: true,
		Proof: &contract.ProofResult{Link: link, Proof: proof, PublicWitness: public,
			Seconds: time.Since(t).Seconds()}})
}

// card proves the segments in order, one line each, then the card the final segment reveals and a done line.
func (s *server) card(req *contract.Request, segs []pnl.CardSegment) error {
	kind := keys.Range(s.cardDays)
	nDays := 0
	for k := range segs {
		seg := &segs[k]
		a, err := circuits.CardAssignment(seg, s.cardDays)
		if err != nil {
			return s.fail(req, contract.CodeBadRequest, err)
		}
		var in, out fr.Element
		if seg.In != nil {
			in = seg.In.Hash()
		}
		if !seg.Final {
			out = seg.Out.Hash()
		}
		link := contract.Link{Seq: k, Circuit: kind.Name, InHash: contract.FrHex(in), OutHash: contract.FrHex(out)}
		if ok, err := s.proveOne(req, kind, a, link); !ok || err != nil {
			return err
		}
		nDays += len(seg.Days)
	}
	c := segs[len(segs)-1].Out.Card()
	if err := s.send(&contract.Response{Version: contract.Version, ID: req.ID, Op: req.Op, OK: true,
		Card: &contract.CardResult{PnL: c.PnL.String(), DD: c.DD.String(), MaxEq: c.MaxEq.String(), NLate: c.NLate,
			NDays: nDays}}); err != nil {
		return err
	}
	return s.send(&contract.Response{Version: contract.Version, ID: req.ID, Op: req.Op, OK: true, Done: true})
}
