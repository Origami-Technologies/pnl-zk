// Package keys compiles the circuits and builds (or loads from a cache) their PLONK keys on the Midnight SRS.
package keys

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/kzg"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"

	"github.com/Origami-Technologies/pnl-zk/internal/circuits"
	"github.com/Origami-Technologies/pnl-zk/internal/srs"
)

// Field of the circuits.
var Field = ecc.BLS12_381.ScalarField()

// Batch sizes the prover has keys for. Every day is a chain of batches of one size; both give the same day root
// (the events tree is always 2^20 wide). 256 proves in ~2.5 GB, 1024 needs ~9 GB for the same events per second.
const (
	SmallBatch = 256
	LargeBatch = 1024
)

// Kind names a circuit shape; its keys are cached under that name.
type Kind struct {
	Name string
	New  func() frontend.Circuit
}

func Batch(b int) Kind {
	return Kind{Name: fmt.Sprintf("batch%d", b), New: func() frontend.Circuit { return circuits.NewBatchCircuit(b) }}
}

var Close = Kind{Name: "close", New: func() frontend.Circuit { return circuits.NewCloseCircuit() }}

func Range(n int) Kind {
	return Kind{Name: fmt.Sprintf("range%d", n), New: func() frontend.Circuit { return circuits.NewCardCircuit(n) }}
}

// Keys of one circuit.
type Keys struct {
	Kind        Kind
	CCS         constraint.ConstraintSystem
	PK          plonk.ProvingKey
	VK          plonk.VerifyingKey
	DomainLog   int
	Constraints int
	// CCSHash identifies the compiled circuit: the cache is keyed by it, so changed circuit code never meets a stale
	// proving key. It also covers gnark's debug info (source lines), so a moved line changes it while the keys stay
	// the same: whether proofs remain valid is decided by comparing verifying keys, not this hash.
	CCSHash string
	VKBytes []byte
}

// Compile builds the constraint system and its PLONK domain size.
func Compile(kind Kind) (constraint.ConstraintSystem, int, error) {
	ccs, err := frontend.Compile(Field, scs.NewBuilder, kind.New())
	if err != nil {
		return nil, 0, err
	}
	n := ecc.NextPowerOfTwo(uint64(ccs.GetNbConstraints() + ccs.GetNbPublicVariables()))
	k := 0
	for 1<<k < n {
		k++
	}
	return ccs, k, nil
}

func hashCCS(ccs constraint.ConstraintSystem) (string, error) {
	h := sha256.New()
	if _, err := ccs.WriteTo(h); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func compiled(kind Kind) (*Keys, error) {
	ccs, k, err := Compile(kind)
	if err != nil {
		return nil, fmt.Errorf("%s: compile: %w", kind.Name, err)
	}
	h, err := hashCCS(ccs)
	if err != nil {
		return nil, err
	}
	return &Keys{Kind: kind, CCS: ccs, DomainLog: k, Constraints: ccs.GetNbConstraints(), CCSHash: h}, nil
}

func (ks *Keys) setup(canonical, lagrange kzg.SRS) error {
	pk, vk, err := plonk.Setup(ks.CCS, canonical, lagrange)
	if err != nil {
		return fmt.Errorf("%s: setup: %w", ks.Kind.Name, err)
	}
	ks.PK, ks.VK = pk, vk
	ks.VKBytes, err = vkBytes(vk)
	return err
}

// Setup compiles the circuit and builds its keys from the given SRS, bypassing the cache.
func Setup(kind Kind, canonical, lagrange kzg.SRS) (*Keys, error) {
	ks, err := compiled(kind)
	if err != nil {
		return nil, err
	}
	return ks, ks.setup(canonical, lagrange)
}

// Load compiles the circuit and reads its keys from keyDir, building them from the SRS in srsDir when the cache
// has none for this exact constraint system. Setup is deterministic: the same circuit and SRS give the same keys.
func Load(kind Kind, keyDir, srsDir string) (*Keys, error) {
	ks, err := compiled(kind)
	if err != nil {
		return nil, err
	}
	if ks.DomainLog > srs.MaxLog {
		return nil, fmt.Errorf("%s: domain 2^%d exceeds the SRS", kind.Name, ks.DomainLog)
	}
	base := filepath.Join(keyDir, fmt.Sprintf("%s-%s", kind.Name, ks.CCSHash[:16]))
	pk := plonk.NewProvingKey(ecc.BLS12_381)
	vk := plonk.NewVerifyingKey(ecc.BLS12_381)
	// the proving key is our own file on our own volume; a corrupted one yields proofs the vk rejects
	if err := readFile(base+".pk", pk.UnsafeReadFrom); err == nil {
		if err := readFile(base+".vk", vk.ReadFrom); err == nil {
			ks.PK, ks.VK = pk, vk
			ks.VKBytes, err = vkBytes(vk)
			return ks, err
		}
	}
	canon, lag, err := srs.ForDomain(srsDir, ks.DomainLog)
	if err != nil {
		return nil, fmt.Errorf("%s: srs: %w", kind.Name, err)
	}
	if err := ks.setup(canon, lag); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		return nil, err
	}
	if err := writeFile(base+".pk", ks.PK.WriteRawTo); err != nil {
		return nil, err
	}
	return ks, writeFile(base+".vk", ks.VK.WriteTo)
}

func vkBytes(vk plonk.VerifyingKey) ([]byte, error) {
	var b bytes.Buffer
	_, err := vk.WriteTo(&b)
	return b.Bytes(), err
}

// Prove builds a proof for a full assignment and checks it against the verifying key before returning it, so a
// stored proof is always one a verifier accepts.
func (ks *Keys) Prove(assignment frontend.Circuit) (proof []byte, public []byte, err error) {
	w, err := frontend.NewWitness(assignment, Field)
	if err != nil {
		return nil, nil, err
	}
	pub, err := w.Public()
	if err != nil {
		return nil, nil, err
	}
	p, err := plonk.Prove(ks.CCS, ks.PK, w)
	if err != nil {
		return nil, nil, err
	}
	if err := plonk.Verify(p, ks.VK, pub); err != nil {
		return nil, nil, fmt.Errorf("fresh proof does not verify: %w", err)
	}
	var pb, wb bytes.Buffer
	if _, err := p.WriteTo(&pb); err != nil {
		return nil, nil, err
	}
	if _, err := pub.WriteTo(&wb); err != nil {
		return nil, nil, err
	}
	return pb.Bytes(), wb.Bytes(), nil
}

// Verify checks a stored proof against public inputs.
func (ks *Keys) Verify(proof, public []byte) error {
	p := plonk.NewProof(ecc.BLS12_381)
	if _, err := p.ReadFrom(bytes.NewReader(proof)); err != nil {
		return err
	}
	pub, err := witness.New(Field)
	if err != nil {
		return err
	}
	if _, err := pub.ReadFrom(bytes.NewReader(public)); err != nil {
		return err
	}
	return plonk.Verify(p, ks.VK, pub)
}

func writeFile(path string, wt func(io.Writer) (int64, error)) error {
	tmp := path + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<22)
	if _, err := wt(w); err != nil {
		f.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readFile(path string, rf func(io.Reader) (int64, error)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = rf(bufio.NewReaderSize(f, 1<<22))
	return err
}
