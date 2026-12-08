// Package srs loads the public Midnight powers-of-tau (BLS12-381) into gnark-crypto KZG form.
//
// File layout of https://srs.midnight.network/midnight-powers-of-tau-2p25 (3 221 225 856 bytes): 2^25 G1 points
// [tau^i]G1 in ZCash uncompressed encoding (96 bytes, big-endian), then [1]G2 and [tau]G2 in the same encoding
// (192 bytes each). No header. gnark-crypto's G1Affine/G2Affine.SetBytes read exactly this encoding.
//
// We never need the whole file: a PLONK domain of 2^k takes the first 2^k+3 G1 points. Fetch downloads that
// prefix and the G2 tail with HTTP range requests and checks both against SHA-256 pins computed from the full file
// (whose own SHA-256 matches Midnight's catalog), so the image carries ~400 MB instead of 3.2 GB.
package srs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
)

const (
	URL      = "https://srs.midnight.network/midnight-powers-of-tau-2p25"
	FileSize = 3_221_225_856

	g1Size = 96
	g2Size = 192

	// MaxLog is the largest PLONK domain the file supports: 2^25 points < 2^25 + 3.
	MaxLog = 24

	PrefixFile = "midnight-g1-prefix.bin"
	G2File     = "midnight-g2.bin"
)

// prefixPins[k] is the SHA-256 of the first 2^k+3 G1 points of the file (computed 2026-12-04 from the full file).
var prefixPins = map[int]string{
	20: "5945d2892ef653dd7072812edbdc266b3a47034daf517b96a2e6450c00b06b94",
	21: "fa59f41c6332df261fea45aa3e1fdd48b0c20df4ebbc514bde3d4e4ab32cc26a",
	22: "c699eb494f495cbdf62829707af625b284750f60070c05d2f6f059d23d58d8d1",
	23: "07149edab40b08a4b01facec0c8d468aa819b244bbf132da2a4cd0e6b2e8379b",
	24: "59601aa4fcdcf4ad970bb630f5b70ec77e70c0fd97f1c6eb4644cbdcbeff208b",
}

// g2Pin is the SHA-256 of the last 384 bytes: [1]G2 and [tau]G2.
const g2Pin = "928d9a4132748fa07e7f0a15a5fc0acfa30269fa8ab0b420b9ee13a61b2e500c"

func prefixBytes(k int) int64 { return int64((1<<k)+3) * g1Size }

// Fetch downloads the prefix for domains up to 2^k and the G2 tail into dir, verifying the pins. Files that are
// already present and match are kept.
func Fetch(ctx context.Context, dir string, k int) error {
	pin, ok := prefixPins[k]
	if !ok {
		return fmt.Errorf("no pin for k=%d", k)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := fetchRange(ctx, filepath.Join(dir, PrefixFile), 0, prefixBytes(k), pin); err != nil {
		return err
	}
	return fetchRange(ctx, filepath.Join(dir, G2File), FileSize-2*g2Size, 2*g2Size, g2Pin)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fetchRange(ctx context.Context, path string, off, n int64, pin string) error {
	if got, err := fileSHA256(path); err == nil && got == pin {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", off, off+n-1))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("range request: %s", resp.Status)
	}
	tmp := path + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if written != n {
		return fmt.Errorf("%s: got %d bytes, want %d", path, written, n)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != pin {
		return fmt.Errorf("%s: sha256 %s does not match the pin %s", path, got, pin)
	}
	return os.Rename(tmp, path)
}

// Verify checks the files in dir against the pins for k.
func Verify(dir string, k int) error {
	for path, pin := range map[string]string{filepath.Join(dir, PrefixFile): prefixPins[k],
		filepath.Join(dir, G2File): g2Pin} {
		got, err := fileSHA256(path)
		if err != nil {
			return err
		}
		if got != pin {
			return fmt.Errorf("%s: sha256 %s does not match the pin %s", path, got, pin)
		}
	}
	return nil
}

// Load reads the first n G1 powers and both G2 points from a fetched dir (or from the full file when dir points at
// it), with on-curve and subgroup checks.
func Load(dir string, n int) (*kzg.SRS, error) {
	g1Path, g2Path, g2Off := filepath.Join(dir, PrefixFile), filepath.Join(dir, G2File), int64(0)
	if fi, err := os.Stat(dir); err == nil && !fi.IsDir() {
		g1Path, g2Path, g2Off = dir, dir, fi.Size()-2*g2Size
	}
	f, err := os.Open(g1Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if int64(n)*g1Size > fi.Size() {
		return nil, fmt.Errorf("%s has %d G1 powers, need %d", g1Path, fi.Size()/g1Size, n)
	}
	var s kzg.SRS
	s.Pk.G1 = make([]bls12381.G1Affine, n)
	workers := runtime.NumCPU()
	chunk := (n + workers - 1) / workers
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		lo, hi := w*chunk, min((w+1)*chunk, n)
		if lo >= hi {
			break
		}
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			buf := make([]byte, (hi-lo)*g1Size)
			if _, err := f.ReadAt(buf, int64(lo)*g1Size); err != nil {
				errs <- err
				return
			}
			for i := lo; i < hi; i++ {
				if _, err := s.Pk.G1[i].SetBytes(buf[(i-lo)*g1Size : (i-lo+1)*g1Size]); err != nil {
					errs <- fmt.Errorf("G1 point %d: %w", i, err)
					return
				}
			}
		}(lo, hi)
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return nil, err
	}
	g2f, err := os.Open(g2Path)
	if err != nil {
		return nil, err
	}
	defer g2f.Close()
	tail := make([]byte, 2*g2Size)
	if _, err := g2f.ReadAt(tail, g2Off); err != nil {
		return nil, err
	}
	for i := 0; i < 2; i++ {
		if _, err := s.Vk.G2[i].SetBytes(tail[i*g2Size : (i+1)*g2Size]); err != nil {
			return nil, fmt.Errorf("G2 point %d: %w", i, err)
		}
	}
	_, _, g1, g2 := bls12381.Generators()
	if !s.Pk.G1[0].Equal(&g1) || !s.Vk.G2[0].Equal(&g2) {
		return nil, fmt.Errorf("first points are not the standard generators")
	}
	s.Vk.G1 = s.Pk.G1[0]
	s.Vk.Lines[0] = bls12381.PrecomputeLines(s.Vk.G2[0])
	s.Vk.Lines[1] = bls12381.PrecomputeLines(s.Vk.G2[1])
	return &s, nil
}

// CheckPowers verifies that consecutive G1 points are powers of the same tau as [tau]G2, with one random linear
// combination: e(sum r_i P_{i+1}, G2) == e(sum r_i P_i, [tau]G2).
func CheckPowers(s *kzg.SRS) error {
	n := len(s.Pk.G1) - 1
	r := make([]fr.Element, n)
	for i := range r {
		if _, err := r[i].SetRandom(); err != nil {
			return err
		}
	}
	var a, b bls12381.G1Affine
	if _, err := a.MultiExp(s.Pk.G1[1:], r, ecc.MultiExpConfig{}); err != nil {
		return err
	}
	if _, err := b.MultiExp(s.Pk.G1[:n], r, ecc.MultiExpConfig{}); err != nil {
		return err
	}
	var negB bls12381.G1Affine
	negB.Neg(&b)
	ok, err := bls12381.PairingCheck([]bls12381.G1Affine{a, negB}, []bls12381.G2Affine{s.Vk.G2[0], s.Vk.G2[1]})
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("powers are not consistent with [tau]G2")
	}
	return nil
}

// ForDomain returns the canonical (n+3 points) and Lagrange (n points) SRS for a PLONK domain of size n = 2^k.
func ForDomain(dir string, k int) (canonical, lagrange *kzg.SRS, err error) {
	if k > MaxLog {
		return nil, nil, fmt.Errorf("domain 2^%d exceeds the SRS (max 2^%d)", k, MaxLog)
	}
	n := 1 << k
	canonical, err = Load(dir, n+3)
	if err != nil {
		return nil, nil, err
	}
	if err := CheckPowers(canonical); err != nil {
		return nil, nil, err
	}
	lagrange = &kzg.SRS{Vk: canonical.Vk}
	if lagrange.Pk.G1, err = kzg.ToLagrangeG1(canonical.Pk.G1[:n]); err != nil {
		return nil, nil, err
	}
	return canonical, lagrange, nil
}
