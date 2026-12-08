// pnl-verify-page builds pnl-verify.html: one self-contained page that verifies a PnL card offline. It compiles
// cmd/pnl-verify-wasm and embeds it, with Go's wasm_exec.js and the published anchor wallets, into verify.html.
//
// Run it from the repository root: go run ./cmd/pnl-verify-page -o pnl-verify.html
//
// The build is reproducible: the same Go version and source give the same verifier bytes wherever they are built
// (-trimpath, no VCS stamp), so the sha256 it prints and the page shows can be compared with anyone else's build.
package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Origami-Technologies/pnl-zk/internal/bundle"
)

//go:embed verify.html
var page string

func main() {
	out := flag.String("o", "pnl-verify.html", "output file")
	version := flag.String("version", "dev", "version shown on the page, e.g. the git tag it is built from")
	flag.Parse()
	if err := build(*out, *version); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(out, version string) error {
	tmp, err := os.MkdirTemp("", "pnl-verify-page")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	wasmPath := filepath.Join(tmp, "verifier.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", wasmPath,
		"./cmd/pnl-verify-wasm")
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build the verifier (run from the repository root): %w", err)
	}
	wasm, err := os.ReadFile(wasmPath)
	if err != nil {
		return err
	}
	// wasm_exec.js must come from the Go that compiled the verifier.
	env, err := exec.Command("go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return err
	}
	goroot, goVersion, _ := strings.Cut(strings.TrimSpace(string(env)), "\n")
	wasmExec, err := os.ReadFile(filepath.Join(goroot, "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		return err
	}
	networks, err := json.Marshal(bundle.Networks)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(wasm)
	html := strings.NewReplacer(
		"{{VERSION}}", fmt.Sprintf("%s, %s", version, goVersion),
		"{{WASM_EXEC}}", string(wasmExec),
		"{{NETWORKS}}", string(networks),
		"{{WASM_SHA256}}", hex.EncodeToString(sum[:]),
		"{{WASM_BASE64}}", base64.StdEncoding.EncodeToString(wasm),
	).Replace(page)
	if err := os.WriteFile(out, []byte(html), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: verifier sha256 %x (%s)\n", out, sum, goVersion)
	return nil
}
