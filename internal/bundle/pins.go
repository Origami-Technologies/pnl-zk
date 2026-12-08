package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// CardCircuit is the range circuit of card segments.
const CardCircuit = "range90"

// KeyPins is the SHA-256 of each circuit's verifying key as gnark writes it (plonk BLS12-381 VerifyingKey.WriteTo).
// Keys are deterministic in the circuit code, the gnark version and the Midnight SRS, so a verifier built from this
// source accepts exactly the proofs of these circuits, whatever keys a bundle carries. A changed circuit gives a new
// key: it gets a new name and pin here, and pnl-zk refuses to load a key that disagrees with its pin.
// `pnl-zk keys` logs vk_sha256 for each circuit it builds.
var KeyPins = map[string]string{
	"batch256":  "0ecc90dcc3e36007ecc0be611e61552491242206dd2b7a89f22329dc6941c6c9",
	"batch1024": "ed557c955a6e5dde64114681939e43bc24cc8eed41f0a614301f8a6f4e7820ed",
	"close":     "153b552353825bf1c649775d3976f8d81a05f14011d25a70c23809111131273a",
	CardCircuit: "e672d1e93ad3c5bc3815a0700a64755d4019a565aee6e924c4c099d2b5b81381",
}

// CheckPinned fails when the circuit has a pin and vk is not the pinned key.
func CheckPinned(circuit string, vk []byte) error {
	pin, ok := KeyPins[circuit]
	if !ok {
		return nil
	}
	if h := sha256.Sum256(vk); hex.EncodeToString(h[:]) != pin {
		return fmt.Errorf("verifying key of %s (sha256 %x) is not the pinned %s", circuit, h, pin)
	}
	return nil
}
