// Package bundle checks a PnL card without trusting the platform: the day proofs and their chain, the price tables,
// the day roots' paths to the anchored roots and the card's range proofs. The same code runs in the pnl-zk CLI and,
// compiled to WASM, in the browser (docs/verified-pnl/card.md, "Проверка"). It must not link the prover: the WASM
// binary is downloaded by every visitor of a card.
package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	plonk "github.com/consensys/gnark/backend/plonk/bls12-381"

	"github.com/Origami-Technologies/pnl-zk/internal/contract"
	"github.com/Origami-Technologies/pnl-zk/internal/pnl"
)

// Version of the bundle format this verifier reads.
const Version = 1

// TagSize is the length of account_tag, the account's pseudonym in proofs and in the anchor tree.
const TagSize = 16

// Bundle is everything needed to check a card except the Cardano transactions. Bytes are base64, hashes and roots
// hex, days YYYY-MM-DD.
type Bundle struct {
	Version       int                              `json:"version"`
	CardID        string                           `json:"card_id"`
	Exchange      string                           `json:"exchange"`
	AccountTag    string                           `json:"account_tag"` // 16 bytes; also the anchor tree's leaf key
	GenesisDay    string                           `json:"genesis_day"`
	FirstDay      string                           `json:"first_day"`
	LastDay       string                           `json:"last_day"`
	VerifyingKeys map[string][]byte                `json:"verifying_keys"`
	Days          []Day                            `json:"days"` // genesis_day..last_day, every day
	PriceTables   map[string][]contract.PriceEntry `json:"price_tables"`
	Chains        Chains                           `json:"chains"`
}

type Chains struct {
	Period  []CardProof `json:"period"`   // first_day..last_day
	AllTime []CardProof `json:"all_time"` // genesis_day..last_day
}

type Day struct {
	Day       string  `json:"day"`
	DayRoot   string  `json:"day_root"`
	PriceRoot string  `json:"price_root"`
	Proofs    []Proof `json:"proofs"` // batches, then the close
	Anchor    Anchor  `json:"anchor"`
}

type Proof struct {
	Seq           int    `json:"seq"`
	Circuit       string `json:"circuit"`
	Proof         []byte `json:"proof"`
	PublicWitness []byte `json:"public_witness"`
}

type CardProof struct {
	Seq           int    `json:"seq"`
	Proof         []byte `json:"proof"`
	PublicWitness []byte `json:"public_witness"`
}

// Anchor places the day root in the anchored tree of its day (docs/verified-pnl/anchor.md, "Дерево суток").
type Anchor struct {
	Path          []Step `json:"path"`
	CombinedRoot  string `json:"combined_root"`
	TxHash        string `json:"tx_hash"`
	BlockHeight   int64  `json:"block_height"`
	WalletAddress string `json:"wallet_address"`
}

type Step struct {
	Side string `json:"side"` // where the sibling stands: left | right
	Hash string `json:"hash"`
}

// Result of a check. Values and anchors are read from the proofs' public inputs; with OK false they are not proven.
// What remains for the caller is the network, CheckAnchors over the anchor wallets' transactions.
type Result struct {
	OK         bool        `json:"ok"`
	Errors     []string    `json:"errors,omitempty"`
	CardID     string      `json:"card_id"`
	Exchange   string      `json:"exchange"`
	AccountTag string      `json:"account_tag"`
	GenesisDay string      `json:"genesis_day"`
	FirstDay   string      `json:"first_day"`
	LastDay    string      `json:"last_day"`
	Period     *Values     `json:"period"`
	AllTime    *Values     `json:"all_time"`
	Anchors    []AnchorRef `json:"anchors"`
}

// Values a card reveals; return = pnl / max_eq is the reader's (none when max_eq is 0).
type Values struct {
	PnL   string `json:"pnl"`    // 1e-24 USD, signed
	DD    string `json:"dd"`     // 1e-24 USD
	MaxEq string `json:"max_eq"` // 1e-12 USD
	NLate uint64 `json:"n_late"`
	Days  int    `json:"days"`
}

type AnchorRef struct {
	Day           string `json:"day"`
	TxHash        string `json:"tx_hash"`
	CombinedRoot  string `json:"combined_root"`
	WalletAddress string `json:"wallet_address"`
	BlockHeight   int64  `json:"block_height"`
}

// proofCheck verifies one proof against its verifying key bytes and public inputs.
type proofCheck func(vk, proof []byte, public fr.Vector) error

type verifier struct {
	pins     map[string]string // circuit -> sha256 of its verifying key
	card     string            // the range circuit of card segments
	cardDays int               // its capacity
	newCheck func() proofCheck
}

var production = verifier{pins: KeyPins, card: CardCircuit, cardDays: pnl.CardDays, newCheck: plonkCheck}

// Verify runs every check of the bundle; the error lists all failures.
func Verify(b *Bundle) (*Result, error) { return production.verify(b) }

// plonkCheck parses each verifying key once per bundle.
func plonkCheck() proofCheck {
	parsed := map[[32]byte]*plonk.VerifyingKey{}
	return func(vkBytes, proofBytes []byte, public fr.Vector) error {
		id := sha256.Sum256(vkBytes)
		vk, ok := parsed[id]
		if !ok {
			vk = &plonk.VerifyingKey{}
			if _, err := vk.ReadFrom(bytes.NewReader(vkBytes)); err != nil {
				return fmt.Errorf("verifying key: %w", err)
			}
			parsed[id] = vk
		}
		var p plonk.Proof
		if _, err := p.ReadFrom(bytes.NewReader(proofBytes)); err != nil {
			return fmt.Errorf("proof: %w", err)
		}
		return plonk.Verify(&p, vk, public)
	}
}

// publicInputs reads a gnark public witness (BLS12-381): nbPublic, nbSecret = 0, then a length-prefixed vector of
// canonical 32-byte field elements.
func publicInputs(b []byte, want int) (fr.Vector, error) {
	if len(b) < 12 {
		return nil, errors.New("public witness too short")
	}
	nPub, nSec, n := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[8:])
	if nSec != 0 || nPub != n || int(n) != want || len(b) != 12+fr.Bytes*want {
		return nil, fmt.Errorf("public witness has %d inputs (%d bytes), circuit has %d", nPub, len(b), want)
	}
	v := make(fr.Vector, n)
	for i := range v {
		if err := v[i].SetBytesCanonical(b[12+i*fr.Bytes : 12+(i+1)*fr.Bytes]); err != nil {
			return nil, fmt.Errorf("public input %d: %w", i, err)
		}
	}
	return v, nil
}

func frHex(s string) (fr.Element, error) {
	var e fr.Element
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != fr.Bytes {
		return e, fmt.Errorf("bad 32-byte hex %q", s)
	}
	return e, e.SetBytesCanonical(b)
}

func dayIndex(s string) (uint64, error) {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil || t.Unix() < 0 {
		return 0, fmt.Errorf("bad day %q", s)
	}
	return uint64(t.Unix() / 86400), nil
}

func dayName(idx uint64) string { return time.Unix(int64(idx)*86400, 0).UTC().Format(time.DateOnly) }

// anchorRoot recomputes the anchored tree root from the day root and its path:
// leaf = SHA-256(0x00 ‖ account_tag (16) ‖ day (4) ‖ day_root (32)), node = SHA-256(0x01 ‖ left ‖ right).
func anchorRoot(tag [TagSize]byte, day uint64, dayRoot [32]byte, path []Step) ([32]byte, error) {
	var leaf [1 + TagSize + 4 + 32]byte
	copy(leaf[1:], tag[:])
	binary.BigEndian.PutUint32(leaf[1+TagSize:], uint32(day))
	copy(leaf[1+TagSize+4:], dayRoot[:])
	node := sha256.Sum256(leaf[:])
	for i, st := range path {
		sib, err := hex.DecodeString(st.Hash)
		if err != nil || len(sib) != 32 {
			return node, fmt.Errorf("path step %d: bad hash", i)
		}
		var buf [65]byte
		buf[0] = 1
		switch st.Side {
		case "left":
			copy(buf[1:], sib)
			copy(buf[33:], node[:])
		case "right":
			copy(buf[1:], node[:])
			copy(buf[33:], sib)
		default:
			return node, fmt.Errorf("path step %d: side %q", i, st.Side)
		}
		node = sha256.Sum256(buf[:])
	}
	return node, nil
}

type check struct {
	v      *verifier
	b      *Bundle
	errs   []string
	proof  proofCheck
	tag    [TagSize]byte
	sums   map[uint64]fr.Element // day -> summary hash, from its close proof
	vkUsed map[string][]byte
}

func (c *check) fail(format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

// key returns the bundle's verifying key of a circuit if this verifier pins it to the same bytes.
func (c *check) key(circuit string) ([]byte, error) {
	if vk, ok := c.vkUsed[circuit]; ok {
		return vk, nil
	}
	pin, ok := c.v.pins[circuit]
	if !ok {
		return nil, fmt.Errorf("circuit %q is not one this verifier knows", circuit)
	}
	vk := c.b.VerifyingKeys[circuit]
	if vk == nil {
		return nil, fmt.Errorf("no verifying key for %s", circuit)
	}
	if h := sha256.Sum256(vk); hex.EncodeToString(h[:]) != pin {
		return nil, fmt.Errorf("verifying key of %s is not the pinned one", circuit)
	}
	c.vkUsed[circuit] = vk
	return vk, nil
}

// verified checks one proof and returns its public inputs.
func (c *check) verified(circuit string, nPublic int, proof, public []byte) (fr.Vector, error) {
	vk, err := c.key(circuit)
	if err != nil {
		return nil, err
	}
	in, err := publicInputs(public, nPublic)
	if err != nil {
		return nil, err
	}
	if err := c.proof(vk, proof, in); err != nil {
		return nil, fmt.Errorf("proof rejected: %w", err)
	}
	return in, nil
}

func (v *verifier) verify(b *Bundle) (*Result, error) {
	r := &Result{CardID: b.CardID, Exchange: b.Exchange, AccountTag: b.AccountTag, GenesisDay: b.GenesisDay,
		FirstDay: b.FirstDay, LastDay: b.LastDay}
	c := &check{v: v, b: b, proof: v.newCheck(), sums: map[uint64]fr.Element{}, vkUsed: map[string][]byte{}}
	c.run(r)
	r.OK = len(c.errs) == 0
	r.Errors = c.errs
	if !r.OK {
		return r, errors.New(strings.Join(c.errs, "; "))
	}
	return r, nil
}

func (c *check) run(r *Result) {
	b := c.b
	if b.Version != Version {
		c.fail("bundle version %d, this verifier reads %d", b.Version, Version)
		return
	}
	tagBytes, err := hex.DecodeString(b.AccountTag)
	if err != nil || len(tagBytes) != TagSize {
		c.fail("account_tag %q is not %d bytes of hex", b.AccountTag, TagSize)
		return
	}
	copy(c.tag[:], tagBytes)
	genesis, err1 := dayIndex(b.GenesisDay)
	first, err2 := dayIndex(b.FirstDay)
	last, err3 := dayIndex(b.LastDay)
	if err := errors.Join(err1, err2, err3); err != nil {
		c.fail("%v", err)
		return
	}
	if !(genesis <= first && first <= last) {
		c.fail("days out of order: genesis %s, first %s, last %s", b.GenesisDay, b.FirstDay, b.LastDay)
		return
	}
	if len(b.Days) != int(last-genesis+1) {
		c.fail("%d days in the bundle, %s..%s has %d", len(b.Days), b.GenesisDay, b.LastDay, last-genesis+1)
		return
	}
	var prev fr.Element // summary hash of the day before; 0 before the chain's first day
	for i := range b.Days {
		day := genesis + uint64(i)
		if b.Days[i].Day != dayName(day) {
			c.fail("day %d of the bundle is %q, expected %s", i, b.Days[i].Day, dayName(day))
			return
		}
		prev = c.day(&b.Days[i], day, prev)
		a := b.Days[i].Anchor
		r.Anchors = append(r.Anchors, AnchorRef{Day: b.Days[i].Day, TxHash: a.TxHash, CombinedRoot: a.CombinedRoot,
			WalletAddress: a.WalletAddress, BlockHeight: a.BlockHeight})
	}
	r.Period = c.chain("period", b.Chains.Period, first, last)
	r.AllTime = c.chain("all_time", b.Chains.AllTime, genesis, last)
}

// Public inputs of the day circuits, in declaration order (circuits.BatchCircuit, circuits.CloseCircuit).
const (
	batchPublic = 4 // DayIndex, DayRoot, InHash, OutHash
	closePublic = 5 // DayIndex, DayRoot, PriceRoot, InHash, SummaryHash
)

// day checks one day's proof chain, price table and anchor path, and returns its summary hash (the link to the
// next day; zero when the chain is broken, so the next day fails too rather than silently continuing).
func (c *check) day(d *Day, idx uint64, prev fr.Element) fr.Element {
	var none fr.Element
	dayRoot, err := frHex(d.DayRoot)
	if err != nil {
		c.fail("day %s: day_root: %v", d.Day, err)
		return none
	}
	n := len(d.Proofs)
	if n == 0 {
		c.fail("day %s: no proofs", d.Day)
		return none
	}
	link := prev
	var batch string
	for i := range d.Proofs {
		p := &d.Proofs[i]
		where := fmt.Sprintf("day %s proof %d (%s)", d.Day, i, p.Circuit)
		if p.Seq != i {
			c.fail("%s: seq %d", where, p.Seq)
			return none
		}
		isClose := i == n-1
		nPublic := batchPublic
		switch {
		case isClose && p.Circuit != "close", !isClose && !strings.HasPrefix(p.Circuit, "batch"):
			c.fail("%s: a day is batches then one close", where)
			return none
		case !isClose && batch != "" && p.Circuit != batch:
			// leaves are addressed by batch index, so mixing sizes could skip events between two batches
			c.fail("%s: batches of one day must share a size, first was %s", where, batch)
			return none
		case !isClose:
			batch = p.Circuit
		default:
			nPublic = closePublic
		}
		in, err := c.verified(p.Circuit, nPublic, p.Proof, p.PublicWitness)
		if err != nil {
			c.fail("%s: %v", where, err)
			return none
		}
		inHash, out := in[2], in[3]
		if isClose {
			inHash, out = in[3], in[4]
		}
		switch {
		case !in[0].Equal(new(fr.Element).SetUint64(idx)):
			c.fail("%s: proves day %s", where, in[0].String())
			return none
		case !in[1].Equal(&dayRoot):
			c.fail("%s: day root differs from the anchored day_root", where)
			return none
		case !inHash.Equal(&link):
			c.fail("%s: does not continue the previous proof", where)
			return none
		}
		link = out
		if isClose {
			c.priceRoot(d, in[2])
		}
	}
	c.sums[idx] = link

	var root [32]byte
	copy(root[:], dayRoot.Marshal())
	got, err := anchorRoot(c.tag, idx, root, d.Anchor.Path)
	if err != nil {
		c.fail("day %s anchor: %v", d.Day, err)
	} else if hex.EncodeToString(got[:]) != strings.ToLower(d.Anchor.CombinedRoot) {
		c.fail("day %s anchor: path does not lead to combined_root", d.Day)
	}
	return link
}

func (c *check) priceRoot(d *Day, proven fr.Element) {
	entries, ok := c.b.PriceTables[d.Day]
	if !ok {
		c.fail("day %s: no price table", d.Day)
		return
	}
	table, err := contract.PriceTable(entries)
	if err != nil {
		c.fail("day %s price table: %v", d.Day, err)
		return
	}
	root := pnl.PriceRoot(table)
	if !root.Equal(&proven) {
		c.fail("day %s: price table does not hash to the close proof's price root", d.Day)
	}
	if contract.FrHex(root) != strings.ToLower(d.PriceRoot) {
		c.fail("day %s: price_root differs from the price table", d.Day)
	}
}

// Public inputs of circuits.CardCircuit with capacity n, in declaration order: AccountTag, FirstDay, NDays,
// SummaryHash[n], CarryIn, CarryOut, Final, PnlNeg, PnlAbs, DD, MaxEq, NLate.
const (
	cardFixed = 11
	cardHash0 = 3
)

// chain checks a card chain over days from..to and returns the values its final segment reveals.
func (c *check) chain(name string, segs []CardProof, from, to uint64) *Values {
	if len(segs) == 0 {
		c.fail("%s: no proofs", name)
		return nil
	}
	n := c.v.cardDays
	var carry fr.Element
	next := from
	for k := range segs {
		s := &segs[k]
		where := fmt.Sprintf("%s segment %d", name, k)
		if s.Seq != k {
			c.fail("%s: seq %d", where, s.Seq)
			return nil
		}
		in, err := c.verified(c.v.card, cardFixed+n, s.Proof, s.PublicWitness)
		if err != nil {
			c.fail("%s: %v", where, err)
			return nil
		}
		tail := in[cardHash0+n:]
		carryIn, carryOut, final := tail[0], tail[1], tail[2]
		nDays := in[2].Uint64()
		switch {
		case pnl.BigOf(in[0]).Cmp(new(big.Int).SetBytes(c.tag[:])) != 0:
			c.fail("%s: account tag differs from the card's", where)
			return nil
		case !carryIn.Equal(&carry):
			c.fail("%s: does not continue the previous segment", where)
			return nil
		case !in[1].IsUint64() || in[1].Uint64() != next:
			c.fail("%s: starts on %s, expected %s", where, in[1].String(), dayName(next))
			return nil
		case !in[2].IsUint64() || nDays == 0 || nDays > uint64(n) || next+nDays-1 > to:
			c.fail("%s: %s days from %s run past %s", where, in[2].String(), dayName(next), dayName(to))
			return nil
		case final.IsOne() != (k == len(segs)-1):
			c.fail("%s: only the last segment is final", where)
			return nil
		}
		for i := uint64(0); i < nDays; i++ {
			want, ok := c.sums[next+i]
			if h := in[cardHash0+int(i)]; !ok || !h.Equal(&want) {
				c.fail("%s: day %s is not the proven day", where, dayName(next+i))
				return nil
			}
		}
		next += nDays
		carry = carryOut
	}
	if next != to+1 {
		c.fail("%s: covers up to %s, the card ends on %s", name, dayName(next-1), dayName(to))
		return nil
	}
	tail := segs[len(segs)-1].PublicWitness
	in, _ := publicInputs(tail, cardFixed+n)
	out := in[cardHash0+n+3:]
	pnlV := pnl.BigOf(out[1])
	if out[0].IsOne() {
		pnlV.Neg(pnlV)
	}
	return &Values{PnL: pnlV.String(), DD: pnl.BigOf(out[2]).String(), MaxEq: pnl.BigOf(out[3]).String(),
		NLate: out[4].Uint64(), Days: int(to - from + 1)}
}
