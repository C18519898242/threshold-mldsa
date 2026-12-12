//go:build g01proto

package mldsa

// Offline Phase A prototype. No signing entry point or production suite.
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"runtime"
)

type g01Params struct {
	table                    *g01Table
	f, d, split, slots       int // f counts fractional 64-bit limbs
	a, threshold, nu, radius uint64
	id                       byte
}

func g01Config(p ProfileParams) g01Params {
	f, a := 5, uint64(20)
	if p.Profile == MLDSA44 {
		f, a = 4, 17
	}
	return g01Params{nil, f, int(p.K+p.L) * 256, int(p.L) * 256, int(p.ParallelSlots), a, -a % a, uint64(p.Nu), uint64(p.RPrime), p.ProfileID}
}

// g01Coins belongs to one batch. No state is retained between invocations.
type g01Coins struct {
	src    io.Reader
	xof    *sha3.SHAKE
	buf    [65536]byte
	off    int
	trials uint64
}

func (c *g01Coins) init(mode string, id byte, entropy io.Reader) error {
	c.off = len(c.buf)
	if mode == "direct" {
		c.src = entropy
		return nil
	}
	var seed [64]byte
	defer func() { clear(seed[:]); runtime.KeepAlive(&seed) }()
	switch mode {
	case "shake256":
		if _, err := io.ReadFull(entropy, seed[:]); err != nil {
			return err
		}
		c.xof = sha3.NewSHAKE256()
		c.xof.Write([]byte("mldsa-tss/audit/g01-mask/v1"))
		c.xof.Write([]byte{id})
		c.xof.Write(seed[:])
		c.src = c.xof
	case "aesctr":
		if _, err := io.ReadFull(entropy, seed[:32]); err != nil {
			return err
		}
		block, err := aes.NewCipher(seed[:32])
		if err != nil {
			return err
		}
		// Diagnostic only. One new key per batch. A fixed public prefix and block counter.
		iv := [16]byte{'G', '0', '1', id}
		c.src = cipher.StreamReader{S: cipher.NewCTR(block, iv[:]), R: g01Zeros{}}
	default:
		return errors.New("unknown prototype source")
	}
	return nil
}

type g01Zeros struct{}

func (g01Zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func (c *g01Coins) wipe() {
	if c.xof != nil {
		c.xof.Reset()
	}
	*c = g01Coins{}
	runtime.KeepAlive(c)
}

func (c *g01Coins) take(n int) ([]byte, error) {
	if c.off+n > len(c.buf) {
		left := copy(c.buf[:], c.buf[c.off:])
		if _, err := io.ReadFull(c.src, c.buf[left:]); err != nil {
			return nil, err
		}
		c.off = 0
	}
	c.off += n
	return c.buf[c.off-n : c.off], nil
}

// Coefficients floor(2^60/i!), reconstructed in the oracle tests.
var g01Coeffs = [...]uint64{
	1152921504606846976, 1152921504606846976, 576460752303423488,
	192153584101141162, 48038396025285290, 9607679205057058,
	1601279867509509, 228754266787072, 28594283348384, 3177142594264,
	317714259426, 28883114493, 2406926207, 185148169, 13224869, 881657, 55103, 3241, 180,
}

func g01Probability(x uint64) (e, v uint64) {
	const den = 49946518145322873
	const inv = 103957133576908770
	hi, lo := bits.Mul64(x, x)
	t := hi<<7 | lo>>57
	hi, _ = bits.Mul64(t, inv)
	e = hi >> 48
	r := t - e*den
	_, borrow := bits.Sub64(r, den, 0)
	e += 1 - borrow
	r -= den * (1 - borrow)
	v = g01Coeffs[18]
	for i := 17; i >= 0; i-- {
		hi, lo = bits.Mul64(v, r)
		v = g01Coeffs[i] - (hi<<8 | lo>>56)
	}
	return
}

func g01Bernoulli(b []byte, e, v uint64) uint64 {
	_ = b[47]
	var bad uint64
	word := e >> 6
	part := uint64(1)<<(e&63) - 1
	for j := uint64(0); j < 5; j++ {
		_, before := bits.Sub64(j, word, 0)
		_, after := bits.Sub64(word, j, 0)
		mask := -before | (part & -(1 - before - after))
		bad |= mask & binary.LittleEndian.Uint64(b[8*j:])
	}
	_, zero := bits.Sub64(bad, 1, 0)
	_, pass := bits.Sub64(binary.LittleEndian.Uint64(b[40:])>>4, v, 0)
	return zero & pass
}

// Alternative exact dyadic proposal. Interval j has mass proportional to
// 2^-k[j]. Multiplying its acceptance by 2^k[j] cancels the change.
type g01Table struct {
	total, threshold uint64
	cuts, exponents  [20]uint64
}

func (p g01Params) withTable() g01Params {
	table := new(g01Table)
	for j := uint64(0); j < p.a; j++ {
		e, _ := g01Probability(j << 56)
		k := min(e, 32)
		table.cuts[j] = table.total
		table.exponents[j] = k
		table.total += 1 << (32 - k)
	}
	table.threshold = -table.total % table.total
	p.table = table
	return p
}

// Input u is an unbiased rank after the low-word validity check.
// Visit every public entry, with no lookup at the selected strip.
func (table *g01Table) selectStrip(u, a uint64) (j, k uint64) {
	for i := uint64(1); i < a; i++ {
		_, lt := bits.Sub64(u, table.cuts[i], 0)
		mask := lt - 1
		j += 1 - lt
		k ^= (k ^ table.exponents[i]) & mask
	}
	return
}

// Each trial consumes 64 bytes. Only the combined result controls retries.
func g01Trial(b []byte, p g01Params) (x, sign, pass uint64) {
	_ = b[63]
	total, threshold := p.a, p.threshold
	if p.table != nil {
		total, threshold = p.table.total, p.table.threshold
	}
	hi, lo := bits.Mul64(binary.LittleEndian.Uint64(b), total)
	_, invalid := bits.Sub64(lo, threshold, 0)
	var k uint64
	if p.table != nil {
		hi, k = p.table.selectStrip(hi, p.a)
	}
	frac := binary.LittleEndian.Uint64(b[8:])
	x = hi<<56 | frac>>8
	e, v := g01Probability(x)
	return x, frac & 1, (1 - invalid) & g01Bernoulli(b[16:], e-k, v)
}

type g01Int [6]uint64
type g01Normal struct {
	mag g01Int
	neg uint64
}
type g01Coordinate struct {
	n g01Int
	y int32
} // signed n, residual = n - y*2^F

var errG01Cap = errors.New("G-01 prototype exhausted")

func (c *g01Coins) sample(dst *g01Normal, p g01Params) error {
	for i := 0; i < 4096; i++ {
		b, err := c.take(64)
		if err != nil {
			return err
		}
		c.trials++
		x, sign, ok := g01Trial(b, p)
		if ok == 0 {
			continue
		}
		tail, err := c.take(8 * p.f)
		if err != nil {
			return err
		}
		// Odd midpoint numerator G=2*index+1 with F-56 independent low bits.
		carry := uint64(1)
		for j := 0; j < p.f; j++ {
			w := binary.LittleEndian.Uint64(tail[8*j:])
			dst.mag[j] = w<<1 | carry
			carry = w >> 63
		}
		// Match the high eight bits retained from the C++ fixture's last word.
		dst.mag[p.f-1] = dst.mag[p.f-1]&1 | uint64(tail[8*p.f-1])<<1 | x<<9
		dst.mag[p.f] = x >> 55
		dst.neg = sign
		return nil
	}
	return errG01Cap
}

// Unsigned schoolbook product. Dimensions and loop counts are public.
// out is disjoint from the inputs and holds len(a)+len(b) limbs.
func g01Mul(out, a, b []uint64) {
	clear(out)
	for i, x := range a {
		var carry uint64
		for j, y := range b {
			hi, lo := bits.Mul64(x, y)
			lo, c := bits.Add64(lo, out[i+j], 0)
			hi, _ = bits.Add64(hi, 0, c)
			lo, c = bits.Add64(lo, carry, 0)
			carry, _ = bits.Add64(hi, 0, c)
			out[i+j] = lo
		}
		out[i+len(b)] = carry
	}
}

func g01Norm(g []g01Normal, f int) (h [12]uint64) {
	var sq [12]uint64
	defer clear(sq[:])
	for i := range g {
		a := g[i].mag[:f+1]
		g01Mul(sq[:], a, a)
		var carry uint64
		for j := 0; j < 2*(f+1); j++ {
			h[j], carry = bits.Add64(h[j], sq[j], carry)
		}
	}
	return
}

// Let S=2^(64*q), q=2*f+1. Approximate S/sqrt(H) once per slot.
// Scan every bit pair to seed at S/2^ceil(bitlen(H)/2), without a secret index.
func g01Inverse(h *[12]uint64, f int) (y [11]uint64) {
	q := 2*f + 1
	seen := uint64(0)
	for i := 64 * (f + 1); i >= 1; i-- {
		bit := 2 * (i - 1)
		pair := h[bit/64] >> (bit % 64) & 3
		nz := (pair + 3) >> 2
		pos := 64*q - i
		y[pos/64] |= (nz & (seen ^ 1)) << (pos % 64)
		seen |= nz
	}
	var yy [22]uint64
	var prod, tmp [34]uint64
	defer clear(yy[:])
	defer clear(prod[:])
	defer clear(tmp[:])
	for iter := 0; iter < 12; iter++ {
		g01Mul(yy[:], y[:q], y[:q])
		g01Mul(prod[:], h[:2*f+2], yy[:2*q])
		// 3*S^2-H*y^2 is positive and fits in 2q+1 limbs.
		var borrow uint64
		for i := 0; i < 2*q; i++ {
			prod[i], borrow = bits.Sub64(0, prod[i], borrow)
		}
		prod[2*q], _ = bits.Sub64(3, prod[2*q], borrow)
		g01Mul(tmp[:], prod[:2*q+1], y[:q])
		for i := 0; i < q; i++ {
			y[i] = tmp[2*q+i]>>1 | tmp[2*q+i+1]<<63
		}
	}
	return
}

// Very short vectors require the full 2f+2 limbs even for a small final n.
// Return floor(scale * (R'*2^F-256) * y / 2^F). Two public scales.
func g01Factor(y *[11]uint64, p g01Params, scale uint64) (m [12]uint64) {
	var r g01Int
	r[0] = 0 - uint64(256)*scale
	for i := 1; i < p.f; i++ {
		r[i] = ^uint64(0)
	}
	r[p.f] = p.radius*scale - 1
	var tmp [17]uint64
	defer clear(tmp[:])
	g01Mul(tmp[:], r[:p.f+1], y[:2*p.f+1])
	copy(m[:2*p.f+2], tmp[p.f:])
	return
}

// Floor the signed product after scaling. For integer residue c,
// n=4*floor((product+2-c)/4)+c implements nearest, ties upward.
func g01Quantize(out *g01Coordinate, g *g01Normal, m *[12]uint64, f int, residue uint64) {
	var prod [18]uint64
	defer clear(prod[:])
	g01Mul(prod[:], g.mag[:f+1], m[:2*f+2])
	carry := g.neg
	for j := 0; j < 3*f+3; j++ {
		prod[j], carry = bits.Add64(prod[j]^(-g.neg), 0, carry)
	}
	add := 2 - residue
	for j := 0; j <= f; j++ {
		out.n[j], add = bits.Add64(prod[f+1+j], add, 0)
	}
	out.n[0] = out.n[0]&^3 | residue
	out.y = int32(out.n[f] + (out.n[f-1] >> 63))
}

func g01Normalize(out []g01Coordinate, g []g01Normal, p g01Params) {
	h := g01Norm(g, p.f)
	y := g01Inverse(&h, p.f)
	m1, m2 := g01Factor(&y, p, p.nu), g01Factor(&y, p, 1)
	defer clear(h[:])
	defer clear(y[:])
	defer clear(m1[:])
	defer clear(m2[:])
	for j := range out {
		m := &m1
		if j >= p.split {
			m = &m2
		}
		residue := uint64(2)
		if j == 0 {
			residue = 1
		}
		g01Quantize(&out[j], &g[j], m, p.f, residue)
	}
}

// Caller owns the successful masks. Failure clears the entire partial batch.
func g01Batch(out []g01Coordinate, p g01Params, mode string, entropy io.Reader) (trials uint64, err error) {
	if len(out) != p.d*p.slots {
		panic("wrong batch size")
	}
	var c g01Coins
	defer c.wipe()
	defer func() {
		if err != nil {
			clear(out)
		}
	}()
	if err = c.init(mode, p.id, entropy); err != nil {
		return 0, err
	}
	g := make([]g01Normal, p.d+2)
	defer clear(g)
	for s := 0; s < p.slots; s++ {
		for i := range g {
			if err = c.sample(&g[i], p); err != nil {
				return c.trials, err
			}
		}
		g01Normalize(out[s*p.d:(s+1)*p.d], g, p)
	}
	return c.trials, nil
}
