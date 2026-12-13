//go:build g01proto

package mldsa

// math/big is confined to independent test oracles on public fixtures.
import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"testing"
)

var g01Profiles = []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat}

func g01Big(words []uint64) *big.Int {
	z := new(big.Int)
	for j := len(words) - 1; j >= 0; j-- {
		z.Lsh(z, 64).Add(z, new(big.Int).SetUint64(words[j]))
	}
	return z
}
func g01Power(k int) *big.Int { return new(big.Int).Lsh(big.NewInt(1), uint(k)) }

func TestG01Weight(t *testing.T) {
	fac := uint64(1)
	for i, c := range g01Coeffs {
		if i > 0 {
			fac *= uint64(i)
		}
		if c != 1<<60/fac {
			t.Fatal("coefficient", i)
		}
	}
	for i := uint64(0); i <= 20*1024; i++ {
		x := i << 46
		if i == 20*1024 {
			x--
		}
		n := new(big.Int).SetUint64(x)
		z := n.Mul(n, n).Rsh(n, 57).Uint64()
		const d = 49946518145322873
		r := new(big.Int).SetUint64(z % d)
		v := new(big.Int)
		for j := 18; j >= 0; j-- {
			v.Mul(v, r).Rsh(v, 56)
			v.Sub(new(big.Int).SetUint64(g01Coeffs[j]), v)
		}
		e, got := g01Probability(x)
		if e != z/d || got != v.Uint64() || e > 288 || got > 1<<60 {
			t.Fatal("probability", i)
		}
	}
	for e := uint64(0); e <= 288; e++ {
		for bit := uint64(0); bit < 320; bit++ {
			var in [48]byte
			in[bit/8] = 1 << (bit % 8)
			if (g01Bernoulli(in[:], e, 1) != 0) != (bit >= e) {
				t.Fatal("mask", e, bit)
			}
		}
	}
	var tie [48]byte
	tie[40] = 16
	if g01Bernoulli(tie[:], 0, 1) != 0 {
		t.Fatal("equality")
	}
}

// Reproduce round 0 of the reviewed C++ implementation including discarded bits.
type g01Synthetic uint64

func (s *g01Synthetic) Read(dst []byte) (int, error) {
	for i := 0; i < len(dst); i += 8 {
		*s += 0x9e3779b97f4a7c15
		z := uint64(*s)
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		binary.LittleEndian.PutUint64(dst[i:], z^(z>>31))
	}
	return len(dst), nil
}

func TestG01Replay(t *testing.T) {
	for i, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params)
		var c g01Coins
		seed := g01Synthetic(0x1234567800000000)
		c.init(&seed)
		var digest uint64
		for k := 0; k < p.slots*(p.d+2); k++ {
			var g g01Normal
			if err := c.sample(&g, p); err != nil {
				t.Fatal(err)
			}
			if g.mag[0]&1 == 0 || g.mag[p.f] >= 2*p.a {
				t.Fatal("midpoint")
			}
			for j := 0; j <= p.f; j++ {
				w := g.mag[j] >> 1
				if j < p.f {
					w |= g.mag[j+1] << 63
				}
				digest = (digest ^ w) * 0x100000001b3
			}
			digest = (digest ^ g.neg) * 0x100000001b3
		}
		want := [3]uint64{0xba1c42ba803cc0dd, 0x4d3fc4d3d984aa0a, 0x4ec8b7e750d87a76}
		if digest != want[i] || c.trials != [3]uint64{890892, 722604, 451226}[i] {
			t.Fatalf("profile %d digest %016x trials %d", profile, digest, c.trials)
		}
		c.wipe()
	}
}

func TestG01Normalize(t *testing.T) {
	for _, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params)
		f := p.f * 64
		for kind := 0; kind < 4; kind++ {
			g := make([]g01Normal, p.d+2)
			var c g01Coins
			seed := g01Synthetic(123)
			c.init(&seed)
			h := new(big.Int)
			for i := range g {
				g[i].neg = uint64(i & 1)
				g[i].mag[0] = 1
				if kind == 1 || kind == 2 && i == 0 {
					for j := 0; j < p.f; j++ {
						g[i].mag[j] = ^uint64(0)
					}
					g[i].mag[p.f] = 2*p.a - 1
				} else if kind == 3 {
					if err := c.sample(&g[i], p); err != nil {
						t.Fatal(err)
					}
				}
				v := g01Big(g[i].mag[:])
				h.Add(h, v.Mul(v, v))
			}
			c.wipe()
			hh := g01Norm(g, p.f)
			if h.Cmp(g01Big(hh[:])) != 0 {
				t.Fatal("squared norm")
			}
			y := g01Inverse(&hh, p.f)
			inv := g01Big(y[:])
			exact := g01Power(4*f + 128)
			exact.Quo(exact, h).Sqrt(exact).Sub(exact, inv)
			if exact.Sign() < 0 || exact.Cmp(big.NewInt(260)) >= 0 {
				t.Fatal("inverse error", exact)
			}
			out := make([]g01Coordinate, p.d)
			g01Normalize(out, g, p)
			var sums [2]g01Sum
			var ref [2]big.Int
			total := new(big.Int)
			for j, v := range out {
				scale := int64(1)
				if j < p.split {
					scale = int64(p.nu)
				}
				r := new(big.Int).Mul(g01Power(f), big.NewInt(int64(p.radius)))
				r.Sub(r, big.NewInt(256)).Mul(r, big.NewInt(scale))
				m := new(big.Int).Mul(r, inv)
				m.Rsh(m, uint(f))
				x := g01Big(g[j].mag[:])
				if g[j].neg == 1 {
					x.Neg(x)
				}
				n := new(big.Int).Mul(x, m)
				n.Rsh(n, uint(f+64))
				residue := int64(2)
				if j == 0 {
					residue = 1
				}
				n.Add(n, big.NewInt(2-residue)).Rsh(n, 2).Lsh(n, 2).Add(n, big.NewInt(residue))
				got := g01Big(v.n[:p.f+1])
				if got.Bit(f+63) != 0 {
					got.Sub(got, g01Power(f+64))
				}
				rounded := new(big.Int).Add(n, g01Power(f-1))
				if n.Cmp(got) != 0 || rounded.Rsh(rounded, uint(f)).Int64() != int64(v.y) {
					t.Fatal("quantization", profile, kind, j)
				}
				group := 0
				if j >= p.split {
					group = 1
				}
				shift := int32(uint32(params.scheme.Tau) * params.EtaShare)
				if j%3 == 0 {
					shift = -shift
				}
				sums[group].add(&v, v.y+shift, p.f)
				shifted := new(big.Int).Lsh(big.NewInt(int64(shift)), uint(f))
				shifted.Add(shifted, n)
				ref[group].Add(&ref[group], shifted.Mul(shifted, shifted))
				if j >= p.split {
					n.Mul(n, big.NewInt(int64(p.nu)))
				}
				total.Add(total, n.Mul(n, n))
			}
			for i := range sums {
				if g01Big(sums[i][:]).Cmp(&ref[i]) != 0 {
					t.Fatal("shifted square", i)
				}
			}
			ref[1].Mul(&ref[1], big.NewInt(int64(p.nu*p.nu)))
			limit := new(big.Int).Lsh(big.NewInt(int64(p.nu*uint64(params.R))), uint(f))
			want := ref[0].Add(&ref[0], &ref[1]).Cmp(limit.Mul(limit, limit)) <= 0
			if g01Accept(&sums[0], &sums[1], p.f, p.nu, uint64(params.R)) != want || sums != ([2]g01Sum{}) {
				t.Fatal("norm decision or cleanup")
			}
			bound := new(big.Int).Mul(g01Power(f), big.NewInt(int64(p.nu*p.radius)))
			if total.Cmp(bound.Mul(bound, bound)) >= 0 || total.Bit(0) != 1 || total.Bit(1) != 0 {
				t.Fatal("support")
			}
		}
	}
}

func g01Batch(out []g01Coordinate, p g01Params) (uint64, error) {
	return g01BatchFrom(out, p.withTable(), rand.Reader)
}

func TestG01DirectBatch(t *testing.T) {
	for _, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params)
		out := make([]g01Coordinate, p.d*p.slots)
		trials, err := g01Batch(out, p)
		if err != nil {
			t.Fatal(err)
		}
		count := uint64((p.d + 2) * p.slots)
		if trials < count || trials > 4096*count {
			t.Fatal("trial count", trials)
		}
		for i, v := range out {
			residue := uint64(2)
			if i%p.d == 0 {
				residue = 1
			}
			if v.n[0]&3 != residue || v.y != int32(v.n[p.f]+(v.n[p.f-1]>>63)) {
				t.Fatal("coordinate", profile, i)
			}
		}
		clear(out)
	}
}

func TestG01Failure(t *testing.T) {
	p := g01Config(paramsMLDSA44).withTable()
	p.slots = 2
	out := make([]g01Coordinate, p.d*p.slots)
	// Each proposal maps to strip zero, passes on the first try and draws
	// 32 suffix bytes. Four refills cover one whole slot and part of the next.
	const cutoff = 4*65536 + 1 // partial final refill
	fixture := make([]byte, cutoff)
	for i := 0; i < len(fixture); i += 96 {
		fixture[i] = 1
	}
	for _, limit := range []int{1, cutoff} {
		out[len(out)-1].n[0] = 9
		trials, err := g01BatchFrom(out, p, bytes.NewReader(fixture[:limit]))
		if limit == 1 && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("short read", err)
		}
		if limit == cutoff && (!errors.Is(err, io.ErrUnexpectedEOF) || trials <= uint64(p.d+2)) {
			t.Fatal("mid-batch", trials, err)
		}
		for _, v := range out {
			if v != (g01Coordinate{}) {
				t.Fatal("partial batch retained")
			}
		}
	}
	var c g01Coins
	c.init(bytes.NewReader(fixture))
	if _, err := c.take(64); err != nil {
		t.Fatal(err)
	}
	c.wipe()
	if c.src != nil || c.buf != [65536]byte{} || c.off != 0 {
		t.Fatal("buffer wipe")
	}
	out[0].n[0] = 9
	trials, err := g01BatchFrom(out, p, bytes.NewReader(make([]byte, 4096*64)))
	if !errors.Is(err, ErrSamplerExhausted) || trials != 4096 || out[0] != (g01Coordinate{}) {
		t.Fatal(trials, err)
	}
}

func TestG01Table(t *testing.T) {
	for _, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params).withTable()
		tab := p.table
		var sum uint64
		for j := uint64(0); j < p.a; j++ {
			e := ((j * j) << 55) / 49946518145322873
			k := min(e, 32)
			width := uint64(1) << (32 - k)
			for _, rank := range []uint64{sum, sum + width - 1} {
				a, b := tab.selectStrip(rank, p.a)
				if a != j || b != k {
					t.Fatal("strip", profile, rank, a, b)
				}
			}
			for _, x := range []uint64{j << 56, ((j + 1) << 56) - 1} {
				exponent, _ := g01Probability(x)
				if k > exponent || width<<k != 1<<32 {
					t.Fatal("weight cancellation")
				}
			}
			sum += width
		}
		if sum != tab.total || sum >= 1<<34 || tab.threshold == 0 {
			t.Fatal("proposal range")
		}
		var c g01Coins
		seed := g01Synthetic(12345)
		c.init(&seed)
		var g g01Normal
		for i := 0; i < 32768; i++ {
			if err := c.sample(&g, p); err != nil {
				t.Fatal(err)
			}
		}
		if c.trials <= 50000 || c.trials >= 65536 {
			t.Fatal("unexpected acceptance", c.trials)
		}
	}
}

// The Python regression derives the same fixture from phase_a_budget.py.
func TestG01BudgetConfig(t *testing.T) {
	raw, err := os.ReadFile("testdata/g01_config.json")
	if err != nil {
		t.Fatal(err)
	}
	var expected map[Profile]struct{ Limbs, A int }
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatal(err)
	}
	if len(expected) != len(g01Profiles) {
		t.Fatal("unexpected profile set")
	}
	for _, profile := range g01Profiles {
		params, err := GetParamsV2(profile)
		if err != nil {
			t.Fatal(err)
		}
		got, want := g01Config(params), expected[profile]
		if got.f != want.Limbs || got.a != uint64(want.A) {
			t.Errorf("profile %d: (F/64,a)=(%d,%d), want (%d,%d)", profile, got.f, got.a, want.Limbs, want.A)
		}
	}
}

func TestG01AcceptanceOverflow(t *testing.T) {
	for _, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params)
		top := 2 * p.f
		check := func(label string, a, b g01Sum) {
			t.Helper()
			if g01Accept(&a, &b, p.f, p.nu, uint64(params.R)) {
				t.Errorf("profile %d accepted %s overflow", profile, label)
			}
			if a != (g01Sum{}) || b != (g01Sum{}) {
				t.Fatal("overflow retained")
			}
		}
		var a, b g01Sum
		// Each case would leave zero in all retained limbs after wraparound.
		b[top] = 1 << 62
		check("weight", a, b)
		b[top] = 1
		a[top] = 0 - p.nu*p.nu
		check("weighted addition", a, b)
		var c g01Coordinate
		c.n[p.f] = 1 << 32
		var square g01Sum
		square.add(&c, 0, p.f)
		square.add(&g01Coordinate{}, 0, p.f)
		check("square", g01Sum{}, square)
		var accumulated g01Sum
		for i := 0; i <= top; i++ {
			accumulated[i] = ^uint64(0)
		}
		c = g01Coordinate{}
		c.n[0] = 1
		accumulated.add(&c, 0, p.f)
		check("sum", accumulated, g01Sum{})
		var emptyA, emptyB g01Sum
		if g01Accept(&emptyA, &emptyB, p.f, p.nu, 1<<31) {
			t.Fatal("accepted overflowing threshold")
		}
	}
}

func TestG01AcceptanceBoundary(t *testing.T) {
	for _, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params)
		r := uint64(params.R)
		// Split the exact threshold over both sums. Vary the least
		// significant bit to exercise borrow propagation across all limbs.
		for _, delta := range []int{-1, 0, 1} {
			var a, b g01Sum
			b[2*p.f] = r*r - 1
			a[2*p.f] = p.nu * p.nu
			if delta < 0 {
				a[2*p.f]--
				for i := 0; i < 2*p.f; i++ {
					a[i] = ^uint64(0)
				}
			} else {
				a[0] = uint64(delta)
			}
			if g01Accept(&a, &b, p.f, p.nu, r) != (delta <= 0) {
				t.Fatal(profile, delta)
			}
		}
	}
}
