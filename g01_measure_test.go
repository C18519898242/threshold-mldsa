//go:build g01proto

package mldsa

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"runtime"
	"testing"
	"time"
)

// Run only on explicit request. No raw masks, coins or seeds in the output.
func TestG01Measure(t *testing.T) {
	if os.Getenv("G01_MEASURE") != "1" {
		t.Skip("set G01_MEASURE=1 for the single-core experiment")
	}
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fmt.Println("batch,profile,mode,round,ms,trials,logical_bytes")
	modes := []string{"float", "direct", "normalize", "strip-direct"}
	for _, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params)
		// Pre-generate a complete batch for the separate normalization measurement.
		g := make([]g01Normal, (p.d+2)*p.slots)
		var c g01Coins
		c.init(rand.Reader)
		strip := p.withTable()
		for i := range g {
			if err := c.sample(&g[i], strip); err != nil {
				t.Fatal(err)
			}
		}
		c.wipe()
		for round := 0; round <= 5; round++ {
			for step := range modes {
				mode := modes[(step+round)%len(modes)]
				runtime.GC()
				var trials, logical uint64
				var masks []floatMask
				var out []g01Coordinate
				var err error
				start := time.Now()
				switch mode {
				case "float":
					masks = make([]floatMask, p.slots)
					for i := range masks {
						masks[i], err = sampleDrop2MaskFrom(rand.Reader, int(params.K), int(params.L), params.Nu, params.RPrime)
						if err != nil {
							t.Fatal(err)
						}
					}
				case "normalize":
					out = make([]g01Coordinate, p.slots*p.d)
					for i := 0; i < p.slots; i++ {
						g01Normalize(out[i*p.d:(i+1)*p.d], g[i*(p.d+2):(i+1)*(p.d+2)], p)
					}
				default:
					out = make([]g01Coordinate, p.slots*p.d)
					if mode == "strip-direct" {
						trials, err = g01Batch(out, p)
					} else {
						trials, err = g01BatchFrom(out, p, rand.Reader)
					}
					if err != nil {
						t.Fatal(err)
					}
					logical = 64*trials + uint64(8*p.f*(p.d+2)*p.slots)
				}
				elapsed := time.Since(start)
				fmt.Printf("batch,%d,%s,%d,%.6f,%d,%d\n", p.id, mode, round, float64(elapsed)/1e6, trials, logical)
				for i := range masks {
					masks[i].zeroizeSecrets()
				}
				clear(out)
				runtime.KeepAlive(masks)
				runtime.KeepAlive(out)
			}
		}
		clear(g)
	}
	fmt.Println("welch,profile,scope,count,n0,n1,mean0_ns,mean1_ns,var0_ns2,var1_ns2,t")
	for _, profile := range g01Profiles {
		params, _ := GetParams(profile)
		p := g01Config(params)
		for _, k := range []int{1, 4} {
			g01TrialWelch(t, p, k)
			g01TrialWelch(t, p.withTable(), k)
		}
		g01NormWelch(t, p)
		g01DecisionWelch(t, p, uint64(params.R))
	}
}

// Exercise the two sums and final comparison at one common public outcome.
// Synthetic residuals only, not a sample from the mask distribution.
func g01DecisionWelch(t *testing.T, p g01Params, radius uint64) {
	var stats [2]g01Stats
	input := make([]g01Coordinate, p.d)
	fixed := make([]g01Coordinate, p.d)
	fresh := make([]g01Coordinate, p.d)
	for j := range fixed {
		fixed[j].n[0] = 2
	}
	fixed[0].n[0] = 1
	seed := g01Synthetic(12345678)
	var word [8]byte
	for i := 0; i < 1000; i++ {
		for j := range fresh {
			n := &fresh[j].n
			for k := 0; k < p.f; k++ {
				seed.Read(word[:])
				n[k] = binary.LittleEndian.Uint64(word[:])
			}
			n[0] = n[0]&^3 | fixed[j].n[0]
			n[p.f] = 0 - (n[p.f-1] >> 63) // sign extend, y = 0
		}
		order := g01Order(&seed)
		for turn := 0; turn < 2; turn++ {
			class := turn ^ order
			if class == 0 {
				copy(input, fixed)
			} else {
				copy(input, fresh)
			}
			var a, b g01Sum
			start := time.Now()
			for j := 0; j < p.split; j++ {
				a.add(&input[j], 1, p.f)
			}
			for j := p.split; j < p.d; j++ {
				b.add(&input[j], -1, p.f)
			}
			ok := g01Accept(&a, &b, p.f, p.nu, radius)
			elapsed := time.Since(start)
			if !ok {
				t.Fatal("unexpected decision")
			}
			stats[class].add(elapsed)
		}
	}
	g01Report(p, "decision", 0, stats)
}

type g01Stats struct {
	n        int
	mean, ss float64
}

func (s *g01Stats) add(d time.Duration) {
	x := float64(d)
	s.n++
	delta := x - s.mean
	s.mean += delta / float64(s.n)
	s.ss += delta * (x - s.mean)
}
func (s g01Stats) varianceOfMean() float64 { return s.ss / float64(s.n*(s.n-1)) }
func g01Report(p g01Params, scope string, count int, s [2]g01Stats) {
	a, b := s[0], s[1]
	score := (a.mean - b.mean) / math.Sqrt(a.varianceOfMean()+b.varianceOfMean())
	fmt.Printf("welch,%d,%s,%d,%d,%d,%.9f,%.9f,%.9f,%.9f,%.6f\n", p.id, scope, count, a.n, b.n, a.mean, b.mean,
		a.ss/float64(a.n-1), b.ss/float64(b.n-1), score)
}

// Pair one fixed and one fresh input, randomizing order within each pair.
// Preparation, class selection, trial counts and checks stay outside the timer.
func g01Order(src *g01Synthetic) int {
	var b [8]byte
	src.Read(b[:])
	return int(b[0] & 1)
}
func g01TrialsFixture(dst []byte, src *g01Synthetic, p g01Params, k int) {
	for j := 0; j < k; j++ {
		block := dst[64*j : 64*(j+1)]
		for {
			src.Read(block)
			_, _, pass := g01Trial(block, p)
			if (pass == 1) == (j == k-1) {
				break
			}
		}
	}
	src.Read(dst[64*k:])
}
func g01TrialWelch(t *testing.T, p g01Params, k int) {
	const repeat = 32
	var stats [2]g01Stats
	var c g01Coins
	seed := g01Synthetic(12345)
	size := 64*k + 8*p.f
	fixed, fresh := make([]byte, size), make([]byte, size)
	g01TrialsFixture(fixed, &seed, p, k)
	var output [repeat]g01Normal
	for i := 0; i < 10000; i++ {
		g01TrialsFixture(fresh, &seed, p, k)
		order := g01Order(&seed)
		for turn := 0; turn < 2; turn++ {
			class := turn ^ order
			src := fixed
			if class == 1 {
				src = fresh
			}
			for j := 0; j < repeat; j++ {
				copy(c.buf[j*size:], src)
			}
			c.off, c.trials = 0, 0
			start := time.Now()
			for j := range output {
				if err := c.sample(&output[j], p); err != nil {
					t.Fatal(err)
				}
			}
			elapsed := time.Since(start)
			if c.trials != uint64(repeat*k) || c.off != repeat*size {
				t.Fatal("stratum")
			}
			stats[class].add(elapsed)
			runtime.KeepAlive(output)
		}
	}
	scope := "coordinate32"
	if p.table != nil {
		scope = "strip32"
	}
	g01Report(p, scope, k, stats)
}
func g01NormWelch(t *testing.T, p g01Params) {
	var stats [2]g01Stats
	fixed, fresh, input := make([]g01Normal, p.d+2), make([]g01Normal, p.d+2), make([]g01Normal, p.d+2)
	out := make([]g01Coordinate, p.d)
	seed := g01Synthetic(12345678)
	var c g01Coins
	c.init(&seed)
	// Extreme short vector versus a fresh vector. No retries inside the timer.
	for j := range fixed {
		fixed[j].mag[0] = 1
	}
	for i := 0; i < 1000; i++ {
		for j := range fresh {
			if err := c.sample(&fresh[j], p); err != nil {
				t.Fatal(err)
			}
		}
		order := g01Order(&seed)
		for turn := 0; turn < 2; turn++ {
			class := turn ^ order
			if class == 0 {
				copy(input, fixed)
			} else {
				copy(input, fresh)
			}
			start := time.Now()
			g01Normalize(out, input, p)
			stats[class].add(time.Since(start))
			runtime.KeepAlive(out)
		}
	}
	g01Report(p, "normalize", 0, stats)
}
