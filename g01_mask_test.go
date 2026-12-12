//go:build g01proto

package mldsa

// Historical float baseline for the opt-in timing comparison only.
import (
	"encoding/binary"
	"github.com/C18519898242/threshold-mldsa/internal/ring"
	"io"
	"math"
)

type floatMask struct {
	y1, y2         ring.IntVec
	delta1, delta2 [][ring.N]float64
}

func (m *floatMask) zeroizeSecrets() {
	ring.ZeroizeIntVec(m.y1)
	ring.ZeroizeIntVec(m.y2)
	clear(m.delta1)
	clear(m.delta2)
}

func randUniformOpenZeroOneFrom(r io.Reader) (float64, error) {
	var b [8]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint64(b[:]) >> 11 // 53 bits in [0, 2^53)
		if v != 0 {
			return float64(v) / float64(uint64(1)<<53), nil
		}
	}
}

func sampleDrop2MaskFrom(r io.Reader, k, l int, nu, rPrime uint32) (sm floatMask, err error) {
	dim := (l + k) * ring.N // 2048 (ML-DSA-44) or 2816 (ML-DSA-65)
	totalG := dim + 2       // 2050 or 2818 (Drop-2 scaling)
	g := make([]float64, totalG)
	defer clear(g)
	var normSq float64

	for i := 0; i < totalG; i += 2 {
		u1, err := randUniformOpenZeroOneFrom(r)
		if err != nil {
			return floatMask{}, err
		}
		u2, err := randUniformOpenZeroOneFrom(r)
		if err != nil {
			return floatMask{}, err
		}
		mag := math.Sqrt(-2.0 * math.Log(u1))
		theta := 2.0 * math.Pi * u2
		g0 := mag * math.Cos(theta)
		g1 := mag * math.Sin(theta)
		g[i] = g0
		g[i+1] = g1
		normSq += g0*g0 + g1*g1
	}

	sm = floatMask{
		y1:     make(ring.IntVec, l),
		y2:     make(ring.IntVec, k),
		delta1: make([][ring.N]float64, l),
		delta2: make([][ring.N]float64, k),
	}

	invNorm := 1.0 / math.Sqrt(normSq)
	scale1 := float64(nu) * float64(rPrime) * invNorm
	scale2 := float64(rPrime) * invNorm

	idx := 0
	for a := 0; a < l; a++ {
		for u := 0; u < ring.N; u++ {
			yTilde := g[idx] * scale1
			yInt := int32(math.Floor(yTilde + 0.5))
			sm.y1[a][u] = yInt
			sm.delta1[a][u] = yTilde - float64(yInt)
			idx++
		}
	}
	for b := 0; b < k; b++ {
		for u := 0; u < ring.N; u++ {
			yTilde := g[idx] * scale2
			yInt := int32(math.Floor(yTilde + 0.5))
			sm.y2[b][u] = yInt
			sm.delta2[b][u] = yTilde - float64(yInt)
			idx++
		}
	}
	return sm, nil
}
