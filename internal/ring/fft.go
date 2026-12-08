package ring

import "math"

const fftSize = 2 * N // 512

var (
	fftBitRev [fftSize]uint16
	fftTwCos  [fftSize / 2]float64
	fftTwSin  [fftSize / 2]float64
)

func init() {
	for i := 0; i < fftSize; i++ {
		var rev uint16
		x := i
		for b := 0; b < 9; b++ {
			rev = (rev << 1) | uint16(x&1)
			x >>= 1
		}
		fftBitRev[i] = rev
	}
	for k := 0; k < fftSize/2; k++ {
		angle := -2.0 * math.Pi * float64(k) / float64(fftSize)
		fftTwCos[k] = math.Cos(angle)
		fftTwSin[k] = math.Sin(angle)
	}
}

// EvalNegacyclicMagSq evaluates |p(zeta_j)|^2 at all 256 primitive roots of X^256 + 1 = 0
// using the frozen pure-Go IEEE-754 float64 zero-padded 512-point radix-2 Cooley-Tukey FFT
// evaluated at odd frequency indices 2j+1 (§3.3).
func EvalNegacyclicMagSq(p IntPoly) [N]float64 {
	var re [fftSize]float64
	var im [fftSize]float64

	for u := 0; u < N; u++ {
		re[fftBitRev[u]] = float64(p[u])
	}

	// Fixed iterative radix-2 Cooley-Tukey butterfly schedule.
	for half := 1; half < fftSize; half <<= 1 {
		step := half << 1
		twStep := fftSize / step
		for start := 0; start < fftSize; start += step {
			for k := 0; k < half; k++ {
				twIdx := k * twStep
				wr := fftTwCos[twIdx]
				wi := fftTwSin[twIdx]

				i0 := start + k
				i1 := i0 + half

				xr := re[i1]
				xi := im[i1]

				tr := wr*xr - wi*xi
				ti := wr*xi + wi*xr

				ur := re[i0]
				ui := im[i0]

				re[i1] = ur - tr
				im[i1] = ui - ti
				re[i0] = ur + tr
				im[i0] = ui + ti
			}
		}
	}

	var magSq [N]float64
	for j := 0; j < N; j++ {
		idx := 2*j + 1
		magSq[j] = re[idx]*re[idx] + im[idx]*im[idx]
	}
	return magSq
}

// SpectralBound computes the Parseval weighted spectral bound B_spec(s) = sqrt(tau * max_j S_j).
func SpectralBound(s1 IntVecL, s2 IntVecK, nu, tau int) float64 {
	var sj [N]float64
	invNuSq := 1.0 / float64(nu*nu)

	for a := 0; a < L; a++ {
		m := EvalNegacyclicMagSq(s1[a])
		for j := 0; j < N; j++ {
			sj[j] += m[j] * invNuSq
		}
	}
	for b := 0; b < K; b++ {
		m := EvalNegacyclicMagSq(s2[b])
		for j := 0; j < N; j++ {
			sj[j] += m[j]
		}
	}

	var maxS float64
	for j := 0; j < N; j++ {
		if sj[j] > maxS {
			maxS = sj[j]
		}
	}
	return math.Sqrt(float64(tau) * maxS)
}

// PassesSpectralScreening enforces the conservative deterministic screening rule
// SpectralBound(s1, s2, nu, tau) <= float64(bMax) - 1e-3 (§3.3).
func PassesSpectralScreening(s1 IntVecL, s2 IntVecK, nu, tau, bMax int) bool {
	return SpectralBound(s1, s2, nu, tau) <= float64(bMax)-1e-3
}
