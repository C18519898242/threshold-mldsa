package ring

import (
	"errors"
	"fmt"
	"io"
)

// SampleShareFromXOF deterministically samples (s1, s2, prfKey) from a seeded SHAKE256 XOF
// in fixed polynomial-major, coefficient-major order using byte-wise rejection sampling (§4.1, §6):
//
//	b = xof.ReadByte()
//	t = b & mask              // mask = 0x07 (etaShare=2) or 0x03 (etaShare=1)
//	if t > 2*etaShare { reject }
//	coeff = int32(etaShare) - int32(t)
//
// followed by 32 bytes for K^(i) from the exact same XOF stream.
func SampleShareFromXOF(xof io.Reader, etaShare int) (s1 IntVecL, s2 IntVecK, prfKey [32]byte, err error) {
	if xof == nil {
		return s1, s2, prfKey, errors.New("ring: nil XOF reader")
	}

	var mask byte
	switch etaShare {
	case 1:
		mask = 0x03
	case 2:
		mask = 0x07
	default:
		return s1, s2, prfKey, fmt.Errorf("ring: unsupported etaShare=%d", etaShare)
	}

	limit := byte(2 * etaShare)
	var b [1]byte

	samplePoly := func(p *IntPoly) error {
		for u := 0; u < N; {
			if _, readErr := io.ReadFull(xof, b[:]); readErr != nil {
				return readErr
			}
			t := b[0] & mask
			if t > limit {
				continue
			}
			p[u] = int32(etaShare) - int32(t)
			u++
		}
		return nil
	}

	for a := 0; a < L; a++ {
		if err = samplePoly(&s1[a]); err != nil {
			return s1, s2, prfKey, err
		}
	}
	for c := 0; c < K; c++ {
		if err = samplePoly(&s2[c]); err != nil {
			return s1, s2, prfKey, err
		}
	}
	if _, err = io.ReadFull(xof, prfKey[:]); err != nil {
		return s1, s2, prfKey, err
	}
	return s1, s2, prfKey, nil
}
