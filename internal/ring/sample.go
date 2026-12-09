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
func SampleShareFromXOF(xof io.Reader, k, l, etaShare int) (s1, s2 IntVec, prfKey [32]byte, err error) {
	if xof == nil {
		return nil, nil, prfKey, errors.New("ring: nil XOF reader")
	}
	if k <= 0 || l <= 0 {
		return nil, nil, prfKey, fmt.Errorf("ring: invalid dimensions k=%d l=%d", k, l)
	}

	var mask byte
	switch etaShare {
	case 1:
		mask = 0x03
	case 2:
		mask = 0x07
	default:
		return nil, nil, prfKey, fmt.Errorf("ring: unsupported etaShare=%d", etaShare)
	}

	s1 = make(IntVec, l)
	s2 = make(IntVec, k)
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

	for a := 0; a < l; a++ {
		if err = samplePoly(&s1[a]); err != nil {
			ZeroizeIntVec(s1)
			ZeroizeIntVec(s2)
			return nil, nil, prfKey, err
		}
	}
	for c := 0; c < k; c++ {
		if err = samplePoly(&s2[c]); err != nil {
			ZeroizeIntVec(s1)
			ZeroizeIntVec(s2)
			return nil, nil, prfKey, err
		}
	}
	if _, err = io.ReadFull(xof, prfKey[:]); err != nil {
		ZeroizeIntVec(s1)
		ZeroizeIntVec(s2)
		clear(prfKey[:])
		return nil, nil, prfKey, err
	}
	return s1, s2, prfKey, nil
}
