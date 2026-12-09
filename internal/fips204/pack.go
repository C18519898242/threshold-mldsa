package fips204

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

// PackPublicKey packs (rho, t1) into the standard FIPS 204 public key (1312B ML-DSA-44 / 1952B ML-DSA-65).
func (s Scheme) PackPublicKey(rho [32]byte, t1 ring.Vec) ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("fips204: invalid scheme %q", s.Name)
	}
	if len(t1) != s.K {
		return nil, fmt.Errorf("fips204: invalid t1 length %d (want %d)", len(t1), s.K)
	}
	pk := make([]byte, s.PublicKeySize)
	copy(pk[:32], rho[:])
	for i := 0; i < s.K; i++ {
		if err := s.packT1(t1[i], pk[32+i*s.PolyT1Size:32+(i+1)*s.PolyT1Size]); err != nil {
			return nil, err
		}
	}
	return pk, nil
}

// UnpackPublicKey unpacks a standard FIPS 204 public key into (rho, t1).
func (s Scheme) UnpackPublicKey(pkBytes []byte) (rho [32]byte, t1 ring.Vec, err error) {
	if !s.valid() {
		return rho, nil, fmt.Errorf("fips204: invalid scheme %q", s.Name)
	}
	if len(pkBytes) != s.PublicKeySize {
		return rho, nil, fmt.Errorf("fips204: invalid %s public key length %d", s.Name, len(pkBytes))
	}
	copy(rho[:], pkBytes[:32])
	t1 = make(ring.Vec, s.K)
	for i := 0; i < s.K; i++ {
		s.unpackT1(&t1[i], pkBytes[32+i*s.PolyT1Size:32+(i+1)*s.PolyT1Size])
	}
	return rho, t1, nil
}

func (s Scheme) packT1(p ring.Poly, buf []byte) error {
	for u := 0; u < ring.N; u++ {
		if p[u] >= 1024 {
			return fmt.Errorf("fips204: t1 coeff out of range [0,1024): %d", p[u])
		}
	}
	j := 0
	for i := 0; i < s.PolyT1Size; i += 5 {
		p0, p1, p2, p3 := p[j], p[j+1], p[j+2], p[j+3]
		buf[i] = byte(p0)
		buf[i+1] = byte(p0>>8) | byte(p1<<2)
		buf[i+2] = byte(p1>>6) | byte(p2<<4)
		buf[i+3] = byte(p2>>4) | byte(p3<<6)
		buf[i+4] = byte(p3 >> 2)
		j += 4
	}
	return nil
}

func (s Scheme) unpackT1(p *ring.Poly, buf []byte) {
	j := 0
	for i := 0; i < s.PolyT1Size; i += 5 {
		p[j] = (uint32(buf[i]) | (uint32(buf[i+1]) << 8)) & 0x3ff
		p[j+1] = (uint32(buf[i+1]>>2) | (uint32(buf[i+2]) << 6)) & 0x3ff
		p[j+2] = (uint32(buf[i+2]>>4) | (uint32(buf[i+3]) << 4)) & 0x3ff
		p[j+3] = (uint32(buf[i+3]>>6) | (uint32(buf[i+4]) << 2)) & 0x3ff
		j += 4
	}
}

// PackPrivateKey packs a standard FIPS 204 private key (2560B ML-DSA-44 / 4032B ML-DSA-65).
// Returns an error if any coefficient of (s1, s2) exceeds s.Eta.
func (s Scheme) PackPrivateKey(rho, key [32]byte, tr [64]byte, s1, s2, t0 ring.IntVec) ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("fips204: invalid scheme %q", s.Name)
	}
	if len(s1) != s.L || len(s2) != s.K || len(t0) != s.K {
		return nil, fmt.Errorf("fips204: invalid secret/t0 vector lengths (%d,%d,%d)", len(s1), len(s2), len(t0))
	}
	sk := make([]byte, s.PrivateKeySize)
	copy(sk[:32], rho[:])
	copy(sk[32:64], key[:])
	copy(sk[64:128], tr[:])

	off := 128
	for i := 0; i < s.L; i++ {
		if err := s.packLeqEta(s1[i], sk[off:off+s.PolyLeqEtaSize]); err != nil {
			clear(sk)
			return nil, err
		}
		off += s.PolyLeqEtaSize
	}
	for i := 0; i < s.K; i++ {
		if err := s.packLeqEta(s2[i], sk[off:off+s.PolyLeqEtaSize]); err != nil {
			clear(sk)
			return nil, err
		}
		off += s.PolyLeqEtaSize
	}
	for i := 0; i < s.K; i++ {
		if err := s.packT0(t0[i], sk[off:off+s.PolyT0Size]); err != nil {
			clear(sk)
			return nil, err
		}
		off += s.PolyT0Size
	}
	return sk, nil
}

// UnpackPrivateKey unpacks a standard FIPS 204 private key for Scheme s.
func (s Scheme) UnpackPrivateKey(skBytes []byte) ([32]byte, [32]byte, [64]byte, ring.IntVec, ring.IntVec, ring.IntVec, error) {
	if !s.valid() {
		return [32]byte{}, [32]byte{}, [64]byte{}, nil, nil, nil, fmt.Errorf("fips204: invalid scheme %q", s.Name)
	}
	if len(skBytes) != s.PrivateKeySize {
		return [32]byte{}, [32]byte{}, [64]byte{}, nil, nil, nil, fmt.Errorf("fips204: invalid %s private key length %d", s.Name, len(skBytes))
	}
	s1 := make(ring.IntVec, s.L)
	s2 := make(ring.IntVec, s.K)
	t0 := make(ring.IntVec, s.K)
	rho, key, tr, err := s.unpackPrivateKeyInto(skBytes, s1, s2, t0)
	if err != nil {
		return [32]byte{}, [32]byte{}, [64]byte{}, nil, nil, nil, err
	}
	return rho, key, tr, s1, s2, t0, nil
}

func (s Scheme) unpackPrivateKeyInto(skBytes []byte, s1, s2, t0 ring.IntVec) ([32]byte, [32]byte, [64]byte, error) {
	if !s.valid() {
		return [32]byte{}, [32]byte{}, [64]byte{}, fmt.Errorf("fips204: invalid scheme %q", s.Name)
	}
	if len(skBytes) != s.PrivateKeySize {
		return [32]byte{}, [32]byte{}, [64]byte{}, fmt.Errorf("fips204: invalid %s private key length %d", s.Name, len(skBytes))
	}
	if len(s1) != s.L || len(s2) != s.K || len(t0) != s.K {
		return [32]byte{}, [32]byte{}, [64]byte{}, fmt.Errorf("fips204: invalid target buffer dimensions for %s", s.Name)
	}

	var rho, key [32]byte
	var tr [64]byte
	copy(rho[:], skBytes[:32])
	copy(key[:], skBytes[32:64])
	copy(tr[:], skBytes[64:128])

	ok := false
	defer func() {
		if !ok {
			clear(key[:])
			ring.ZeroizeIntVec(s1)
			ring.ZeroizeIntVec(s2)
		}
	}()

	off := 128
	for i := 0; i < s.L; i++ {
		if err := s.unpackLeqEta(&s1[i], skBytes[off:off+s.PolyLeqEtaSize]); err != nil {
			return [32]byte{}, [32]byte{}, [64]byte{}, err
		}
		off += s.PolyLeqEtaSize
	}
	for i := 0; i < s.K; i++ {
		if err := s.unpackLeqEta(&s2[i], skBytes[off:off+s.PolyLeqEtaSize]); err != nil {
			return [32]byte{}, [32]byte{}, [64]byte{}, err
		}
		off += s.PolyLeqEtaSize
	}
	for i := 0; i < s.K; i++ {
		s.unpackT0(&t0[i], skBytes[off:off+s.PolyT0Size])
		off += s.PolyT0Size
	}
	ok = true
	return rho, key, tr, nil
}

func (s Scheme) packLeqEta(p ring.IntPoly, buf []byte) error {
	for u := 0; u < ring.N; u++ {
		if p[u] < -s.Eta || p[u] > s.Eta {
			return fmt.Errorf("fips204: secret coeff %d exceeds standard eta=%d", p[u], s.Eta)
		}
	}
	switch s.DoubleEtaBits {
	case 4:
		j := 0
		for i := 0; i < s.PolyLeqEtaSize; i++ {
			a := byte(s.Eta - p[j])
			b := byte(s.Eta - p[j+1])
			buf[i] = a | (b << 4)
			j += 2
		}
	case 3:
		j := 0
		for i := 0; i < s.PolyLeqEtaSize; i += 3 {
			c0 := byte(s.Eta - p[j])
			c1 := byte(s.Eta - p[j+1])
			c2 := byte(s.Eta - p[j+2])
			c3 := byte(s.Eta - p[j+3])
			c4 := byte(s.Eta - p[j+4])
			c5 := byte(s.Eta - p[j+5])
			c6 := byte(s.Eta - p[j+6])
			c7 := byte(s.Eta - p[j+7])
			buf[i] = c0 | (c1 << 3) | (c2 << 6)
			buf[i+1] = (c2 >> 2) | (c3 << 1) | (c4 << 4) | (c5 << 7)
			buf[i+2] = (c5 >> 1) | (c6 << 2) | (c7 << 5)
			j += 8
		}
	default:
		return fmt.Errorf("fips204: unsupported DoubleEtaBits=%d", s.DoubleEtaBits)
	}
	return nil
}

func (s Scheme) unpackLeqEta(p *ring.IntPoly, buf []byte) error {
	maxSym := 2 * s.Eta
	switch s.DoubleEtaBits {
	case 4:
		j := 0
		for i := 0; i < s.PolyLeqEtaSize; i++ {
			n0 := int32(buf[i] & 0x0f)
			n1 := int32(buf[i] >> 4)
			if n0 > maxSym || n1 > maxSym {
				return errors.New("fips204: packed secret coeff out of [0, 2*eta]")
			}
			p[j] = s.Eta - n0
			p[j+1] = s.Eta - n1
			j += 2
		}
	case 3:
		j := 0
		for i := 0; i < s.PolyLeqEtaSize; i += 3 {
			vals := [8]int32{
				int32(buf[i] & 0x07),
				int32((buf[i] >> 3) & 0x07),
				int32(((buf[i] >> 6) | (buf[i+1] << 2)) & 0x07),
				int32((buf[i+1] >> 1) & 0x07),
				int32((buf[i+1] >> 4) & 0x07),
				int32(((buf[i+1] >> 7) | (buf[i+2] << 1)) & 0x07),
				int32((buf[i+2] >> 2) & 0x07),
				int32((buf[i+2] >> 5) & 0x07),
			}
			for u, v := range vals {
				if v > maxSym {
					return errors.New("fips204: packed secret coeff out of [0, 2*eta]")
				}
				p[j+u] = s.Eta - v
			}
			j += 8
		}
	default:
		return fmt.Errorf("fips204: unsupported DoubleEtaBits=%d", s.DoubleEtaBits)
	}
	return nil
}

func (s Scheme) packT0(p ring.IntPoly, buf []byte) error {
	const halfD = 1 << (ring.D - 1) // 4096
	for u := 0; u < ring.N; u++ {
		if p[u] <= -halfD || p[u] > halfD {
			return fmt.Errorf("fips204: t0 coeff out of (-4096, 4096]: %d", p[u])
		}
	}
	j := 0
	for i := 0; i < s.PolyT0Size; i += 13 {
		var t [8]uint32
		for u := 0; u < 8; u++ {
			t[u] = uint32(halfD - p[j+u])
		}
		buf[i+0] = byte(t[0])
		buf[i+1] = byte(t[0]>>8) | byte(t[1]<<5)
		buf[i+2] = byte(t[1] >> 3)
		buf[i+3] = byte(t[1]>>11) | byte(t[2]<<2)
		buf[i+4] = byte(t[2]>>6) | byte(t[3]<<7)
		buf[i+5] = byte(t[3] >> 1)
		buf[i+6] = byte(t[3]>>9) | byte(t[4]<<4)
		buf[i+7] = byte(t[4] >> 4)
		buf[i+8] = byte(t[4]>>12) | byte(t[5]<<1)
		buf[i+9] = byte(t[5]>>7) | byte(t[6]<<6)
		buf[i+10] = byte(t[6] >> 2)
		buf[i+11] = byte(t[6]>>10) | byte(t[7]<<3)
		buf[i+12] = byte(t[7] >> 5)
		j += 8
	}
	return nil
}

func (s Scheme) unpackT0(p *ring.IntPoly, buf []byte) {
	const halfD = 1 << (ring.D - 1)
	j := 0
	for i := 0; i < s.PolyT0Size; i += 13 {
		t0 := uint32(buf[i]) | (uint32(buf[i+1]) << 8)
		t1 := (uint32(buf[i+1]) >> 5) | (uint32(buf[i+2]) << 3) | (uint32(buf[i+3]) << 11)
		t2 := (uint32(buf[i+3]) >> 2) | (uint32(buf[i+4]) << 6)
		t3 := (uint32(buf[i+4]) >> 7) | (uint32(buf[i+5]) << 1) | (uint32(buf[i+6]) << 9)
		t4 := (uint32(buf[i+6]) >> 4) | (uint32(buf[i+7]) << 4) | (uint32(buf[i+8]) << 12)
		t5 := (uint32(buf[i+8]) >> 1) | (uint32(buf[i+9]) << 7)
		t6 := (uint32(buf[i+9]) >> 6) | (uint32(buf[i+10]) << 2) | (uint32(buf[i+11]) << 10)
		t7 := (uint32(buf[i+11]) >> 3) | (uint32(buf[i+12]) << 5)

		ts := [8]uint32{t0, t1, t2, t3, t4, t5, t6, t7}
		for u := 0; u < 8; u++ {
			p[j+u] = halfD - int32(ts[u]&0x1fff)
		}
		j += 8
	}
}

// PackW1 packs w1 into s.W1PackedSize bytes (768 B: 6-bit coeffs for ML-DSA-44, 4-bit for ML-DSA-65).
func (s Scheme) PackW1(w1 ring.Vec) []byte {
	if !s.valid() || len(w1) != s.K {
		panic(fmt.Sprintf("fips204: PackW1 invalid scheme or length %d != %d", len(w1), s.K))
	}
	out := make([]byte, s.W1PackedSize)
	for i := 0; i < s.K; i++ {
		dst := out[i*s.PolyW1Size : (i+1)*s.PolyW1Size]
		switch s.W1Bits {
		case 4:
			j := 0
			for u := 0; u < s.PolyW1Size; u++ {
				dst[u] = byte(w1[i][j]&0x0f) | byte((w1[i][j+1]&0x0f)<<4)
				j += 2
			}
		case 6:
			j := 0
			for u := 0; u < s.PolyW1Size; u += 3 {
				dst[u] = byte(w1[i][j]) | byte(w1[i][j+1]<<6)
				dst[u+1] = byte(w1[i][j+1]>>2) | byte(w1[i][j+2]<<4)
				dst[u+2] = byte(w1[i][j+2]>>4) | byte(w1[i][j+3]<<2)
				j += 4
			}
		default:
			panic(fmt.Sprintf("fips204: unsupported W1Bits=%d", s.W1Bits))
		}
	}
	return out
}

// PackSig packs (cTilde, z1, h) into the canonical FIPS 204 signature (2420B ML-DSA-44 / 3309B ML-DSA-65).
func (s Scheme) PackSig(cTilde []byte, z1 ring.IntVec, h ring.Vec) ([]byte, error) {
	if !s.valid() {
		return nil, fmt.Errorf("fips204: invalid scheme %q", s.Name)
	}
	if len(cTilde) != s.CTildeSize || len(z1) != s.L || len(h) != s.K {
		return nil, fmt.Errorf("fips204: invalid PackSig input dimensions")
	}
	sig := make([]byte, s.SignatureSize)
	copy(sig[:s.CTildeSize], cTilde)
	off := s.CTildeSize
	for i := 0; i < s.L; i++ {
		if err := s.packLeGamma1(z1[i], sig[off:off+s.PolyLeGamma1Size]); err != nil {
			return nil, err
		}
		off += s.PolyLeGamma1Size
	}
	if err := s.packHint(h, sig[off:]); err != nil {
		return nil, err
	}
	return sig, nil
}

// UnpackSig strictly unpacks and validates signature size, ||z1||_inf < s.Gamma1 - s.Beta (FIPS 204 Algorithm 8),
// and canonical hint encoding per FIPS 204 strong unforgeability.
func (s Scheme) UnpackSig(sigBytes []byte) (cTilde []byte, z1 ring.IntVec, h ring.Vec, ok bool) {
	if !s.valid() || len(sigBytes) != s.SignatureSize {
		return nil, nil, nil, false
	}
	cTilde = append([]byte(nil), sigBytes[:s.CTildeSize]...)
	z1 = make(ring.IntVec, s.L)
	off := s.CTildeSize
	for i := 0; i < s.L; i++ {
		s.unpackLeGamma1(&z1[i], sigBytes[off:off+s.PolyLeGamma1Size])
		off += s.PolyLeGamma1Size
	}
	if ring.InfNormIntVec(z1) >= int64(s.Gamma1-s.Beta) {
		return nil, nil, nil, false
	}
	h = make(ring.Vec, s.K)
	if !s.unpackHint(h, sigBytes[off:]) {
		return nil, nil, nil, false
	}
	return cTilde, z1, h, true
}

func (s Scheme) packLeGamma1(p ring.IntPoly, buf []byte) error {
	switch s.Gamma1Bits {
	case 19:
		j := 0
		for i := 0; i < s.PolyLeGamma1Size; i += 5 {
			if p[j] <= -s.Gamma1 || p[j] > s.Gamma1 || p[j+1] <= -s.Gamma1 || p[j+1] > s.Gamma1 {
				return errors.New("fips204: z1 coeff out of (-Gamma1, Gamma1]")
			}
			p0 := uint32(s.Gamma1 - p[j])
			p1 := uint32(s.Gamma1 - p[j+1])
			buf[i+0] = byte(p0)
			buf[i+1] = byte(p0 >> 8)
			buf[i+2] = byte(p0>>16) | byte(p1<<4)
			buf[i+3] = byte(p1 >> 4)
			buf[i+4] = byte(p1 >> 12)
			j += 2
		}
	case 17:
		j := 0
		for i := 0; i < s.PolyLeGamma1Size; i += 9 {
			for u := 0; u < 4; u++ {
				if p[j+u] <= -s.Gamma1 || p[j+u] > s.Gamma1 {
					return errors.New("fips204: z1 coeff out of (-Gamma1, Gamma1]")
				}
			}
			p0 := uint32(s.Gamma1 - p[j])
			p1 := uint32(s.Gamma1 - p[j+1])
			p2 := uint32(s.Gamma1 - p[j+2])
			p3 := uint32(s.Gamma1 - p[j+3])

			buf[i+0] = byte(p0)
			buf[i+1] = byte(p0 >> 8)
			buf[i+2] = byte(p0>>16) | byte(p1<<2)
			buf[i+3] = byte(p1 >> 6)
			buf[i+4] = byte(p1>>14) | byte(p2<<4)
			buf[i+5] = byte(p2 >> 4)
			buf[i+6] = byte(p2>>12) | byte(p3<<6)
			buf[i+7] = byte(p3 >> 2)
			buf[i+8] = byte(p3 >> 10)
			j += 4
		}
	default:
		return fmt.Errorf("fips204: unsupported Gamma1Bits=%d", s.Gamma1Bits)
	}
	return nil
}

func (s Scheme) unpackLeGamma1(p *ring.IntPoly, buf []byte) {
	switch s.Gamma1Bits {
	case 19:
		j := 0
		for i := 0; i < s.PolyLeGamma1Size; i += 5 {
			p0 := uint32(buf[i]) | (uint32(buf[i+1]) << 8) | (uint32(buf[i+2]&0x0f) << 16)
			p1 := (uint32(buf[i+2]) >> 4) | (uint32(buf[i+3]) << 4) | (uint32(buf[i+4]) << 12)
			p[j] = s.Gamma1 - int32(p0)
			p[j+1] = s.Gamma1 - int32(p1)
			j += 2
		}
	case 17:
		j := 0
		for i := 0; i < s.PolyLeGamma1Size; i += 9 {
			p0 := uint32(buf[i]) | (uint32(buf[i+1]) << 8) | (uint32(buf[i+2]&0x03) << 16)
			p1 := (uint32(buf[i+2]) >> 2) | (uint32(buf[i+3]) << 6) | (uint32(buf[i+4]&0x0f) << 14)
			p2 := (uint32(buf[i+4]) >> 4) | (uint32(buf[i+5]) << 4) | (uint32(buf[i+6]&0x3f) << 12)
			p3 := (uint32(buf[i+6]) >> 6) | (uint32(buf[i+7]) << 2) | (uint32(buf[i+8]) << 10)

			p[j] = s.Gamma1 - int32(p0)
			p[j+1] = s.Gamma1 - int32(p1)
			p[j+2] = s.Gamma1 - int32(p2)
			p[j+3] = s.Gamma1 - int32(p3)
			j += 4
		}
	default:
		panic(fmt.Sprintf("fips204: unsupported Gamma1Bits=%d", s.Gamma1Bits))
	}
}

func (s Scheme) packHint(h ring.Vec, buf []byte) error {
	if len(buf) != s.Omega+s.K {
		return errors.New("fips204: invalid hint buffer size")
	}
	var count uint8
	for i := 0; i < s.K; i++ {
		for u := 0; u < ring.N; u++ {
			if h[i][u] == 1 {
				if int(count) >= s.Omega {
					return errors.New("fips204: hint weight exceeds omega")
				}
				buf[count] = uint8(u)
				count++
			} else if h[i][u] != 0 {
				return errors.New("fips204: hint entry must be 0 or 1")
			}
		}
		buf[s.Omega+i] = count
	}
	for j := int(count); j < s.Omega; j++ {
		buf[j] = 0
	}
	return nil
}

func (s Scheme) unpackHint(h ring.Vec, buf []byte) bool {
	if len(buf) != s.Omega+s.K || len(h) != s.K {
		return false
	}
	for i := range h {
		h[i] = ring.Poly{}
	}
	prev := uint8(0)
	for i := 0; i < s.K; i++ {
		sop := buf[s.Omega+i]
		if sop < prev || int(sop) > s.Omega {
			return false
		}
		for j := prev; j < sop; j++ {
			if j > prev && buf[j] <= buf[j-1] {
				return false
			}
			h[i][buf[j]] = 1
		}
		prev = sop
	}
	for j := int(prev); j < s.Omega; j++ {
		if buf[j] != 0 {
			return false
		}
	}
	return true
}

// PackModQ encodes a Vec of length s.K of canonical mod-Q residues into s.PackedModQSize big-endian bytes (§2.4).
func (s Scheme) PackModQ(v ring.Vec) []byte {
	if !s.valid() || len(v) != s.K {
		panic(fmt.Sprintf("fips204: PackModQ invalid scheme or length %d != %d", len(v), s.K))
	}
	out := make([]byte, s.PackedModQSize)
	off := 0
	for i := 0; i < s.K; i++ {
		for u := 0; u < ring.N; u++ {
			binary.BigEndian.PutUint32(out[off:off+4], v[i][u]%ring.Q)
			off += 4
		}
	}
	return out
}

// UnpackModQ decodes s.PackedModQSize canonical big-endian mod-Q bytes into a Vec of length s.K, rejecting values >= Q.
func (s Scheme) UnpackModQ(b []byte) (ring.Vec, error) {
	if !s.valid() {
		return nil, fmt.Errorf("fips204: invalid scheme %q", s.Name)
	}
	if len(b) != s.PackedModQSize {
		return nil, fmt.Errorf("fips204: invalid %s PackModQ length %d", s.Name, len(b))
	}
	v := make(ring.Vec, s.K)
	off := 0
	for i := 0; i < s.K; i++ {
		for u := 0; u < ring.N; u++ {
			coeff := binary.BigEndian.Uint32(b[off : off+4])
			if coeff >= ring.Q {
				return nil, fmt.Errorf("fips204: non-canonical coeff %d >= Q", coeff)
			}
			v[i][u] = coeff
			off += 4
		}
	}
	return v, nil
}
