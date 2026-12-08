package fips204

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

const (
	PublicKeySize    = 1952
	PrivateKeySize   = 4032
	SignatureSize    = 3309
	CTildeSize       = 48
	PolyT1Size       = 320
	PolyT0Size       = 416
	PolyLeqEtaSize   = 128
	PolyLeGamma1Size = 640
	PolyW1Size       = 128
	PackedModQSize   = ring.K * ring.N * 4 // 6144 bytes
)

// PackPublicKey packs (rho, t1) into the standard 1952-byte FIPS 204 ML-DSA-65 public key.
func PackPublicKey(rho [32]byte, t1 ring.VecK) (pk [PublicKeySize]byte, err error) {
	copy(pk[:32], rho[:])
	for i := 0; i < ring.K; i++ {
		if err = packT1(t1[i], pk[32+i*PolyT1Size:32+(i+1)*PolyT1Size]); err != nil {
			return pk, err
		}
	}
	return pk, nil
}

// UnpackPublicKey unpacks a 1952-byte FIPS 204 ML-DSA-65 public key into (rho, t1).
func UnpackPublicKey(pkBytes []byte) (rho [32]byte, t1 ring.VecK, err error) {
	if len(pkBytes) != PublicKeySize {
		return rho, t1, fmt.Errorf("fips204: invalid public key length %d", len(pkBytes))
	}
	copy(rho[:], pkBytes[:32])
	for i := 0; i < ring.K; i++ {
		unpackT1(&t1[i], pkBytes[32+i*PolyT1Size:32+(i+1)*PolyT1Size])
	}
	return rho, t1, nil
}

func packT1(p ring.Poly, buf []byte) error {
	for u := 0; u < ring.N; u++ {
		if p[u] >= 1024 {
			return fmt.Errorf("fips204: t1 coeff out of range [0,1024): %d", p[u])
		}
	}
	j := 0
	for i := 0; i < PolyT1Size; i += 5 {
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

func unpackT1(p *ring.Poly, buf []byte) {
	j := 0
	for i := 0; i < PolyT1Size; i += 5 {
		p[j] = (uint32(buf[i]) | (uint32(buf[i+1]) << 8)) & 0x3ff
		p[j+1] = (uint32(buf[i+1]>>2) | (uint32(buf[i+2]) << 6)) & 0x3ff
		p[j+2] = (uint32(buf[i+2]>>4) | (uint32(buf[i+3]) << 4)) & 0x3ff
		p[j+3] = (uint32(buf[i+3]>>6) | (uint32(buf[i+4]) << 2)) & 0x3ff
		j += 4
	}
}

// PackPrivateKey packs a standard 4032-byte FIPS 204 ML-DSA-65 private key.
// Returns an error if any coefficient of (s1, s2) exceeds standard Eta = 4.
func PackPrivateKey(rho, key [32]byte, tr [64]byte, s1 ring.IntVecL, s2, t0 ring.IntVecK) (sk [PrivateKeySize]byte, err error) {
	copy(sk[:32], rho[:])
	copy(sk[32:64], key[:])
	copy(sk[64:128], tr[:])

	off := 128
	for i := 0; i < ring.L; i++ {
		if err = packLeqEta(s1[i], sk[off:off+PolyLeqEtaSize]); err != nil {
			return sk, err
		}
		off += PolyLeqEtaSize
	}
	for i := 0; i < ring.K; i++ {
		if err = packLeqEta(s2[i], sk[off:off+PolyLeqEtaSize]); err != nil {
			return sk, err
		}
		off += PolyLeqEtaSize
	}
	for i := 0; i < ring.K; i++ {
		if err = packT0(t0[i], sk[off:off+PolyT0Size]); err != nil {
			return sk, err
		}
		off += PolyT0Size
	}
	return sk, nil
}

// UnpackPrivateKey unpacks a 4032-byte FIPS 204 ML-DSA-65 private key.
func UnpackPrivateKey(skBytes []byte) (rho, key [32]byte, tr [64]byte, s1 ring.IntVecL, s2, t0 ring.IntVecK, err error) {
	if len(skBytes) != PrivateKeySize {
		return rho, key, tr, s1, s2, t0, fmt.Errorf("fips204: invalid private key length %d", len(skBytes))
	}
	copy(rho[:], skBytes[:32])
	copy(key[:], skBytes[32:64])
	copy(tr[:], skBytes[64:128])

	off := 128
	for i := 0; i < ring.L; i++ {
		if err = unpackLeqEta(&s1[i], skBytes[off:off+PolyLeqEtaSize]); err != nil {
			return rho, key, tr, s1, s2, t0, err
		}
		off += PolyLeqEtaSize
	}
	for i := 0; i < ring.K; i++ {
		if err = unpackLeqEta(&s2[i], skBytes[off:off+PolyLeqEtaSize]); err != nil {
			return rho, key, tr, s1, s2, t0, err
		}
		off += PolyLeqEtaSize
	}
	for i := 0; i < ring.K; i++ {
		unpackT0(&t0[i], skBytes[off:off+PolyT0Size])
		off += PolyT0Size
	}
	return rho, key, tr, s1, s2, t0, nil
}

func packLeqEta(p ring.IntPoly, buf []byte) error {
	for u := 0; u < ring.N; u++ {
		if p[u] < -ring.Eta || p[u] > ring.Eta {
			return fmt.Errorf("fips204: secret coeff %d exceeds standard eta=%d", p[u], ring.Eta)
		}
	}
	j := 0
	for i := 0; i < PolyLeqEtaSize; i++ {
		a := byte(ring.Eta - p[j])
		b := byte(ring.Eta - p[j+1])
		buf[i] = a | (b << 4)
		j += 2
	}
	return nil
}

func unpackLeqEta(p *ring.IntPoly, buf []byte) error {
	j := 0
	for i := 0; i < PolyLeqEtaSize; i++ {
		n0 := int32(buf[i] & 0x0f)
		n1 := int32(buf[i] >> 4)
		if n0 > 2*ring.Eta || n1 > 2*ring.Eta {
			return errors.New("fips204: packed secret coeff out of [0, 2*eta]")
		}
		p[j] = ring.Eta - n0
		p[j+1] = ring.Eta - n1
		j += 2
	}
	return nil
}

func packT0(p ring.IntPoly, buf []byte) error {
	const halfD = 1 << (ring.D - 1) // 4096
	for u := 0; u < ring.N; u++ {
		if p[u] <= -halfD || p[u] > halfD {
			return fmt.Errorf("fips204: t0 coeff out of (-4096, 4096]: %d", p[u])
		}
	}
	j := 0
	for i := 0; i < PolyT0Size; i += 13 {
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

func unpackT0(p *ring.IntPoly, buf []byte) {
	const halfD = 1 << (ring.D - 1)
	j := 0
	for i := 0; i < PolyT0Size; i += 13 {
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

// PackW1 packs w1 into 768 bytes (128 bytes per polynomial, 4-bit coeffs in [0, 15]).
func PackW1(w1 ring.VecK) (out [ring.K * PolyW1Size]byte) {
	for i := 0; i < ring.K; i++ {
		dst := out[i*PolyW1Size : (i+1)*PolyW1Size]
		j := 0
		for u := 0; u < PolyW1Size; u++ {
			dst[u] = byte(w1[i][j]&0x0f) | byte((w1[i][j+1]&0x0f)<<4)
			j += 2
		}
	}
	return out
}

// PackSig packs (cTilde, z1, h) into the canonical 3309-byte FIPS 204 ML-DSA-65 signature.
func PackSig(cTilde [CTildeSize]byte, z1 ring.IntVecL, h ring.VecK) (sig [SignatureSize]byte, err error) {
	copy(sig[:CTildeSize], cTilde[:])
	off := CTildeSize
	for i := 0; i < ring.L; i++ {
		if err = packLeGamma1(z1[i], sig[off:off+PolyLeGamma1Size]); err != nil {
			return sig, err
		}
		off += PolyLeGamma1Size
	}
	if err = packHint(h, sig[off:]); err != nil {
		return sig, err
	}
	return sig, nil
}

// UnpackSig strictly unpacks and validates signature size, z1 < Gamma1 - Beta (wait: Unpack checks < Gamma1 - Beta? Wait: FIPS 204 Verify checks ||z||_inf < Gamma1 - Beta!),
// and canonical hint encoding per FIPS 204 strong unforgeability.
func UnpackSig(sigBytes []byte) (cTilde [CTildeSize]byte, z1 ring.IntVecL, h ring.VecK, ok bool) {
	if len(sigBytes) != SignatureSize {
		return cTilde, z1, h, false
	}
	copy(cTilde[:], sigBytes[:CTildeSize])
	off := CTildeSize
	for i := 0; i < ring.L; i++ {
		unpackLeGamma1(&z1[i], sigBytes[off:off+PolyLeGamma1Size])
		off += PolyLeGamma1Size
	}
	if ring.InfNormIntVecL(z1) >= ring.Gamma1-ring.Beta {
		return cTilde, z1, h, false
	}
	if !unpackHint(&h, sigBytes[off:]) {
		return cTilde, z1, h, false
	}
	return cTilde, z1, h, true
}

func packLeGamma1(p ring.IntPoly, buf []byte) error {
	j := 0
	for i := 0; i < PolyLeGamma1Size; i += 5 {
		if p[j] <= -ring.Gamma1 || p[j] > ring.Gamma1 || p[j+1] <= -ring.Gamma1 || p[j+1] > ring.Gamma1 {
			return errors.New("fips204: z1 coeff out of (-Gamma1, Gamma1]")
		}
		p0 := uint32(ring.Gamma1 - p[j])
		p1 := uint32(ring.Gamma1 - p[j+1])
		buf[i+0] = byte(p0)
		buf[i+1] = byte(p0 >> 8)
		buf[i+2] = byte(p0>>16) | byte(p1<<4)
		buf[i+3] = byte(p1 >> 4)
		buf[i+4] = byte(p1 >> 12)
		j += 2
	}
	return nil
}

func unpackLeGamma1(p *ring.IntPoly, buf []byte) {
	j := 0
	for i := 0; i < PolyLeGamma1Size; i += 5 {
		p0 := uint32(buf[i]) | (uint32(buf[i+1]) << 8) | (uint32(buf[i+2]&0x0f) << 16)
		p1 := (uint32(buf[i+2]) >> 4) | (uint32(buf[i+3]) << 4) | (uint32(buf[i+4]) << 12)
		p[j] = ring.Gamma1 - int32(p0)
		p[j+1] = ring.Gamma1 - int32(p1)
		j += 2
	}
}

func packHint(h ring.VecK, buf []byte) error {
	if len(buf) != ring.Omega+ring.K {
		return errors.New("fips204: invalid hint buffer size")
	}
	var count uint8
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			if h[i][u] == 1 {
				if int(count) >= ring.Omega {
					return errors.New("fips204: hint weight exceeds omega")
				}
				buf[count] = uint8(u)
				count++
			} else if h[i][u] != 0 {
				return errors.New("fips204: hint entry must be 0 or 1")
			}
		}
		buf[ring.Omega+i] = count
	}
	for j := int(count); j < ring.Omega; j++ {
		buf[j] = 0
	}
	return nil
}

func unpackHint(h *ring.VecK, buf []byte) bool {
	if len(buf) != ring.Omega+ring.K {
		return false
	}
	*h = ring.VecK{}
	prev := uint8(0)
	for i := 0; i < ring.K; i++ {
		sop := buf[ring.Omega+i]
		if sop < prev || int(sop) > ring.Omega {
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
	for j := int(prev); j < ring.Omega; j++ {
		if buf[j] != 0 {
			return false
		}
	}
	return true
}

// PackModQ encodes a VecK of canonical mod-Q residues into 6144 big-endian bytes (§2.4).
func PackModQ(v ring.VecK) []byte {
	out := make([]byte, PackedModQSize)
	off := 0
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			binary.BigEndian.PutUint32(out[off:off+4], v[i][u]%ring.Q)
			off += 4
		}
	}
	return out
}

// UnpackModQ decodes 6144 canonical big-endian mod-Q bytes into a VecK, rejecting values >= Q.
func UnpackModQ(b []byte) (v ring.VecK, err error) {
	if len(b) != PackedModQSize {
		return v, fmt.Errorf("fips204: invalid PackModQ length %d", len(b))
	}
	off := 0
	for i := 0; i < ring.K; i++ {
		for u := 0; u < ring.N; u++ {
			coeff := binary.BigEndian.Uint32(b[off : off+4])
			if coeff >= ring.Q {
				return v, fmt.Errorf("fips204: non-canonical coeff %d >= Q", coeff)
			}
			v[i][u] = coeff
			off += 4
		}
	}
	return v, nil
}
