package fips204

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

// ErrContextTooLong is returned by ComputeMu when len(ctx) > 255.
var ErrContextTooLong = errors.New("fips204: context length exceeds 255 bytes")

// ExpandA derives the k x l NTT-domain matrix A from 32-byte seed rho (FIPS 204 Algorithm 32).
func (s Scheme) ExpandA(rho [32]byte) ring.Mat {
	mat := make(ring.Mat, s.K)
	var iv [34]byte
	copy(iv[:32], rho[:])

	var buf [168]byte // SHAKE128 rate
	for i := 0; i < s.K; i++ {
		mat[i] = make([]ring.Poly, s.L)
		iv[33] = byte(i)
		for j := 0; j < s.L; j++ {
			iv[32] = byte(j)
			xof := sha3.NewSHAKE128()
			_, _ = xof.Write(iv[:])

			idx := 0
			for idx < ring.N {
				_, _ = xof.Read(buf[:])
				for off := 0; off < len(buf) && idx < ring.N; off += 3 {
					t := (uint32(buf[off]) | (uint32(buf[off+1]) << 8) | (uint32(buf[off+2]) << 16)) & 0x7fffff
					if t < ring.Q {
						mat[i][j][idx] = t
						idx++
					}
				}
			}
		}
	}
	return mat
}

// SampleInBall implements FIPS 204 Algorithm 29 parameterized by s.Tau and s.CTildeSize
// (32 bytes / tau=39 for ML-DSA-44; 48 bytes / tau=49 for ML-DSA-65).
func (s Scheme) SampleInBall(cTilde []byte) ring.IntPoly {
	if len(cTilde) != s.CTildeSize {
		panic(fmt.Sprintf("fips204: SampleInBall cTilde length %d != %d", len(cTilde), s.CTildeSize))
	}
	var c ring.IntPoly
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(cTilde)

	var hdr [8]byte
	_, _ = xof.Read(hdr[:])
	signs := binary.LittleEndian.Uint64(hdr[:])

	var b [1]byte
	for i := ring.N - s.Tau; i < ring.N; i++ {
		for {
			_, _ = xof.Read(b[:])
			j := int(b[0])
			if j <= i {
				c[i] = c[j]
				if signs&1 == 1 {
					c[j] = -1
				} else {
					c[j] = 1
				}
				signs >>= 1
				break
			}
		}
	}
	return c
}

// ComputeMu computes mu = SHAKE256(tr || 0x00 || uint8(len(ctx)) || ctx || msg, 64)
// per FIPS 204 Algorithm 2/3, returning ErrContextTooLong if len(ctx) > 255.
func ComputeMu(tr [64]byte, msg, ctx []byte) ([64]byte, error) {
	var mu [64]byte
	if len(ctx) > 255 {
		return mu, ErrContextTooLong
	}
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(tr[:])
	_, _ = xof.Write([]byte{0x00, uint8(len(ctx))})
	_, _ = xof.Write(ctx)
	_, _ = xof.Write(msg)
	_, _ = xof.Read(mu[:])
	return mu, nil
}
