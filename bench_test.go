package mldsa

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func benchSeeds() [3][]byte {
	return [3][]byte{
		bytes.Repeat([]byte{0x11}, 32),
		bytes.Repeat([]byte{0x22}, 32),
		bytes.Repeat([]byte{0x33}, 32),
	}
}

func runDKGForBench(b *testing.B, profile Profile, walletID []byte, sid [32]byte, seeds [3][]byte) ([3]*KeyShare, int64) {
	b.Helper()
	var sess [3]DKGSession
	for p := 0; p < 3; p++ {
		s, err := NewDKGSession(profile, walletID, sid, PartyID(p+1), seeds[p])
		if err != nil {
			b.Fatalf("NewDKGSession(p=%d): %v", p+1, err)
		}
		sess[p] = s
	}

	var wireBytes int64
	var p1 [3]RoundMessage
	for p := 0; p < 3; p++ {
		m, err := sess[p].Phase1CommitSeeds()
		if err != nil {
			b.Fatalf("Phase1(p=%d): %v", p+1, err)
		}
		wireBytes += int64(len(m.Payload))
		p1[p] = m
	}
	var p2 [3]RoundMessage
	for p := 0; p < 3; p++ {
		m, err := sess[p].Phase2RevealSeeds([2]RoundMessage{p1[(p+1)%3], p1[(p+2)%3]})
		if err != nil {
			b.Fatalf("Phase2(p=%d): %v", p+1, err)
		}
		wireBytes += int64(len(m.Payload))
		p2[p] = m
	}
	var p3 [3]RoundMessage
	for p := 0; p < 3; p++ {
		m, err := sess[p].Phase3CommitT([2]RoundMessage{p2[(p+1)%3], p2[(p+2)%3]})
		if err != nil {
			b.Fatalf("Phase3(p=%d): %v", p+1, err)
		}
		wireBytes += int64(len(m.Payload))
		p3[p] = m
	}
	var p4 [3]RoundMessage
	for p := 0; p < 3; p++ {
		m, err := sess[p].Phase4RevealT([2]RoundMessage{p3[(p+1)%3], p3[(p+2)%3]})
		if err != nil {
			b.Fatalf("Phase4(p=%d): %v", p+1, err)
		}
		wireBytes += int64(len(m.Payload))
		p4[p] = m
	}
	var shares [3]*KeyShare
	for p := 0; p < 3; p++ {
		sh, err := sess[p].Finalize([2]RoundMessage{p4[(p+1)%3], p4[(p+2)%3]})
		if err != nil {
			b.Fatalf("Finalize(p=%d): %v", p+1, err)
		}
		shares[p] = sh
		sess[p].Zeroize()
	}
	return shares, wireBytes
}

func benchDKG(b *testing.B, profile Profile) {
	walletID := []byte("bench-dkg-wallet")
	seeds := benchSeeds()
	var totalWireBytes int64

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var sid [32]byte
		sid[0] = 0xD0
		binary.BigEndian.PutUint64(sid[24:], uint64(i))
		shares, wb := runDKGForBench(b, profile, walletID, sid, seeds)
		totalWireBytes += wb
		for p := 0; p < 3; p++ {
			shares[p].Zeroize()
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(totalWireBytes)/float64(b.N), "wire_bytes/op")
}

func BenchmarkDKG_Default(b *testing.B) {
	benchDKG(b, MLDSA65Default)
}

func BenchmarkDKG_ExportCompat(b *testing.B) {
	benchDKG(b, MLDSA65ExportCompat)
}

func BenchmarkDKG_MLDSA44(b *testing.B) {
	benchDKG(b, MLDSA44)
}

func benchDerive(b *testing.B, profile Profile) {
	walletID := []byte("bench-derive-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0xD1
	roots, _ := runDKGForBench(b, profile, walletID, dkgSID, benchSeeds())
	defer func() {
		for p := 0; p < 3; p++ {
			roots[p].Zeroize()
		}
	}()

	var totalWireBytes int64
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var sid [32]byte
		sid[0] = 0xD2
		binary.BigEndian.PutUint64(sid[24:], uint64(i))
		path := []uint32{44, 60, uint32(i)}

		var ds [3]DeriveSession
		for p := 0; p < 3; p++ {
			s, err := NewDeriveSession(roots[p], path, sid)
			if err != nil {
				b.Fatalf("NewDeriveSession(p=%d): %v", p+1, err)
			}
			ds[p] = s
		}
		var p1 [3]RoundMessage
		for p := 0; p < 3; p++ {
			m, err := ds[p].Phase1CommitT()
			if err != nil {
				b.Fatalf("derive Phase1(p=%d): %v", p+1, err)
			}
			totalWireBytes += int64(len(m.Payload))
			p1[p] = m
		}
		var p2 [3]RoundMessage
		for p := 0; p < 3; p++ {
			m, err := ds[p].Phase2RevealT([2]RoundMessage{p1[(p+1)%3], p1[(p+2)%3]})
			if err != nil {
				b.Fatalf("derive Phase2(p=%d): %v", p+1, err)
			}
			totalWireBytes += int64(len(m.Payload))
			p2[p] = m
		}
		for p := 0; p < 3; p++ {
			ch, err := ds[p].Finalize([2]RoundMessage{p2[(p+1)%3], p2[(p+2)%3]})
			if err != nil {
				b.Fatalf("derive Finalize(p=%d): %v", p+1, err)
			}
			ch.Zeroize()
			ds[p].Zeroize()
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(totalWireBytes)/float64(b.N), "wire_bytes/op")
}

func BenchmarkDerive_Default(b *testing.B) {
	benchDerive(b, MLDSA65Default)
}

func BenchmarkDerive_MLDSA44(b *testing.B) {
	benchDerive(b, MLDSA44)
}

func benchSignPure(b *testing.B, profile Profile) {
	walletID := []byte("bench-sign-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0xE0
	shares, _ := runDKGForBench(b, profile, walletID, dkgSID, benchSeeds())
	defer func() {
		for p := 0; p < 3; p++ {
			shares[p].Zeroize()
		}
	}()

	guards := [3]SessionGuard{NewInMemoryGuard(), NewInMemoryGuard(), NewInMemoryGuard()}
	msg := []byte("benchmark threshold ML-DSA-65 pure signing payload")
	ctx := []byte("bench-ctx")

	var totalBatches int64
	var totalWireBytes int64

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var sid [32]byte
		sid[0] = 0xE1
		binary.BigEndian.PutUint64(sid[24:], uint64(i))

		var sess [3]SignSession
		for p := 0; p < 3; p++ {
			s, err := NewPureSignSession(shares[p], sid, msg, ctx, guards[p])
			if err != nil {
				b.Fatalf("NewPureSignSession(p=%d): %v", p+1, err)
			}
			sess[p] = s
		}

		for {
			totalBatches++
			var r1 [3]RoundMessage
			for p := 0; p < 3; p++ {
				m, err := sess[p].StartBatch()
				if err != nil {
					b.Fatalf("StartBatch(p=%d): %v", p+1, err)
				}
				totalWireBytes += int64(len(m.Payload))
				r1[p] = m
			}
			var r2 [3]RoundMessage
			for p := 0; p < 3; p++ {
				m, err := sess[p].AdvanceRound2([2]RoundMessage{r1[(p+1)%3], r1[(p+2)%3]})
				if err != nil {
					b.Fatalf("AdvanceRound2(p=%d): %v", p+1, err)
				}
				totalWireBytes += int64(len(m.Payload))
				r2[p] = m
			}
			var r3 [3]RoundMessage
			for p := 0; p < 3; p++ {
				m, err := sess[p].AdvanceRound3([2]RoundMessage{r2[(p+1)%3], r2[(p+2)%3]})
				if err != nil {
					b.Fatalf("AdvanceRound3(p=%d): %v", p+1, err)
				}
				totalWireBytes += int64(len(m.Payload))
				r3[p] = m
			}

			var retries [3]bool
			for p := 0; p < 3; p++ {
				_, retry, err := sess[p].Finalize([2]RoundMessage{r3[(p+1)%3], r3[(p+2)%3]})
				if err != nil {
					b.Fatalf("Finalize(p=%d): %v", p+1, err)
				}
				retries[p] = retry
			}
			if !retries[0] {
				break
			}
		}

		for p := 0; p < 3; p++ {
			sess[p].Zeroize()
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(totalBatches)/float64(b.N), "batches/op")
	b.ReportMetric(float64(totalWireBytes)/float64(b.N), "wire_bytes/op")
}

func BenchmarkSignPure_Default(b *testing.B) {
	benchSignPure(b, MLDSA65Default)
}

func BenchmarkSignPure_ExportCompat(b *testing.B) {
	benchSignPure(b, MLDSA65ExportCompat)
}

func BenchmarkSignPure_MLDSA44(b *testing.B) {
	benchSignPure(b, MLDSA44)
}

func benchKeyShareMarshalUnmarshal(b *testing.B, profile Profile) {
	walletID := []byte("bench-persist-wallet")
	var dkgSID [32]byte
	dkgSID[0] = 0xF0
	shares, _ := runDKGForBench(b, profile, walletID, dkgSID, benchSeeds())
	defer func() {
		for p := 0; p < 3; p++ {
			shares[p].Zeroize()
		}
	}()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := shares[0].MarshalBinary()
		if err != nil {
			b.Fatalf("MarshalBinary: %v", err)
		}
		ks, err := UnmarshalKeyShare(raw)
		if err != nil {
			b.Fatalf("UnmarshalKeyShare: %v", err)
		}
		ks.Zeroize()
	}
}

func BenchmarkKeyShareMarshalUnmarshal(b *testing.B) {
	benchKeyShareMarshalUnmarshal(b, MLDSA65Default)
}

func BenchmarkKeyShareMarshalUnmarshal_MLDSA44(b *testing.B) {
	benchKeyShareMarshalUnmarshal(b, MLDSA44)
}
