package mldsa

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/ring"
)

// Public test keys only. Never record private masks or intermediate responses.
type signVectorV5 struct {
	Profile                                 Profile
	Format                                  uint8
	Sampler, SignParameterHash, SignSuiteID string
	PKHash, ContextSHA256, TranscriptSHA256 string
	Batches                                 uint32
	Signature                               string
}

func runVectorV5(t *testing.T, keys [3]*KeyShare) signVectorV5 {
	t.Helper()
	k := keys[0]
	var ss [3]*signSession
	for i, key := range keys {
		defer key.Zeroize()
		session, err := NewPureSignSession(key, [32]byte{5}, []byte("sign-v5"), []byte("vectors"), NewInMemoryGuard())
		if err != nil {
			t.Fatal(err)
		}
		defer session.Zeroize()
		ss[i] = session.(*signSession)
	}
	p := activeProtocol()
	ph, id := signHashesV5(ss[0].params, p.samplerTag)
	ctx := sha256.Sum256(ss[0].signCtx)
	h := sha256.New()
	for batch := uint32(0); batch < ss[0].params.MaxBatches; batch++ {
		var prev [3]RoundMessage
		for phase := byte(31); phase <= 33; phase++ {
			var msgs [3]RoundMessage
			for i, s := range ss {
				peers := [2]RoundMessage{prev[(i+1)%3], prev[(i+2)%3]}
				var err error
				switch phase {
				case 31:
					x := sha3.NewSHAKE256()
					x.Write([]byte("sign-v5-vector"))
					x.Write(appendUint32BE([]byte{byte(k.Profile), k.FormatVersion(), byte(i + 1)}, batch))
					msgs[i], err = s.startBatch(x)
				case 32:
					msgs[i], err = s.AdvanceRound2(peers)
				case 33:
					msgs[i], err = s.AdvanceRound3(peers)
					if err == nil {
						checkG02Opening(t, s, prev[i])
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				m := msgs[i]
				h.Write([]byte{byte(m.Phase), byte(m.From)})
				h.Write(m.SessionID[:])
				h.Write(appendUint32BE(nil, uint32(len(m.Payload))))
				h.Write(m.Payload)
			}
			prev = msgs
		}
		var result []byte
		for i, s := range ss {
			sig, retry, err := s.Finalize([2]RoundMessage{prev[(i+1)%3], prev[(i+2)%3]})
			if err != nil || retry != (len(sig) == 0) || s.CleanupErr() != nil {
				t.Fatalf("p%d KS%d batch %d: %v", k.Profile, k.FormatVersion(), batch, err)
			}
			if i == 0 {
				result = sig
			} else if !bytes.Equal(result, sig) {
				t.Fatal("party disagreement")
			}
		}
		if len(result) > 0 {
			return signVectorV5{k.Profile, k.FormatVersion(), p.samplerTag, hx(ph[:]), hx(id[:]), hx(k.PKHash[:]), hx(ctx[:]), hx(h.Sum(nil)), batch + 1, hx(result)}
		}
	}
	t.Fatal("no signature")
	return signVectorV5{}
}

// Check the simulator's byte inputs and reversed response equation against
// the actual Round 2 frame, including slots that Finalize will never select.
func checkG02Opening(t *testing.T, s *signSession, opening RoundMessage) {
	t.Helper()
	sc := s.params.scheme
	i := int(opening.From) - 1
	body := opening.Payload[33+4+64:] // v5 header, batch, echo
	for m, accepted := range s.myAccepted {
		width := 32 + sc.PackedModQSize
		entry := body[:width]
		body = body[width:]
		h := sha3.NewSHAKE256()
		h.Write([]byte("mldsa-tss/sign-r1/v5"))
		h.Write(s.signCtx)
		h.Write(appendUint32BE(nil, s.batch))
		h.Write(appendUint32BE(nil, uint32(m)))
		h.Write([]byte{1, byte(opening.From)})
		h.Write(entry)
		var digest [64]byte
		h.Read(digest[:])
		if digest != s.comW[m][i] {
			t.Fatalf("slot %d: salted commitment", m)
		}

		high := ring.NewVec(sc.K)
		for b := range high {
			for j := range high[b] {
				var total uint32
				for _, w := range s.peerW[m] {
					total = ring.AddModQ(total, w[b][j])
				}
				high[b][j], _ = sc.DecomposeFIPS(total)
			}
		}
		h.Reset()
		h.Write(s.mu[:])
		h.Write(sc.PackW1(high))
		seed := make([]byte, sc.CTildeSize)
		h.Read(seed)
		c := sc.SampleInBall(seed)
		if !bytes.Equal(seed, s.cTilde[m]) || c != s.cBall[m] {
			t.Fatalf("slot %d: challenge", m)
		}
		if !accepted {
			continue
		}
		cHat := ring.NTT(ring.IntPolyToPoly(c))
		ct := ring.NewVec(sc.K)
		for b, pub := range s.share.PartyPublicT[i] {
			ct[b] = ring.InvNTT(ring.PointwiseMul(cHat, ring.NTT(pub)))
		}
		az := computePublicT(s.matA, s.myZ1[m], s.myZ2[m])
		if !bytes.Equal(sc.PackModQ(ring.VecSubModQ(az, ct)), entry[32:]) {
			t.Fatalf("slot %d: reconstructed opening", m)
		}
	}
}

func TestG01SignV5Golden(t *testing.T) {
	var got []signVectorV5
	for _, p := range []Profile{MLDSA65Default, MLDSA65ExportCompat, MLDSA44} {
		got = append(got, runVectorV5(t, legacyShares(t, p, "root")), runVectorV5(t, g07Roots(p)))
	}
	const path = "testdata/sign_v5.json"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []signVectorV5
	if err = json.Unmarshal(raw, &want); err != nil || len(want) != len(got) {
		t.Fatal("invalid golden vectors", err)
	}
	for i, v := range got {
		if v != want[i] {
			t.Errorf("v5 vector mismatch p%d KS%d, batches=%d transcript=%s", v.Profile, v.Format, v.Batches, v.TranscriptSHA256)
		}
	}
}

// Mask refills use a large buffer. Stop on the first 32-byte salt.
type shortSalt struct{ *bytes.Reader }

func (r shortSalt) Read(b []byte) (int, error) {
	if len(b) == 32 {
		b[0] = 7
		return 1, io.EOF
	}
	return r.Reader.Read(b)
}

func TestG01BatchAbort(t *testing.T) {
	keys := g07Roots(MLDSA44)
	for _, k := range keys {
		defer k.Zeroize()
	}
	// A stream of zeros never passes the strip rank check. Setting the
	// first byte of each trial to one instead consumes 96 bytes per draw.
	const refill = 65536
	const maskBytes = ((2050*32*96 + refill - 1) / refill) * refill
	for _, tc := range []struct {
		size int
		want error
	}{{64 * 4096, ErrSamplerExhausted}, {maskBytes + 1, io.ErrUnexpectedEOF}} {
		buf := make([]byte, tc.size)
		if tc.size > maskBytes {
			for i := 0; i < maskBytes; i += 96 {
				buf[i] = 1
			}
		}
		g := newFaultGuard()
		ss, err := NewPureSignSession(keys[0], [32]byte{1}, nil, nil, g)
		if err != nil {
			t.Fatal(err)
		}
		s := ss.(*signSession)
		msg, err := s.startBatch(shortSalt{bytes.NewReader(buf)})
		if !errors.Is(err, tc.want) || msg.Payload != nil || !s.done || g.reserves != 0 || g.consumes != 0 || g.releases != 1 || s.leaseToken != 0 {
			t.Fatalf("StartBatch error %v, expected clean abort with %v", err, tc.want)
		}
		assertSignSecretsZeroed(t, s, captureSignSecretRefs(s))
		for i := range s.slots {
			if s.slots[i].salt != ([32]byte{}) {
				t.Fatal("retained salt")
			}
		}
	}
}
