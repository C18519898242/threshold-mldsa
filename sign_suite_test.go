package mldsa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/C18519898242/threshold-mldsa/internal/fips204"
)

func TestG07SuiteSeparation(t *testing.T) {
	for _, profile := range []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat} {
		p, err := GetParamsV2(profile)
		if err != nil {
			t.Fatal(err)
		}
		wantKey := map[Profile]string{
			MLDSA65Default:      "ba6f48dce3b6842cbff71be4700d336bac6b397e840fbc7a7f1c9456857f701c",
			MLDSA65ExportCompat: "2352efd9b6b4af8fadbb44d01a38bd3f8f67ac8b46b7a1d7982489fe231f5ba7",
			MLDSA44:             "fe27a3b6273f9b3ebb0af73d204abe1a35888834ad002bdc86d8467dd1f6a75f",
		}
		if p.KeySuiteID() != g07ID(wantKey[profile]) {
			t.Fatal("unregistered key suite")
		}
		unknown := activeProtocol()
		unknown.samplerTag += "-unknown"
		if _, _, err := unknown.bind(p); !errors.Is(err, ErrSuiteMismatch) {
			t.Fatal("unregistered signing suite")
		}
		tag := activeProtocol().samplerTag
		_, id := signHashesV5(p, tag)
		_, other := signHashesV5(p, tag+"-other")
		if id == other || p.key == keySuiteV2(p, p.screeningID()+"-other") {
			t.Fatal("ignored sampler or screening tag")
		}
		for _, field := range []string{"nu", "radius", "screen", "slots", "batches", "logq", "maxq", "verify", "version"} {
			q := p
			switch field {
			case "nu":
				q.Nu++
			case "radius":
				q.R++
			case "screen":
				q.key = keySuiteV2(p, "other")
			case "slots":
				q.ParallelSlots++
			case "batches":
				q.MaxBatches++
			case "logq":
				q.Log2QSign++
			case "maxq":
				q.MaxQSign++
			case "verify":
				q.ReceiverR++
			case "version":
				q.key.format = 3
			}
			if _, _, err := activeProtocol().bind(q); !errors.Is(err, ErrSuiteMismatch) {
				t.Fatalf("accepted %s", field)
			}
			_, changed := signHashesV5(q, tag)
			if (field == "nu" || field == "radius") && changed == id {
				t.Fatal("signing hash ignored change")
			}
			if field == "screen" && changed != id {
				t.Fatal("screen changed signing suite")
			}
			if (field == "nu") != (keySuiteV2(q, q.screeningID()) != p.key) {
				t.Fatal("wrong key hash dependency")
			}
		}
		k := g07Roots(profile)[0]
		g := NewInMemoryGuard().(*inMemoryGuard)
		if _, err := (protocol{}).newPureSignSession(k, [32]byte{}, nil, nil, g); !errors.Is(err, ErrSuiteMismatch) || len(g.leases) != 0 {
			t.Fatal("v4 silently accepted KS2")
		}
		prefix, h, err := activeProtocol().bind(p)
		want := append([]byte("mldsa-tss/sign-ctx/v5"), 2, 0, 0, 0, 32)
		want = append(want, k.key.id[:]...)
		want = append(want, id[:]...)
		if err != nil || !bytes.Equal(prefix, want) || !bytes.Equal(h, append([]byte{5}, id[:]...)) {
			t.Fatal("v5 prefix")
		}
		legacy, _ := GetParams(profile)
		lp, lh, err := activeProtocol().bind(legacy)
		want = append([]byte("mldsa-tss/sign-ctx/v5"), 1, 0, 0, 0, 59)
		want = append(want, legacy.SuiteID[:]...)
		want = append(want, id[:]...)
		if err != nil || !bytes.Equal(lh, h) || !bytes.Equal(lp, want) {
			t.Fatal("legacy key reference changed the signing suite")
		}
	}
}

func g07Sessions(t *testing.T, v protocol, shares [3]*KeyShare, sid [32]byte, guard SessionGuard, external bool) (sessions [3]SignSession) {
	t.Helper()
	for i, k := range shares {
		g := guard
		if i != 0 {
			g = NewInMemoryGuard()
		}
		var err error
		msg := []byte("G07-sign")
		if external {
			mu, e := fips204.ComputeMu(k.TR, msg, nil)
			if e != nil {
				t.Fatal(e)
			}
			sessions[i], err = v.newExternalMuSignSession(k, sid, mu[:], g)
		} else {
			sessions[i], err = v.newPureSignSession(k, sid, msg, nil, g)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sessions[i].Zeroize)
	}
	return
}

func g07Round(t *testing.T, sessions [3]SignSession, phase uint8, prev [3]RoundMessage) (out [3]RoundMessage) {
	t.Helper()
	for i, s := range sessions {
		peers := [2]RoundMessage{prev[(i+1)%3], prev[(i+2)%3]}
		var err error
		switch phase {
		case 31:
			out[i], err = s.StartBatch()
		case 32:
			out[i], err = s.AdvanceRound2(peers)
		case 33:
			out[i], err = s.AdvanceRound3(peers)
		}
		if err != nil {
			t.Fatal(err)
		}
		h := s.(*signSession).frameHeader
		if (len(h) != 0 && len(h) != 33) || !bytes.HasPrefix(out[i].Payload, h) || binary.BigEndian.Uint32(out[i].Payload[len(h):]) != 0 {
			t.Fatal("wrong wire header or batch offset")
		}
	}
	return
}

func TestG07FrameBoundary(t *testing.T) {
	keys := legacyShares(t, MLDSA44, "root")
	for _, phase := range []uint8{31, 32, 33} {
		for _, bad := range []string{"v4", "short", "version", "suite", "v5-to-v4"} {
			t.Run(fmt.Sprintf("%d/%s", phase, bad), func(t *testing.T) {
				g := NewInMemoryGuard().(*inMemoryGuard)
				receiver := activeProtocol()
				if bad == "v5-to-v4" {
					receiver = protocol{}
				}
				sessions := g07Sessions(t, receiver, keys, [32]byte{7}, g, false)
				var frames [3]RoundMessage
				for n := uint8(31); n <= phase; n++ {
					frames = g07Round(t, sessions, n, frames)
				}
				peers := [2]RoundMessage{frames[1], frames[2]}
				p := peers[1].Payload
				switch bad {
				case "v5-to-v4":
					senders := g07Sessions(t, activeProtocol(), keys, [32]byte{7}, NewInMemoryGuard(), false)
					var foreign [3]RoundMessage
					for n := uint8(31); n <= phase; n++ {
						foreign = g07Round(t, senders, n, foreign)
					}
					p = foreign[2].Payload
				case "v4":
					p = p[33:]
				case "short":
					p = p[:32]
				case "version":
					p[0] = 4
				case "suite":
					p[32] ^= 1
				}
				peers[1].Payload = p
				var err error
				var m RoundMessage
				var sig []byte
				var retry bool
				s := sessions[0].(*signSession)
				refs := captureSignSecretRefs(s)
				switch phase {
				case 31:
					m, err = s.AdvanceRound2(peers)
				case 32:
					m, err = s.AdvanceRound3(peers)
				case 33:
					sig, retry, err = s.Finalize(peers)
				}
				want := 1
				if phase == 31 {
					want = 0
				}
				var blame *IdentifiableAbortError
				if errors.As(err, &blame) || !errors.Is(err, ErrSuiteMismatch) || sig != nil || retry || m.Payload != nil || len(g.consumed) != want || len(g.reserved) != want {
					t.Fatalf("phase %d: %v, charges=%d", phase, err, len(g.consumed))
				}
				checkClosed(t, s, refs)
			})
		}
	}
	for _, swap := range []string{"mode", "context"} {
		t.Run(swap, func(t *testing.T) {
			sid := [32]byte{8}
			s := g07Sessions(t, activeProtocol(), keys, sid, NewInMemoryGuard(), false)
			other := keys
			if swap == "context" {
				other = g07Roots(MLDSA44)
			}
			s[1] = g07Sessions(t, activeProtocol(), other, sid, NewInMemoryGuard(), swap == "mode")[1]
			r1 := g07Round(t, s, 31, [3]RoundMessage{})
			r2 := g07Round(t, s, 32, r1)
			if m, err := s[0].AdvanceRound3([2]RoundMessage{r2[1], r2[2]}); !errors.Is(err, ErrEquivocationDetected) || m.Payload != nil {
				t.Fatalf("mixed %s: %v", swap, err)
			}
		})
	}
}

func TestG07QuotaContinuity(t *testing.T) {
	for _, p := range []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat} {
		ledger := NewInMemoryGuard().(*inMemoryGuard)
		guard := &maxQCappedGuard{SessionGuard: ledger, capQ: 2}
		for _, kind := range []string{"root", "child"} {
			t.Run(fmt.Sprintf("p%d/%s", p, kind), func(t *testing.T) {
				keys := legacyShares(t, p, kind)
				d := quotaKey{keys[0].KeyContext, string(keys[0].PathBytes)}
				for n, tc := range []struct {
					v    protocol
					sid  byte
					want error
					used uint64
				}{
					{protocol{}, 1, nil, 1}, {activeProtocol(), 1, ErrSlotAlreadyConsumed, 1}, {activeProtocol(), 2, nil, 2}, {activeProtocol(), 3, ErrQuotaExhausted, 2},
				} {
					sid := [32]byte{tc.sid}
					s := g07Sessions(t, tc.v, keys, sid, guard, false)
					var r1 [3]RoundMessage
					for i := range s {
						m, err := s[i].StartBatch()
						if err != nil {
							t.Fatal(err)
						}
						r1[i] = m
					}
					m, err := s[0].AdvanceRound2([2]RoundMessage{r1[1], r1[2]})
					if !errors.Is(err, tc.want) || (m.Payload != nil) != (tc.want == nil) {
						t.Fatalf("attempt %d: %v", n, err)
					}
					for _, session := range s {
						session.Zeroize()
					}
					if ledger.counts[d] != tc.used || ledger.leases[d].token != uint64(n+1) {
						t.Fatalf("attempt %d: count %d", n, ledger.counts[d])
					}
					for id := byte(1); id <= byte(tc.used); id++ {
						if _, ok := ledger.consumed[consumeKey{reservationKey{d, [32]byte{id}}, 0}]; !ok {
							t.Fatal("lost prior batch")
						}
					}
				}
			})
		}
		if len(ledger.counts) != 2 || len(ledger.reserved) != 4 || len(ledger.consumed) != 4 {
			t.Fatal("unexpected ledger keys")
		}
	}
}

func TestG07SignBothGenerations(t *testing.T) {
	for _, p := range []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat} {
		roots := g07Roots(p)
		child := runFullDerive(t, roots, []uint32{7, 42}, [32]byte{0xd1})
		for _, set := range [][3]*KeyShare{legacyShares(t, p, "root"), legacyShares(t, p, "child"), roots, child} {
			for _, external := range []bool{false, true} {
				t.Run(fmt.Sprintf("p%d/v%d/origin%d/external=%t", p, set[0].FormatVersion(), set[0].Origin(), external), func(t *testing.T) {
					s := g07Sessions(t, activeProtocol(), set, [32]byte{9}, NewInMemoryGuard(), external)
					sig := driveSignSessionsToCompletion(t, s)
					if !s[0].(*signSession).selfVerify(sig) {
						t.Fatal("verification failed")
					}
				})
			}
		}
	}
}
