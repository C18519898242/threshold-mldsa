package mldsa

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

// faultGuard models individual commit acknowledgements. A timeout after
// commit must leave the underlying ledger intact.
type faultGuard struct {
	*inMemoryGuard
	nowTime                              time.Time
	fault                                string
	checks, reserves, consumes, releases int
	loseAtCheck                          int
	successor                            uint64
}

func newFaultGuard() *faultGuard {
	g := &faultGuard{nowTime: time.Unix(100, 0)}
	g.inMemoryGuard = newInMemoryGuard(func() time.Time { return g.nowTime }, time.Minute)
	return g
}

var errAck = errors.New("guard acknowledgement lost")

func (g *faultGuard) AcquireKeyLease(kc [32]byte, path []byte, sid [32]byte) (uint64, error) {
	token, err := g.inMemoryGuard.AcquireKeyLease(kc, path, sid)
	if err == nil && g.fault == "acquire-ack" {
		return 0, errAck
	}
	return token, err
}

func (g *faultGuard) takeover(kc [32]byte, path []byte, sid [32]byte) {
	g.nowTime = g.nowTime.Add(g.ttl)
	var err error
	g.successor, err = g.AcquireKeyLease(kc, path, sid)
	if err != nil {
		panic(err)
	}
}

func (g *faultGuard) CheckKeyLease(kc [32]byte, path []byte, sid [32]byte, token uint64) error {
	g.checks++
	if g.checks == g.loseAtCheck {
		g.takeover(kc, path, sid)
	}
	return g.inMemoryGuard.CheckKeyLease(kc, path, sid, token)
}

func (g *faultGuard) ReserveSession(kc [32]byte, path []byte, sid [32]byte, token, maxQ uint64) error {
	g.reserves++
	if g.fault == "reserve" {
		return errAck
	}
	if err := g.inMemoryGuard.ReserveSession(kc, path, sid, token, maxQ); err != nil {
		return err
	}
	if g.fault == "reserve-ack" {
		return errAck
	}
	if g.fault == "takeover" {
		g.takeover(kc, path, sid)
	}
	return nil
}

func (g *faultGuard) ConsumeBatch(kc [32]byte, path []byte, sid [32]byte, token uint64, batch uint32) error {
	g.consumes++
	if g.fault == "consume" {
		return errAck
	}
	if err := g.inMemoryGuard.ConsumeBatch(kc, path, sid, token, batch); err != nil {
		return err
	}
	if g.fault == "consume-ack" {
		return errAck
	}
	return nil
}

func (g *faultGuard) ReleaseKeyLease(kc [32]byte, path []byte, sid [32]byte, token uint64) error {
	g.releases++
	if g.fault == "release" {
		return errAck
	}
	if err := g.inMemoryGuard.ReleaseKeyLease(kc, path, sid, token); err != nil {
		return err
	}
	if g.fault == "release-ack" {
		return errAck
	}
	return nil
}

func (g *faultGuard) ledger(t *testing.T, s *signSession, q, c int) {
	t.Helper()
	key := reservationKey{quotaKey{s.keyContext, string(s.pathBytes)}, s.sessionID}
	_, reserved := g.reserved[key]
	if reserved != (q == 1) || g.counts[key.quotaKey] != uint64(q) || len(g.reserved) != q || len(g.consumed) != c {
		t.Fatalf("ledger (%d,%d), want (%d,%d)", len(g.reserved), len(g.consumed), q, c)
	}
	if c == 1 {
		if _, ok := g.consumed[consumeKey{key, s.batch}]; !ok {
			t.Fatal("missing batch")
		}
	}
	if g.successor != 0 {
		requireGuardError(t, g.inMemoryGuard.CheckKeyLease(s.keyContext, s.pathBytes, s.sessionID, g.successor), nil)
	}
}

func checkClosed(t *testing.T, s *signSession, refs signSecretRefs) {
	t.Helper()
	if !s.done || s.leaseToken != 0 || s.opening.Payload != nil {
		t.Fatal("session still active or cached")
	}
	assertSignSecretsZeroed(t, s, refs)
}

func TestSigningGuard(t *testing.T) {
	for _, prof := range []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat} {
		f := getFuzzBundle().byProfile[prof]
		r1 := [2]RoundMessage{f.signR1[1], f.signR1[2]}
		r2 := [2]RoundMessage{f.signR2[1], f.signR2[2]}
		r3 := [2]RoundMessage{f.signR3[1], f.signR3[2]}
		t.Run(fmt.Sprint(prof), func(t *testing.T) {
			t.Run("G04-03-07", func(t *testing.T) {
				for _, kind := range []string{"length", "batch", "echo", "commitment", "encoding"} {
					g := newFaultGuard()
					s := cloneSigningFixture(f.signStepR1, g, f.signStepR1.batch)
					refs := captureSignSecretRefs(s)
					peers, reveals := r1, r2
					peers[0].Payload = bytes.Clone(peers[0].Payload)
					reveals[0].Payload = bytes.Clone(reveals[0].Payload)
					switch kind {
					case "length":
						peers[0].Payload = peers[0].Payload[:len(peers[0].Payload)-1]
					case "batch":
						peers[0].Payload[signHeaderSize+0] ^= 1
					case "echo":
						reveals[0].Payload[signHeaderSize+4] ^= 1
					case "commitment":
						reveals[0].Payload[signHeaderSize+68] ^= 1
					case "encoding":
						// Bind a non-canonical public coefficient into the peer's commitment.
						payload := reveals[0].Payload[signHeaderSize:]
						for i := 100; i < 104; i++ {
							payload[i] = 0xff
						}
						com := s.comWForSlot(s.batch, 0, peers[0].From, payload[68:100], payload[100:100+s.params.scheme.PackedModQSize])
						copy(peers[0].Payload[signHeaderSize+4:], com[:])
					}
					msg, err := s.AdvanceRound2(peers)
					count := 0
					if kind != "length" && kind != "batch" {
						requireGuardError(t, err, nil)
						count = 1
						if kind == "encoding" {
							copy(reveals[0].Payload[signHeaderSize+4:], s.echoComHash[:])
						}
						msg, err = s.AdvanceRound3(reveals)
					}
					if kind == "echo" {
						requireGuardError(t, err, ErrEquivocationDetected)
					} else {
						var abort *IdentifiableAbortError
						if !errors.As(err, &abort) || abort.Party != peers[0].From {
							t.Fatalf("%s: %v", kind, err)
						}
					}
					if msg.Payload != nil {
						t.Fatalf("%s: unexpected output", kind)
					}
					checkClosed(t, s, refs)
					g.ledger(t, s, count, count)
				}
			})
			t.Run("G04-02-03-08", func(t *testing.T) {
				g := newFaultGuard()
				s := cloneSigningFixture(f.signStepR1, g, f.signStepR1.batch)
				defer s.Zeroize()
				for i := range 3 {
					bad := r1
					switch i {
					case 0:
						bad[0].Phase++
					case 1:
						bad[0].SessionID[0]++
					case 2:
						bad[0].From = bad[1].From
					}
					m, err := s.AdvanceRound2(bad)
					requireGuardError(t, err, ErrInvalidMessage)
					if m.Payload != nil || g.reserves != 0 || s.done {
						t.Fatal("retryable input changed session")
					}
				}
				m, err := s.AdvanceRound2(r1)
				requireGuardError(t, err, nil)
				g.ledger(t, s, 1, 1)
				m.Payload[0] ^= 1
				_, err = s.AdvanceRound2(r1)
				requireGuardError(t, err, ErrSlotAlreadyConsumed)
				_, err = s.ReplayRound2(s.batch + 1)
				requireGuardError(t, err, ErrInvalidMessage)
				badRound := r2
				badRound[0].Phase = signRound1CommitW
				rejected, err := s.AdvanceRound3(badRound)
				requireGuardError(t, err, ErrInvalidMessage)
				if rejected.Payload != nil || s.done || s.step != batchR2Opened {
					t.Fatal("retryable envelope error lost the open batch")
				}
				// The original opening remains available until a successful advance.
				for range 2 {
					msg, err := s.ReplayRound2(s.batch)
					requireGuardError(t, err, nil)
					if !bytes.Equal(msg.Payload, f.signR2[0].Payload) || msg.SessionID != s.sessionID || msg.From != s.share.PartyID || msg.Phase != signRound2RevealW {
						t.Fatal("cached opening changed")
					}
					clear(msg.Payload)
				}
				_, err = s.AdvanceRound3(r2)
				requireGuardError(t, err, nil)
				_, err = s.ReplayRound2(s.batch)
				requireGuardError(t, err, ErrInvalidMessage)
				_, err = s.AdvanceRound3(r2)
				requireGuardError(t, err, ErrSlotAlreadyConsumed)
				sig, retry, err := s.Finalize(r3)
				if err != nil || retry || !bytes.Equal(sig, f.expectedSig) || g.reserves != 1 || g.consumes != 1 || g.releases != 1 || s.CleanupErr() != nil {
					t.Fatal("unexpected final result or accounting")
				}
			})
			for _, tc := range []struct {
				name        string
				q, c, calls int
			}{
				{"reserve", 0, 0, 0}, {"reserve-ack", 1, 0, 0}, {"consume", 1, 0, 1}, {"consume-ack", 1, 1, 1}, {"takeover", 1, 0, 1},
			} {
				t.Run("G04-04-05-06-G05-03/"+tc.name, func(t *testing.T) {
					g := newFaultGuard()
					s := cloneSigningFixture(f.signStepR1, g, f.signStepR1.batch)
					refs := captureSignSecretRefs(s)
					g.fault = tc.name
					m, err := s.AdvanceRound2(r1)
					want := errAck
					if tc.name == "takeover" {
						want = ErrLeaseLost
					}
					requireGuardError(t, err, want)
					if m.Payload != nil || g.consumes != tc.calls {
						t.Fatal("unexpected opening or write")
					}
					checkClosed(t, s, refs)
					g.ledger(t, s, tc.q, tc.c)
					if g.successor != 0 {
						requireGuardError(t, s.CleanupErr(), ErrLeaseLost)
						return
					}
					// A fresh instance using the same ledger must obey the original unique keys.
					g.fault = ""
					next := cloneSigningFixture(f.signStepR1, g, f.signStepR1.batch)
					defer next.Zeroize()
					m, err = next.AdvanceRound2(r1)
					if tc.c == 1 {
						requireGuardError(t, err, ErrSlotAlreadyConsumed)
						if m.Payload != nil {
							t.Fatal("duplicate opening")
						}
					} else {
						requireGuardError(t, err, nil)
					}
					g.ledger(t, next, 1, 1)
				})
			}
			for _, stage := range []string{"opening", "replay", "before-response", "after-response", "retry", "next-batch"} {
				t.Run("G04-10-G05-07/"+stage, func(t *testing.T) {
					g := newFaultGuard()
					tpl := f.signStepR2
					if stage == "opening" {
						tpl = f.signStepR1
					}
					if stage == "retry" || stage == "next-batch" {
						tpl = f.signStepR3
					}
					s := cloneSigningFixture(tpl, g, tpl.batch)
					refs := captureSignSecretRefs(s)
					var msg RoundMessage
					var err error
					switch stage {
					case "opening":
						g.loseAtCheck = 2
						msg, err = s.AdvanceRound2(r1)
					case "replay":
						g.loseAtCheck = 1
						msg, err = s.ReplayRound2(s.batch)
					case "before-response", "after-response":
						g.loseAtCheck = 2
						if stage == "after-response" {
							g.loseAtCheck = 3
						}
						msg, err = s.AdvanceRound3(r2)
					case "retry", "next-batch":
						bad := r3
						bad[0].Payload = append(appendUint32BE(bytes.Clone(s.frameHeader), s.batch), make([]byte, s.params.ParallelSlots)...)
						g.loseAtCheck = 1
						if stage == "next-batch" {
							g.loseAtCheck = 2
						}
						sig, retry, e := s.Finalize(bad)
						if sig != nil || retry != (stage == "next-batch") {
							t.Fatal("unexpected retry result")
						}
						err = e
						if retry {
							requireGuardError(t, err, nil)
							msg, err = s.StartBatch()
						}
					}
					requireGuardError(t, err, ErrLeaseLost)
					if msg.Payload != nil {
						t.Fatal("late output")
					}
					checkClosed(t, s, refs)
					g.ledger(t, tpl, 1, 1)
					requireGuardError(t, s.CleanupErr(), ErrLeaseReleaseFailed)
				})
			}
			for _, failure := range []string{"release", "release-ack", "expired", "self-verify"} {
				t.Run("G05-06/"+failure, func(t *testing.T) {
					g := newFaultGuard()
					s := cloneSigningFixture(f.signStepR3, g, f.signStepR3.batch)
					refs := captureSignSecretRefs(s)
					if s.CleanupErr() != nil {
						t.Fatal("premature cleanup diagnostic")
					}
					g.fault = failure
					cause := errAck
					if failure == "expired" {
						g.takeover(s.keyContext, s.pathBytes, s.sessionID)
						cause = ErrLeaseLost
					}
					if failure == "self-verify" {
						s.msg = []byte("different")
						g.fault = "release"
					}
					sig, retry, err := s.Finalize(r3)
					if retry {
						t.Fatal("unexpected retry")
					}
					if failure == "self-verify" {
						requireGuardError(t, err, ErrInternalSelfVerifyFailed)
						if sig != nil {
							t.Fatal("invalid signature")
						}
					} else if err != nil || !bytes.Equal(sig, f.expectedSig) || !s.selfVerify(sig) {
						t.Fatalf("lost signature: %v", err)
					}
					checkClosed(t, s, refs)
					diag := s.CleanupErr()
					requireGuardError(t, diag, ErrLeaseReleaseFailed)
					requireGuardError(t, diag, cause)
					s.Zeroize()
					s.Zeroize()
					if s.CleanupErr() != diag || g.releases != 1 {
						t.Fatal("cleanup repeated or changed")
					}
					g.ledger(t, s, 1, 1)
					if g.fault == "release" {
						_, err = g.AcquireKeyLease(s.keyContext, s.pathBytes, s.sessionID)
						requireGuardError(t, err, ErrConcurrentSessionActive)
						g.nowTime = g.nowTime.Add(g.ttl)
					}
					if g.successor == 0 {
						mustAcquire(t, g, s.keyContext, s.pathBytes, s.sessionID)
					}
				})
			}
			t.Run("G04-01-07-08-10-G05-06", func(t *testing.T) {
				for _, fail := range []string{"acquire-ack", "entropy", "restart"} {
					g := newFaultGuard()
					g.fault = fail
					start := func() *signSession {
						ss, err := NewPureSignSession(f.rootShares[0], f.signStepR1.sessionID, nil, nil, g)
						requireGuardError(t, err, nil)
						return ss.(*signSession)
					}
					s := start()
					if fail != "restart" {
						m, err := s.startBatch(bytes.NewReader(nil))
						if fail == "entropy" {
							requireGuardError(t, err, io.EOF)
						} else {
							requireGuardError(t, err, errAck)
							if g.releases != 0 {
								t.Fatal("guessed a token")
							}
						}
						if m.Payload != nil || !s.done {
							t.Fatal("bad start result")
						}
						g.ledger(t, s, 0, 0)
						continue
					}
					_, err := s.StartBatch()
					requireGuardError(t, err, nil)
					g.ledger(t, s, 0, 0)
					peers := r1
					for i := range peers {
						peers[i].Payload = bytes.Clone(peers[i].Payload)
						clear(peers[i].Payload[signHeaderSize : signHeaderSize+4])
					}
					_, err = s.AdvanceRound2(peers)
					requireGuardError(t, err, nil)
					salt, w := s.slots[0].salt, s.params.scheme.PackModQ(s.slots[0].w)
					s.Zeroize()
					g.ledger(t, s, 1, 1)
					next := start()
					_, err = next.StartBatch()
					requireGuardError(t, err, nil)
					if next.slots[0].salt == salt || bytes.Equal(w, next.params.scheme.PackModQ(next.slots[0].w)) {
						t.Fatal("restart reused entropy")
					}
					m, err := next.AdvanceRound2(peers)
					requireGuardError(t, err, ErrSlotAlreadyConsumed)
					if !next.done || m.Payload != nil {
						t.Fatal("restart reopened batch")
					}
					g.ledger(t, next, 1, 1)
				}
			})
		})
	}
}

func TestSigningGuardFullTTL(t *testing.T) {
	f := getFuzzBundle().byProfile[MLDSA44]
	for _, exhaust := range []bool{false, true} {
		t.Run(fmt.Sprintf("G04-09-G05-02/exhaust=%v", exhaust), func(t *testing.T) {
			g := newFaultGuard()
			const batches = 32
			g.ttl = batches*3*time.Second + time.Second
			deadline := g.nowTime.Add(g.ttl)
			var sessions [3]*signSession
			for i, share := range f.rootShares {
				var guard SessionGuard = NewInMemoryGuard()
				if i == 0 {
					guard = g
				}
				ss, err := NewPureSignSession(share, f.signStepR1.sessionID, f.signStepR1.msg, f.signStepR1.ctx, guard)
				requireGuardError(t, err, nil)
				sessions[i] = ss.(*signSession)
				defer ss.Zeroize()
			}
			s := sessions[0]
			key := quotaKey{s.keyContext, string(s.pathBytes)}
			if s.params.MaxBatches != batches {
				t.Fatal("unexpected MLDSA44 batch cap")
			}
			var prev [32]byte
			for b := uint32(0); b < batches; b++ {
				var r1, r2, r3 [3]RoundMessage
				for i, p := range sessions {
					if p.batch != b {
						t.Fatal("wrong batch")
					}
					// Swap streams to put the fixture's known successful draw last.
					// Batch numbers and commitments still follow the real state machine.
					stream := b
					switch b {
					case batches - 1:
						stream = f.signStepR3.batch
					case f.signStepR3.batch:
						stream = batches - 1
					}
					r1[i] = startTestStream(p, MLDSA44, stream)
				}
				if prev == s.slots[0].salt || !g.leases[key].expires.Equal(deadline) || s.leaseToken != 1 {
					t.Fatal("reused salt or changed lease")
				}
				prev = s.slots[0].salt
				g.nowTime = g.nowTime.Add(time.Second)
				for i, p := range sessions {
					m, err := p.AdvanceRound2([2]RoundMessage{r1[(i+1)%3], r1[(i+2)%3]})
					requireGuardError(t, err, nil)
					r2[i] = m
				}
				g.nowTime = g.nowTime.Add(time.Second)
				for i, p := range sessions {
					m, err := p.AdvanceRound3([2]RoundMessage{r2[(i+1)%3], r2[(i+2)%3]})
					requireGuardError(t, err, nil)
					r3[i] = m
				}
				g.nowTime = g.nowTime.Add(time.Second)
				g.ledger(t, s, 1, int(b)+1)
				if _, ok := g.consumed[consumeKey{reservationKey{key, s.sessionID}, b}]; !ok {
					t.Fatal("missing batch")
				}
				if b+1 < batches || exhaust {
					for i := range r3 {
						r3[i].Payload = append(appendUint32BE(bytes.Clone(s.frameHeader), b), make([]byte, s.params.ParallelSlots)...)
					}
				}
				var first []byte
				for i, p := range sessions {
					sig, retry, err := p.Finalize([2]RoundMessage{r3[(i+1)%3], r3[(i+2)%3]})
					if b+1 < batches {
						if err != nil || !retry || sig != nil {
							t.Fatalf("batch %d expected retry: %v", b, err)
						}
					} else if exhaust {
						requireGuardError(t, err, ErrMaxBatchesExhausted)
						if retry || sig != nil {
							t.Fatal("continued past cap")
						}
					} else {
						if err != nil || retry || !p.selfVerify(sig) {
							t.Fatalf("last batch: %v", err)
						}
						if i == 0 {
							first = sig
						} else if !bytes.Equal(first, sig) {
							t.Fatal("signature disagreement")
						}
					}
				}
			}
			if !s.done || s.CleanupErr() != nil || g.releases != 1 {
				t.Fatal("wrong final cleanup")
			}
		})
	}
}
func TestSigningGuardDerivedPath(t *testing.T) {
	for _, prof := range []Profile{MLDSA44, MLDSA65Default, MLDSA65ExportCompat} {
		root := getFuzzBundle().byProfile[prof].rootShares
		child := runFullDerive(t, root, []uint32{7}, [32]byte{7})
		guards := makeThreeGuards()
		for _, shares := range [][3]*KeyShare{root, child} {
			runFullSignPure(t, shares, guards, [32]byte{1}, []byte("ledger"), nil)
			runFullSignExternalMu(t, shares, guards, [32]byte{2}, make([]byte, 64))
			for i, guard := range guards {
				g := guard.(*inMemoryGuard)
				key := quotaKey{shares[i].KeyContext, string(shares[i].PathBytes)}
				if g.counts[key] != 2 || !g.leases[key].expires.IsZero() {
					t.Fatalf("profile %d: wrong path accounting", prof)
				}
			}
		}
	}
}
