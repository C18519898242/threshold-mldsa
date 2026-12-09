package mldsa

import (
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestGetParamsAndGoldenVectors(t *testing.T) {
	def, err := GetParams(MLDSA65Default)
	if err != nil {
		t.Fatalf("GetParams(MLDSA65Default) failed: %v", err)
	}
	wantDef := "572fe8b3ebc13752cd8c07329d3945d7dcc2187544088f5114b77407198a6b54"
	if got := hex.EncodeToString(def.ParameterHash[:]); got != wantDef {
		t.Fatalf("Default parameterHash = %s, want %s", got, wantDef)
	}
	wantDefSuite := "0c6d6c6473612d7473732f7634010c64726f70322d6636342d7631572fe8b3ebc13752cd8c07329d3945d7dcc2187544088f5114b77407198a6b54"
	if got := hex.EncodeToString(def.SuiteID[:]); got != wantDefSuite {
		t.Fatalf("Default SuiteID = %s, want %s", got, wantDefSuite)
	}

	exp, err := GetParams(MLDSA65ExportCompat)
	if err != nil {
		t.Fatalf("GetParams(MLDSA65ExportCompat) failed: %v", err)
	}
	wantExp := "021bbaeafdbcd2cbdf997353d71879ae1af10e78132456e4ed0ddb80a067be0e"
	if got := hex.EncodeToString(exp.ParameterHash[:]); got != wantExp {
		t.Fatalf("ExportCompat parameterHash = %s, want %s", got, wantExp)
	}
	wantExpSuite := "0c6d6c6473612d7473732f7634020c64726f70322d6636342d7631021bbaeafdbcd2cbdf997353d71879ae1af10e78132456e4ed0ddb80a067be0e"
	if got := hex.EncodeToString(exp.SuiteID[:]); got != wantExpSuite {
		t.Fatalf("ExportCompat SuiteID = %s, want %s", got, wantExpSuite)
	}

	m44, err := GetParams(MLDSA44)
	if err != nil {
		t.Fatalf("GetParams(MLDSA44) failed: %v", err)
	}
	wantM44 := "b335773f5fe5d6e72b8b56773d3808db5163c7d0470edda9aaf04dfae7fddf7f"
	if got := hex.EncodeToString(m44.ParameterHash[:]); got != wantM44 {
		t.Fatalf("MLDSA44 parameterHash = %s, want %s", got, wantM44)
	}
	wantM44Suite := "0c6d6c6473612d7473732f7634030c64726f70322d6636342d7631b335773f5fe5d6e72b8b56773d3808db5163c7d0470edda9aaf04dfae7fddf7f"
	if got := hex.EncodeToString(m44.SuiteID[:]); got != wantM44Suite {
		t.Fatalf("MLDSA44 SuiteID = %s, want %s", got, wantM44Suite)
	}

	for _, unsupported := range []Profile{MLDSA87, Profile(0), Profile(99)} {
		if _, err := GetParams(unsupported); !errors.Is(err, ErrUnsupportedParameterSet) {
			t.Fatalf("GetParams(%d) error = %v, want ErrUnsupportedParameterSet", unsupported, err)
		}
	}
}

func TestInMemoryGuardQuotaAndConsumption(t *testing.T) {
	g := NewInMemoryGuard()
	var kc, kc2 [32]byte
	kc[0] = 0x42
	kc2[0] = 0x43
	rootPath := []byte{0, 0, 0, 0}
	childPath := []byte{0, 0, 0, 1, 0, 0, 0, 7}

	var sid1, sid2, sid3 [32]byte
	sid1[0], sid2[0], sid3[0] = 1, 2, 3

	// Consume before reservation must fail.
	if err := g.ConsumeBatch(kc, rootPath, sid1, 0); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("ConsumeBatch before ReserveSession = %v, want ErrInvalidMessage", err)
	}

	// Reserve session 1 (maxQ = 2), idempotent across retry batches.
	if err := g.ReserveSession(kc, rootPath, sid1, 2); err != nil {
		t.Fatalf("ReserveSession(sid1) failed: %v", err)
	}
	if err := g.ReserveSession(kc, rootPath, sid1, 2); err != nil {
		t.Fatalf("ReserveSession(sid1) repeat failed: %v", err)
	}
	if err := g.ConsumeBatch(kc, rootPath, sid1, 0); err != nil {
		t.Fatalf("ConsumeBatch(sid1, 0) failed: %v", err)
	}
	// Re-consuming same batch must fail with ErrSlotAlreadyConsumed.
	if err := g.ConsumeBatch(kc, rootPath, sid1, 0); !errors.Is(err, ErrSlotAlreadyConsumed) {
		t.Fatalf("duplicate ConsumeBatch = %v, want ErrSlotAlreadyConsumed", err)
	}
	// Retry batch 1 under same reserved session succeeds without extra Q_sign charge.
	if err := g.ConsumeBatch(kc, rootPath, sid1, 1); err != nil {
		t.Fatalf("ConsumeBatch(sid1, 1) failed: %v", err)
	}

	// Second session exhausts maxQ = 2 for (kc, rootPath).
	if err := g.ReserveSession(kc, rootPath, sid2, 2); err != nil {
		t.Fatalf("ReserveSession(sid2) failed: %v", err)
	}
	if err := g.ReserveSession(kc, rootPath, sid3, 2); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("ReserveSession(sid3) = %v, want ErrQuotaExhausted", err)
	}

	// Independent quota for childPath and for distinct keyContext kc2.
	if err := g.ReserveSession(kc, childPath, sid3, 2); err != nil {
		t.Fatalf("ReserveSession(childPath, sid3) failed: %v", err)
	}
	if err := g.ReserveSession(kc2, rootPath, sid3, 2); err != nil {
		t.Fatalf("ReserveSession(kc2, rootPath, sid3) failed: %v", err)
	}

	// Cross-session maxQ = 1 on shared guard rejects the second sessionID and blocks reusing batch 0.
	gOne := NewInMemoryGuard()
	var sidA, sidB [32]byte
	sidA[0], sidB[0] = 10, 11
	if err := gOne.ReserveSession(kc, rootPath, sidA, 1); err != nil {
		t.Fatalf("gOne ReserveSession(sidA): %v", err)
	}
	if err := gOne.ConsumeBatch(kc, rootPath, sidA, 0); err != nil {
		t.Fatalf("gOne ConsumeBatch(sidA, 0): %v", err)
	}
	if err := gOne.ConsumeBatch(kc, rootPath, sidA, 0); !errors.Is(err, ErrSlotAlreadyConsumed) {
		t.Fatalf("gOne repeat ConsumeBatch(sidA, 0) = %v, want ErrSlotAlreadyConsumed", err)
	}
	if err := gOne.ReserveSession(kc, rootPath, sidB, 1); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("gOne ReserveSession(sidB, maxQ=1) = %v, want ErrQuotaExhausted", err)
	}
}

func TestInMemoryGuardConcurrentRaces(t *testing.T) {
	const workers = 32
	g := NewInMemoryGuard()
	var kc [32]byte
	kc[0] = 0x91
	path := []byte{0, 0, 0, 0}

	// 1. 32 goroutines racing to reserve maxQ = 1 with distinct session IDs: exactly 1 must succeed.
	var reserveWins, reserveExhausted atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var sid [32]byte
			sid[0] = byte(id + 1)
			<-start
			err := g.ReserveSession(kc, path, sid, 1)
			switch {
			case err == nil:
				reserveWins.Add(1)
			case errors.Is(err, ErrQuotaExhausted):
				reserveExhausted.Add(1)
			default:
				t.Errorf("unexpected ReserveSession error: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if reserveWins.Load() != 1 || reserveExhausted.Load() != workers-1 {
		t.Fatalf("concurrent ReserveSession wins=%d, exhausted=%d (want 1, %d)", reserveWins.Load(), reserveExhausted.Load(), workers-1)
	}

	// 2. 32 goroutines racing to consume the exact same (sessionID, batch=0): exactly 1 must succeed.
	var sidShared [32]byte
	sidShared[0] = 0xAA
	if err := g.ReserveSession(kc, []byte{0, 0, 0, 1, 0, 0, 0, 2}, sidShared, 10); err != nil {
		t.Fatalf("ReserveSession shared: %v", err)
	}
	var consumeWins, consumeDups atomic.Int32
	start2 := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start2
			err := g.ConsumeBatch(kc, []byte{0, 0, 0, 1, 0, 0, 0, 2}, sidShared, 0)
			switch {
			case err == nil:
				consumeWins.Add(1)
			case errors.Is(err, ErrSlotAlreadyConsumed):
				consumeDups.Add(1)
			default:
				t.Errorf("unexpected ConsumeBatch error: %v", err)
			}
		}()
	}
	close(start2)
	wg.Wait()
	if consumeWins.Load() != 1 || consumeDups.Load() != workers-1 {
		t.Fatalf("concurrent ConsumeBatch wins=%d, dups=%d (want 1, %d)", consumeWins.Load(), consumeDups.Load(), workers-1)
	}
}

func TestInMemoryGuardKeyLease(t *testing.T) {
	g := NewInMemoryGuard()
	var kc1, kc2 [32]byte
	kc1[0], kc2[0] = 0x11, 0x22
	rootPath := []byte{0, 0, 0, 0}
	childPath := []byte{0, 0, 0, 1, 0, 0, 0, 5}
	var sidA, sidB [32]byte
	sidA[0], sidB[0] = 1, 2

	if err := g.AcquireKeyLease(kc1, rootPath, sidA); err != nil {
		t.Fatalf("AcquireKeyLease(sidA): %v", err)
	}
	if err := g.AcquireKeyLease(kc1, rootPath, sidB); !errors.Is(err, ErrConcurrentSessionActive) {
		t.Fatalf("AcquireKeyLease(sidB) while active = %v, want ErrConcurrentSessionActive", err)
	}
	// Non-holder release must be ignored.
	g.ReleaseKeyLease(kc1, rootPath, sidB)
	if err := g.AcquireKeyLease(kc1, rootPath, sidB); !errors.Is(err, ErrConcurrentSessionActive) {
		t.Fatalf("non-holder ReleaseKeyLease improperly cleared lease: %v", err)
	}
	// Independent childPath and independent keyContext must NOT be blocked.
	if err := g.AcquireKeyLease(kc1, childPath, sidB); err != nil {
		t.Fatalf("childPath AcquireKeyLease blocked by rootPath: %v", err)
	}
	if err := g.AcquireKeyLease(kc2, rootPath, sidB); err != nil {
		t.Fatalf("distinct keyContext AcquireKeyLease blocked: %v", err)
	}
	// Holder release unblocks next session on (kc1, rootPath).
	g.ReleaseKeyLease(kc1, rootPath, sidA)
	if err := g.AcquireKeyLease(kc1, rootPath, sidB); err != nil {
		t.Fatalf("AcquireKeyLease(sidB) after release failed: %v", err)
	}
}
