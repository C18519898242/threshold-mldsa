package mldsa

import (
	"encoding/hex"
	"errors"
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
	if len(def.SuiteID) != 59 {
		t.Fatalf("len(Default.SuiteID) = %d, want 59", len(def.SuiteID))
	}

	exp, err := GetParams(MLDSA65ExportCompat)
	if err != nil {
		t.Fatalf("GetParams(MLDSA65ExportCompat) failed: %v", err)
	}
	wantExp := "021bbaeafdbcd2cbdf997353d71879ae1af10e78132456e4ed0ddb80a067be0e"
	if got := hex.EncodeToString(exp.ParameterHash[:]); got != wantExp {
		t.Fatalf("ExportCompat parameterHash = %s, want %s", got, wantExp)
	}
	if len(exp.SuiteID) != 59 {
		t.Fatalf("len(ExportCompat.SuiteID) = %d, want 59", len(exp.SuiteID))
	}

	for _, unsupported := range []Profile{MLDSA44, MLDSA87, Profile(0), Profile(99)} {
		if _, err := GetParams(unsupported); !errors.Is(err, ErrUnsupportedParameterSet) {
			t.Fatalf("GetParams(%d) error = %v, want ErrUnsupportedParameterSet", unsupported, err)
		}
	}
}

func TestInMemoryGuardQuotaAndConsumption(t *testing.T) {
	g := NewInMemoryGuard()
	var kc [32]byte
	kc[0] = 0x42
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

	// Second session exhausts maxQ = 2 for rootPath.
	if err := g.ReserveSession(kc, rootPath, sid2, 2); err != nil {
		t.Fatalf("ReserveSession(sid2) failed: %v", err)
	}
	if err := g.ReserveSession(kc, rootPath, sid3, 2); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("ReserveSession(sid3) = %v, want ErrQuotaExhausted", err)
	}

	// Independent quota for childPath succeeds!
	if err := g.ReserveSession(kc, childPath, sid3, 2); err != nil {
		t.Fatalf("ReserveSession(childPath, sid3) failed: %v", err)
	}
}
