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
