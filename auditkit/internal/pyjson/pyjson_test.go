package pyjson_test

import (
	"math"
	"testing"
	"time"

	"github.com/redactolabs/redacto_audit_log_kit/auditkit/internal/pyjson"
)

// Expected values are CPython 3.12's output for the same input.

func TestDatetime_MatchesPythonStr(t *testing.T) {
	t.Parallel()
	for want, at := range map[string]time.Time{
		"2026-10-12 10:00:00+00:00":        time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC),
		"2026-10-12 10:00:00.123456+05:30": time.Date(2026, 10, 12, 10, 0, 0, 123456789, time.FixedZone("", 5*3600+30*60)),
		"2026-10-12 10:00:00-03:00:30":     time.Date(2026, 10, 12, 10, 0, 0, 0, time.FixedZone("", -(3*3600+30))),
	} {
		if got := pyjson.Datetime(at); got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}

func TestFloat_MatchesPythonStr(t *testing.T) {
	t.Parallel()
	for want, f := range map[string]float64{
		"nan": math.NaN(), "inf": math.Inf(1), "-inf": math.Inf(-1),
		"1e+22": 1e22, "1.2345678901234568e+17": 123456789012345680.0, "-0.0": math.Copysign(0, -1), "1.234e-05": 0.00001234,
	} {
		if got := pyjson.Float(f); got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}

func TestAppendValue_MatchesPythonJSONDumps(t *testing.T) {
	t.Parallel()
	for want, v := range map[string]any{
		`[NaN,Infinity,-Infinity]`:           []float64{math.NaN(), math.Inf(1), math.Inf(-1)},
		`{"at":"2026-10-12 10:00:00+00:00"}`: map[string]any{"at": time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC)},
		`[1,2,null]`:                         []any{1, uint8(2), nil},
		`{"1":"x","20":"y"}`:                 map[uint16]string{20: "y", 1: "x"},
		`{"9":"b","10":"a"}`:                 map[int]string{10: "a", 9: "b"},
		`null`:                               []string(nil),
		`{"a":"गोपनीयता","b":[true,false]}`: map[string]any{"b": []bool{true, false}, "a": "गोपनीयता"},
	} {
		if got := string(pyjson.AppendValue(nil, v)); got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}
