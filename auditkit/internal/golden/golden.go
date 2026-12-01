// Package golden loads the golden cases in testdata/golden, which the Python kit
// writes and replays too (redacto_audit_log_kit/tests/test_golden.py).
package golden

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Case is one golden case: its inputs, and the Python kit's output under "want".
type Case map[string]json.RawMessage

func (c Case) Name() string {
	var name string
	_ = json.Unmarshal(c["name"], &name)
	return name
}

// Decode decodes field into v, keeping numbers as json.Number.
func (c Case) Decode(t *testing.T, field string, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(c[field]))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: decode %s: %v", c.Name(), field, err)
	}
}

// Want decodes the case's expected output.
func (c Case) Want(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	var want map[string]json.RawMessage
	c.Decode(t, "want", &want)
	return want
}

// Load returns the cases of one suite, e.g. "signing".
func Load(t *testing.T, suite string) []Case {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(here), "..", "..", "testdata", "golden", suite+".json")
	data, err := os.ReadFile(path) //nolint:gosec // a fixed file in this repo.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var cases []Case
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if len(cases) == 0 {
		t.Fatalf("%s has no cases", path)
	}
	return cases
}
