package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/swayam5342/stillfires/internal/profile"
)

// The README walks through this example, so its results must hold.
func TestExample(t *testing.T) {
	dir := t.TempDir()
	b, c, out := filepath.Join(dir, "b.json.gz"), filepath.Join(dir, "c.json"), filepath.Join(dir, "r.json")
	for logs, to := range map[string]string{"baseline": b, "current": c} {
		if err := profileCmd([]string{"-o", to, "../../examples/" + logs + ".jsonl"}); err != nil {
			t.Fatal(err)
		}
	}
	// Windows has no Unix modes; Go always reports 0666 there.
	if fi, _ := os.Stat(c); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("profile holds log values but is mode %v", fi.Mode().Perm())
	}
	code, err := checkCmd([]string{"-baseline", b, "-current", c, "-format", "json", "-o", out, "../../examples/rules"})
	if err != nil || code != 1 {
		t.Fatalf("code %d, err %v", code, err)
	}
	raw, _ := os.ReadFile(out)
	var rep struct {
		Rules []struct{ Title, Status string }
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"Office Starts Mshta":            "BROKEN",
		"PsExec Service, Renamed or Not": "DEGRADED",
		"Shell Started by a Service":     "NOISY",
		"Encoded PowerShell Command":     "QUIET",
		"PowerShell Script Run":          "HEALTHY",
	}
	for _, r := range rep.Rules {
		if want[r.Title] != r.Status {
			t.Errorf("%s: %s, want %s", r.Title, r.Status, want[r.Title])
		}
		delete(want, r.Title)
	}
	if len(want) > 0 {
		t.Errorf("missing: %v", want)
	}
	// The same logs on both sides must be clean.
	if code, err := checkCmd([]string{"-baseline", b, "-current", b, "-fail-on", "suspect", "-o", out, "../../examples/rules"}); code != 0 || err != nil {
		t.Errorf("identical logs: code %d, err %v", code, err)
	}
}

func TestCheckingNothingFails(t *testing.T) {
	dir := t.TempDir()
	win, aws, log := filepath.Join(dir, "w.json"), filepath.Join(dir, "a.json"), filepath.Join(dir, "ct.json")
	if err := os.WriteFile(log, []byte(`{"Records":[{"eventName":"ConsoleLogin"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := profileCmd([]string{"-o", win, "../../examples/baseline.jsonl"}); err != nil {
		t.Fatal(err)
	}
	if err := profileCmd([]string{"-config", "cloudtrail", "-o", aws, log}); err != nil {
		t.Fatal(err)
	}
	code, err := checkCmd([]string{"-baseline", win, "-current", aws, "-o", filepath.Join(dir, "r.txt"), "../../examples/rules"})
	if code != 2 || err == nil {
		t.Errorf("code %d, err %v", code, err)
	}
}

func TestPresetsLoad(t *testing.T) {
	for _, p := range profile.Presets() {
		if _, err := profile.LoadConfig(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := profile.LoadConfig("windows-streams"); err == nil {
		t.Error("the stream fragment is not a preset")
	}
}

func TestBadUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"-baseline", "x"}, {"-fail-on", "loud", "-baseline", "x", "-current", "y", "z"}, {"-baseline", "main.go", "-current", "main.go", "."}} {
		if code, err := checkCmd(args); code != 2 || err == nil {
			t.Errorf("%v: code %d, err %v", args, code, err)
		}
	}
}
