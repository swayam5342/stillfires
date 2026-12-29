package drift

import (
	"fmt"
	"strings"
	"testing"

	"github.com/swayam5342/stillfires/internal/event"
	"github.com/swayam5342/stillfires/internal/profile"
	"github.com/swayam5342/stillfires/internal/sigma"
)

var programs = []string{`C:\Windows\System32\svchost.exe`, `C:\Windows\System32\cmd.exe`, `C:\Windows\explorer.exe`,
	`C:\Program Files\App\app.exe`, `C:\Windows\System32\conhost.exe`, `C:\Windows\System32\taskhostw.exe`}

// logs makes n ordinary process events, changed by edit.
func logs(n int, edit func(i int, m map[string]any)) []event.Event {
	var out []event.Event
	for i := 0; i < n; i++ {
		m := map[string]any{
			"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "1",
			"Image":       programs[i%len(programs)],
			"ParentImage": programs[(i/2)%len(programs)],
			"CommandLine": fmt.Sprintf(`"%s" --job %d`, programs[i%len(programs)], i),
			"Access":      fmt.Sprintf("0x%x", 0x1000+i%5),
			"Integrity":   []string{"Low", "Medium", "High"}[i%3],
			"Port":        fmt.Sprint(1024 + i%50),
		}
		if edit != nil {
			edit(i, m)
		}
		out = append(out, event.Flatten(m))
	}
	return out
}

func build(t *testing.T, evs []event.Event) *profile.Profile {
	t.Helper()
	cfg, err := profile.LoadConfig("windows-flat")
	if err != nil {
		t.Fatal(err)
	}
	p := profile.New(cfg)
	for _, e := range evs {
		p.Add(e)
	}
	p.Finish()
	return p
}

func check(t *testing.T, detection string, base, cur []event.Event) Result {
	t.Helper()
	rs := sigma.Parse([]byte("title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n"+detection), "t.yml")
	if len(rs) != 1 || rs[0].Err != nil {
		t.Fatalf("parse: %+v", rs[0].Err)
	}
	return New(build(t, base), build(t, cur)).Check(rs[0])
}

func file(v any) string { s := v.(string); return s[strings.LastIndex(s, `\`)+1:] }

// The heart of the tool: a rule for something that has never happened must stay
// QUIET while the logs are sound, and turn BROKEN once it could no longer match.
func TestNeverHappenedVersusFormatChanged(t *testing.T) {
	const rare = "  s: {Image|endswith: '\\mimikatz.exe'}\n  condition: s"
	base := logs(300, nil)
	if r := check(t, rare, base, logs(300, nil)); r.Status != Quiet {
		t.Errorf("sound logs: %s %v", r.Status, r.Issues)
	}
	r := check(t, rare, base, logs(300, func(_ int, m map[string]any) { m["Image"] = file(m["Image"]) }))
	if r.Status != Broken || r.Issues[0].Cause != ValueFormat {
		t.Fatalf("file names only: %s %+v", r.Status, r.Issues)
	}
	if !r.Issues[0].Example {
		t.Error("a made-up example must be labelled as one")
	}
}

func TestVerdicts(t *testing.T) {
	edit := func(f func(m map[string]any)) func(int, map[string]any) {
		return func(_ int, m map[string]any) { f(m) }
	}
	for _, c := range []struct {
		name, det string
		change    func(int, map[string]any)
		want      Status
	}{
		{"seen value", "  s: {Image|endswith: '\\cmd.exe'}\n  condition: s", nil, Healthy},
		{"field renamed", "  s: {CommandLine|contains: evil}\n  condition: s",
			edit(func(m map[string]any) { m["process.command_line"] = m["CommandLine"]; delete(m, "CommandLine") }), Broken},
		{"one of two branches", "  a: {CommandLine|contains: evil}\n  b: {Image|endswith: '\\evil.exe'}\n  condition: a or b",
			edit(func(m map[string]any) { delete(m, "CommandLine") }), Degraded},
		{"half the fleet", "  s: {Image|endswith: '\\cmd.exe'}\n  condition: s",
			func(i int, m map[string]any) {
				if i%4 < 2 {
					m["Image"] = file(m["Image"])
				}
			}, Degraded},
		{"exclusion lost", "  s: {CommandLine|contains: job}\n  f: {ParentImage|endswith: '\\explorer.exe'}\n  condition: s and not f",
			edit(func(m map[string]any) { m["ParentImage"] = file(m["ParentImage"]) }), Noisy},
		{"hex to decimal", "  s: {Access: '0x1fffff'}\n  condition: s",
			func(i int, m map[string]any) { m["Access"] = fmt.Sprint(0x1000 + i%5) }, Broken},
		{"harmless lowercase", "  s: {Image|endswith: '\\EVIL.exe'}\n  condition: s",
			edit(func(m map[string]any) { m["Image"] = strings.ToLower(m["Image"].(string)) }), Quiet},
		{"lowercase and cased", "  s: {Image|endswith|cased: '\\Evil.exe'}\n  condition: s",
			edit(func(m map[string]any) { m["Image"] = strings.ToLower(m["Image"].(string)) }), Broken},
		{"number became text", "  s: {Port|gt: 60000}\n  condition: s",
			edit(func(m map[string]any) { m["Port"] = "port " + m["Port"].(string) }), Broken},
		{"null check on a lost field", "  s: {CommandLine|contains: job}\n  f: {ParentImage: null}\n  condition: s and not f",
			edit(func(m map[string]any) { delete(m, "ParentImage") }), Broken},
		{"values masked", "  s: {CommandLine|contains: evil}\n  condition: s",
			edit(func(m map[string]any) { m["CommandLine"] = "[REDACTED]" }), Broken},
		{"new prefix breaks startswith", "  s: {Image|startswith: 'C:\\Users\\'}\n  condition: s",
			edit(func(m map[string]any) { m["Image"] = "file:" + m["Image"].(string) }), Broken},
		{"new prefix spares endswith", "  s: {Image|endswith: '\\evil.exe'}\n  condition: s",
			edit(func(m map[string]any) { m["Image"] = "file:" + m["Image"].(string) }), Quiet},
		{"rule already updated", "  s: {Image: 'evil.exe'}\n  condition: s",
			edit(func(m map[string]any) { m["Image"] = file(m["Image"]) }), Quiet},
		{"field nobody ever had", "  s: {NoSuchField: x}\n  condition: s", nil, Suspect},
	} {
		if r := check(t, c.det, logs(300, nil), logs(300, c.change)); r.Status != c.want {
			var why []string
			for _, i := range r.Issues {
				why = append(why, i.Detail)
			}
			t.Errorf("%s: got %s, want %s %q", c.name, r.Status, c.want, why)
		}
	}
}

func TestRenameHint(t *testing.T) {
	r := check(t, "  s: {CommandLine|contains: evil}\n  condition: s", logs(300, nil), logs(300, func(_ int, m map[string]any) {
		m["process.command_line"] = m["CommandLine"]
		m["process.pid"] = "12"
		delete(m, "CommandLine")
	}))
	if len(r.Issues) == 0 || r.Issues[0].Hint != "process.command_line" {
		t.Errorf("hint: %+v", r.Issues)
	}
}

func TestLogsStopped(t *testing.T) {
	other := logs(300, func(_ int, m map[string]any) { m["EventID"] = "3" })
	r := check(t, "  s: {Image|endswith: x}\n  condition: s", append(logs(300, nil), other...), other)
	if r.Status != Broken || r.Issues[0].Cause != StreamDark {
		t.Errorf("%s %+v", r.Status, r.Issues)
	}
}

func TestTooLittleData(t *testing.T) {
	r := check(t, "  s: {Image|endswith: x}\n  condition: s", logs(300, nil), logs(5, func(_ int, m map[string]any) { delete(m, "Image") }))
	if r.Status != NoData {
		t.Errorf("five events should not decide anything: %s", r.Status)
	}
}

// Applying a rewrite must always move a value out of its old form.
func TestCatalogueIsConsistent(t *testing.T) {
	samples := []string{`C:\Windows\System32\cmd.exe`, `\Device\HarddiskVolume3\Windows\cmd.exe`, `C:\\Windows\\cmd.exe`, "C:/Windows/cmd.exe",
		"0x1a", "0x001a", "42", `CORP\asha`, "asha", `HKLM\Software\Run`, `\REGISTRY\MACHINE\Software\Run`, `HKEY_LOCAL_MACHINE\Software`,
		`%SystemRoot%\cmd.exe`, `"quoted"`, `["a"]`, "{x}", "(x)", "'x'", `tool.exe "a" & b`, "Mixed Case"}
	var ws []profile.Weighted
	for _, s := range samples {
		ws = append(ws, profile.Weighted{V: s, N: 1, Low: strings.ToLower(s)})
	}
	for _, c := range catalogue(ws) {
		used := 0
		for _, s := range samples {
			if !c.in(s) {
				continue
			}
			used++
			if got := c.apply(s); c.in(got) {
				t.Errorf("%s: %q became %q, still in the old form", c.Name, s, got)
			}
		}
		if used == 0 {
			t.Errorf("%s: no sample exercises it", c.Name)
		}
	}
}
