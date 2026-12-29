package sigma

import (
	"strings"
	"testing"

	"github.com/swayam5342/stillfires/internal/event"
)

func hit(r *Rule, e event.Event) bool {
	return r.Cond.Eval(func(l *Leaf) bool {
		return l.Match(e.Get, func(f func(string) bool) bool {
			for _, vs := range e {
				for _, v := range vs {
					if f(v.S) {
						return true
					}
				}
			}
			return false
		})
	})
}

func one(t *testing.T, detection string) *Rule {
	t.Helper()
	rs := Parse([]byte("title: t\nlogsource: {product: windows}\ndetection:\n"+detection), "t.yml")
	if len(rs) != 1 || rs[0].Err != nil {
		t.Fatalf("parse: %+v", rs)
	}
	return rs[0]
}

func TestPatterns(t *testing.T) {
	for _, c := range []struct {
		pat, val string
		want     bool
	}{
		{`*\cmd.exe`, `C:\Windows\CMD.EXE`, true},
		{`*\cmd.exe`, `cmd.exe`, false},
		{`a*b*c`, `aXXbYYbc`, true},
		{`a*b*c`, `aXXcYY`, false},
		{`a?c`, `abc`, true},
		{`a?c`, `ac`, false},
		{`a?c`, `aéc`, true},
		{`100\*`, `100*`, true},
		{`100\*`, `1000`, false},
		{`\\\\srv`, `\\srv`, true},
		{`C:\*`, `C:*`, true}, // an escaped star, as in the Sigma spec
		{`C:\\*`, `C:\x`, true},
		{``, ``, true},
		{``, `x`, false},
		{`*`, ``, true},
	} {
		if got := parsePattern(c.pat).fold().Match(c.val); got != c.want {
			t.Errorf("%q on %q = %v", c.pat, c.val, got)
		}
	}
}

func TestModifiers(t *testing.T) {
	ev := event.Flatten(map[string]any{"C": "powershell /enc AAA", "N": "12", "IP": "10.1.2.3", "A": "x", "B": "x",
		"U": "V\x00B\x00", "Tags": []any{"red", "blue"}, "Gone": nil})
	for det, want := range map[string]bool{
		"C|contains|all: [power, enc]":  true,
		"C|contains|all: [power, nope]": false,
		"C|contains|windash: ' -enc'":   true,
		"C|startswith|cased: Power":     false,
		"C|re: 'enc A+$'":               true,
		"C|re: 'ENC'":                   false,
		"C|re|i: 'ENC'":                 true,
		"N|gte: 12":                     true,
		"N|lt: 12":                      false,
		"IP|cidr: 10.0.0.0/8":           true,
		"IP|cidr: 192.168.0.0/16":       false,
		"A|fieldref: B":                 true,
		"A|fieldref: C":                 false,
		"Gone: null":                    true,
		"C: null":                       false,
		"Gone|exists: false":            true,
		"Tags: blue":                    true,
		"A|neq: y":                      true,
	} {
		if got := hit(one(t, "  s: {"+det+"}\n  condition: s"), ev); got != want {
			t.Errorf("%s = %v, want %v", det, got, want)
		}
	}
}

func TestBase64Offset(t *testing.T) {
	r := one(t, "  s: {C|base64offset|contains: 'http://'}\n  condition: s")
	for _, v := range []string{"aHR0cDovL2E=", "IGh0dHA6Ly9h", "ICBodHRwOi8vYQ=="} {
		if !hit(r, event.Event{"C": {{S: v}}}) {
			t.Errorf("no match at one of the three offsets: %s", v)
		}
	}
}

func TestConditions(t *testing.T) {
	const sel = "  s1: {A: 1}\n  s2: {B: 1}\n  s3: {C: 1}\n  _hidden: {D: 1}\n  condition: "
	for _, c := range []struct {
		cond string
		set  string
		want bool
	}{
		{"s1 and s2 or s3", "C", true},
		{"s1 and (s2 or s3)", "C", false},
		{"not s1 and s2", "B", true},
		{"1 of s*", "C", true},
		{"all of s*", "AB", false},
		{"2 of s*", "AB", true},
		{"2 of s*", "A", false},
		{"1 of them", "D", false},
		{"any of them", "A", true},
	} {
		ev := event.Event{}
		for _, f := range c.set {
			ev[string(f)] = []event.Value{{S: "1"}}
		}
		if got := hit(one(t, sel+c.cond), ev); got != c.want {
			t.Errorf("%q with %s = %v", c.cond, c.set, got)
		}
	}
}

func TestBadRulesAreReported(t *testing.T) {
	for body, want := range map[string]string{
		"title: a\ndetection: {s: {A: 1}, condition: missing}":         "unknown selection",
		"title: a\ndetection: {s: {A: 1}, condition: s | count() > 5}": "aggregation",
		"title: a\ndetection: {s: {A: 1}, condition: (s}":              "missing )",
		"title: a\ndetection: {s: {A: 1}}":                             "no condition",
		"title: a\ncorrelation: {type: event_count}":                   "correlation",
		"title: [a\n": "invalid YAML",
	} {
		rs := Parse([]byte(body), "x.yml")
		if len(rs) != 1 || rs[0].Err == nil || !strings.Contains(rs[0].Err.Error(), want) {
			t.Errorf("%q: %+v", body, rs)
		}
	}
	if rs := Parse([]byte("name: not a rule\n"), "x.yml"); len(rs) != 0 {
		t.Errorf("unrelated YAML gave %d rules", len(rs))
	}
}
