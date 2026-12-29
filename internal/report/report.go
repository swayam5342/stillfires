// Package report prints check results.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/swayam5342/stillfires/internal/drift"
	"github.com/swayam5342/stillfires/internal/profile"
)

// Report is everything a writer needs.
type Report struct {
	Version   string
	Base, Cur *profile.Profile
	Results   []drift.Result
	All       bool
}

var meaning = map[drift.Status]string{
	drift.Broken:   "can't fire on the current logs",
	drift.Degraded: "can fire, but misses some of what they used to catch",
	drift.Noisy:    "an exclusion stopped working, so expect false positives",
	drift.Suspect:  "something looks off, but the evidence is weak",
	drift.NoData:   "too few events to judge",
	drift.Skipped:  "not supported, or no stream answers the logsource",
	drift.Quiet:    "could fire; what they look for just hasn't happened",
	drift.Healthy:  "every value they need is in the current logs",
}

func finding(s drift.Status) bool {
	return s == drift.Broken || s == drift.Degraded || s == drift.Noisy || s == drift.Suspect
}

func (r *Report) counts() map[drift.Status]int {
	n := map[drift.Status]int{}
	for _, x := range r.Results {
		n[x.Status]++
	}
	return n
}

// cause is one underlying change and the rules it hit. Grouping matters: a single
// renamed field can take out a thousand rules.
type cause struct {
	stream, detail, hint string
	rules                map[string]bool
	worst                int
}

func rank(s drift.Status) int {
	for i, o := range drift.Order {
		if o == s {
			return i
		}
	}
	return len(drift.Order)
}

func (r *Report) causes() []*cause {
	m := map[string]*cause{}
	for _, x := range r.Results {
		if !finding(x.Status) || x.Status == drift.Suspect && !r.All {
			continue
		}
		for _, is := range x.Issues {
			k := is.Stream + "\x00" + is.Detail
			c := m[k]
			if c == nil {
				c = &cause{stream: is.Stream, detail: is.Detail, hint: is.Hint, rules: map[string]bool{}, worst: 99}
				m[k] = c
			}
			c.rules[x.Rule.File+x.Rule.ID] = true
			c.worst = min(c.worst, rank(x.Status))
		}
	}
	out := make([]*cause, 0, len(m))
	for _, c := range m {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if len(a.rules) != len(b.rules) {
			return len(a.rules) > len(b.rules)
		}
		return a.stream+a.detail < b.stream+b.detail
	})
	return out
}

// Text writes the report for people.
func Text(w io.Writer, r *Report) error {
	p := &printer{w: w}
	n := r.counts()
	p.f("%d rules, baseline of %d events, current %d events\n\n", len(r.Results), r.Base.Events, r.Cur.Events)
	for _, s := range drift.Order {
		if n[s] > 0 {
			p.f("  %-9s %5d  %s\n", s, n[s], meaning[s])
		}
	}
	if cs := r.causes(); len(cs) > 0 {
		p.f("\nWHAT CHANGED\n")
		for i, c := range cs {
			if i == 15 && !r.All {
				p.f("  ... and %d more (use -all)\n", len(cs)-i)
				break
			}
			p.f("  %4d %s  %s: %s\n", len(c.rules), plural(len(c.rules)), c.stream, c.detail)
			if c.hint != "" {
				p.f("              looks renamed to %s\n", c.hint)
			}
		}
	}
	for _, s := range drift.Order {
		if n[s] == 0 || !r.All && !finding(s) {
			continue
		}
		p.f("\n%s\n", s)
		for _, x := range r.Results {
			if x.Status != s {
				continue
			}
			level := ""
			if x.Rule.Level != "" {
				level = " [" + x.Rule.Level + "]"
			}
			p.f("  %s%s\n    %s\n", x.Rule.Title, level, x.Rule.File)
			if x.Reason != "" {
				p.f("    %s\n", x.Reason)
			}
			for i, is := range x.Issues {
				if i == 3 && !r.All {
					p.f("    ... and %d more conditions\n", len(x.Issues)-i)
					break
				}
				if is.Field != "" && is.Value != "" {
					kind := "needs"
					if is.Exclusion {
						kind = "excludes"
					}
					p.f("    - %s %s: %s\n      %s (%s confidence)\n", kind, is.Field, short(is.Value), is.Detail, is.Confidence)
				} else {
					p.f("    - %s (%s confidence)\n", is.Detail, is.Confidence)
				}
				if is.Before != "" || is.After != "" {
					if is.Example {
						p.f("        for example  %s\n        now arrives  %s\n", is.Before, is.After)
					} else {
						p.f("        before  %s\n        now     %s\n", is.Before, is.After)
					}
				}
			}
		}
	}
	return p.err
}

func plural(n int) string {
	if n == 1 {
		return "rule "
	}
	return "rules"
}

func short(s string) string {
	if r := []rune(s); len(r) > 70 {
		return string(r[:67]) + "..."
	}
	return s
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) f(format string, a ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, a...)
	}
}

type jsonRule struct {
	ID      string         `json:"id"`
	Title   string         `json:"title"`
	Level   string         `json:"level,omitempty"`
	File    string         `json:"file"`
	Status  drift.Status   `json:"status"`
	Reason  string         `json:"reason,omitempty"`
	Partial bool           `json:"partly_evaluated,omitempty"`
	Issues  []*drift.Issue `json:"issues,omitempty"`
}

// JSON writes the report for scripts. Every rule is included.
func JSON(w io.Writer, r *Report) error {
	rules := make([]jsonRule, 0, len(r.Results))
	for _, x := range r.Results {
		rules = append(rules, jsonRule{x.Rule.ID, x.Rule.Title, x.Rule.Level, x.Rule.File, x.Status, x.Reason, x.Partial, x.Issues})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(map[string]any{"version": r.Version, "summary": r.counts(), "rules": rules})
}

// SARIF writes findings in the format GitHub code scanning reads.
func SARIF(w io.Writer, r *Report) error {
	type obj = map[string]any
	var kinds, results []obj
	for _, s := range []drift.Status{drift.Broken, drift.Degraded, drift.Noisy, drift.Suspect} {
		kinds = append(kinds, obj{"id": strings.ToLower(string(s)), "shortDescription": obj{"text": "Rules that " + verb(s)}})
	}
	level := map[drift.Status]string{drift.Broken: "error", drift.Degraded: "warning", drift.Noisy: "warning", drift.Suspect: "note"}
	for _, x := range r.Results {
		if !finding(x.Status) {
			continue
		}
		msg := x.Rule.Title + ": " + strings.ToLower(string(x.Status))
		if len(x.Issues) > 0 {
			is := x.Issues[0]
			msg += ". " + is.Detail
			if is.Hint != "" {
				msg += "; looks renamed to " + is.Hint
			}
		}
		results = append(results, obj{"ruleId": strings.ToLower(string(x.Status)), "level": level[x.Status],
			"message":             obj{"text": msg},
			"partialFingerprints": obj{"stillfires/v1": x.Rule.ID + x.Rule.File},
			"locations": []obj{{"physicalLocation": obj{
				"artifactLocation": obj{"uri": filepath.ToSlash(x.Rule.File)}, "region": obj{"startLine": 1}}}}})
	}
	if results == nil {
		results = []obj{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(obj{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []obj{{"tool": obj{"driver": obj{"name": "stillfires", "version": r.Version, "rules": kinds}}, "results": results}}})
}

func verb(s drift.Status) string {
	switch s {
	case drift.Broken:
		return "can't fire on the current logs"
	case drift.Degraded:
		return "miss some of what they used to catch"
	case drift.Noisy:
		return "lost an exclusion"
	}
	return "may be affected by a log change"
}
