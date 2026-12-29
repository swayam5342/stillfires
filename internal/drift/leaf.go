package drift

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/swayam5342/stillfires/internal/profile"
	"github.com/swayam5342/stillfires/internal/sigma"
)

// Cause says what kind of problem was found.
type Cause string

const (
	FieldGone    Cause = "field_gone"   // was in the baseline, is absent now
	FieldSparse  Cause = "field_sparse" // present far less often
	NeverPresent Cause = "field_never_seen"
	ValueFormat  Cause = "value_format" // values were rewritten
	ValueSet     Cause = "values_replaced"
	StreamDark   Cause = "logs_stopped"
	StoppedMatch Cause = "stopped_matching"
)

// Confidence grades the evidence.
type Confidence uint8

const (
	Low Confidence = iota
	Medium
	High
)

func (c Confidence) String() string { return [...]string{"low", "medium", "high"}[c] }

// MarshalText lets confidence appear as a word in JSON.
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// Issue is one problem with one leaf of a rule.
type Issue struct {
	Field      string     `json:"field"`
	LogField   string     `json:"log_field,omitempty"`
	Value      string     `json:"value"`
	Cause      Cause      `json:"cause"`
	Detail     string     `json:"detail"`
	Before     string     `json:"before,omitempty"`
	After      string     `json:"after,omitempty"`
	Example    bool       `json:"example_only,omitempty"` // Before was made up, not seen
	Hint       string     `json:"hint,omitempty"`
	Loss       float64    `json:"loss"` // share of would-be matches now missed
	Confidence Confidence `json:"confidence"`
	Exclusion  bool       `json:"in_exclusion"` // the leaf sits under a NOT
	Stream     string     `json:"stream"`
}

// effect is what drift does to one leaf. t is the share of cases where the leaf
// should be true but can't be any more; f is the same for false.
type effect struct {
	t, f  float64
	seen  bool // matched something in the current logs
	issue *Issue
}

// scope compares one segment of the baseline with the same segment now.
type scope struct {
	name   string
	b, c   *profile.Segment
	bcfg   *profile.Config
	ccfg   *profile.Config
	bs, cs *profile.Stream
	shifts map[string]*Shift
	hints  map[string]string
}

func (s *scope) shift(name string, b, c *profile.Field) *Shift {
	if sh, ok := s.shifts[name]; ok {
		return sh
	}
	sh := compare(b, c)
	s.shifts[name] = sh
	return sh
}

func (s *scope) leaf(l *sigma.Leaf) effect {
	switch l.Op {
	case sigma.OpKeyword, sigma.OpUnknown:
		return effect{seen: true}
	case sigma.OpFieldRef:
		a := s.presence(l, l.Field)
		if b := s.presence(l, l.Ref()); b.t > a.t {
			a = b
		}
		a.seen = a.t == 0
		return a
	}
	e := s.presence(l, l.Field)
	switch l.Op {
	case sigma.OpNull:
		return effect{t: 0, f: e.t, seen: true, issue: e.issue}
	case sigma.OpExists:
		if l.Exists() {
			e.seen = e.t == 0
			return e
		}
		return effect{f: e.t, seen: true, issue: e.issue}
	}
	if e.issue != nil && e.issue.Cause != FieldSparse {
		return e
	}
	v := s.values(l)
	if v.t < e.t {
		e.seen = v.seen
		return e
	}
	return v
}

func (s *scope) fields(field string) (raw string, b, c *profile.Field) {
	raw = s.ccfg.Raw(s.cs, field)
	return raw, s.b.Fields[s.bcfg.Raw(s.bs, field)], s.c.Fields[raw]
}

func (s *scope) issue(l *sigma.Leaf, field string, cause Cause, conf Confidence, loss float64) *Issue {
	return &Issue{Field: field, LogField: s.ccfg.Raw(s.cs, field), Value: l.Raw, Cause: cause, Confidence: conf, Loss: loss, Stream: s.name}
}

// presence asks whether the field still shows up. Expected counts separate a
// field that vanished from one that was always rare.
func (s *scope) presence(l *sigma.Leaf, field string) effect {
	raw, b, c := s.fields(field)
	nb, nc := s.b.Events, s.c.Events
	var pb, pc float64
	if b != nil && nb > 0 {
		pb = float64(b.Present) / float64(nb)
	}
	if c != nil {
		pc = float64(c.Present) / float64(nc)
	}
	switch {
	case pb == 0 && pc == 0:
		if nb+nc < 200 {
			return effect{}
		}
		is := s.issue(l, field, NeverPresent, Low, 1)
		is.Detail = fmt.Sprintf("no event has %s, in the baseline or now (%d events)", raw, nb+nc)
		return effect{t: 1, issue: is}
	case pb == 0:
		return effect{}
	case pc == 0:
		want := pb * float64(nc)
		if want < 10 {
			return effect{}
		}
		// A field most events carry can't vanish by chance. An optional one can.
		conf := Low
		switch {
		case pb >= 0.5 && want >= 20:
			conf = High
		case pb >= 0.5 || pb >= 0.1 && want >= 50:
			conf = Medium
		}
		is := s.issue(l, field, FieldGone, conf, 1)
		is.Detail = fmt.Sprintf("%s was in %s of events and is now in none of %d", raw, pct(pb), nc)
		is.Hint = s.rename(field, b)
		return effect{t: 1, issue: is}
	}
	if loss := 1 - pc/pb; loss >= 0.5 && pb >= 0.2 && nb >= 100 && nc >= 100 {
		conf := Low
		if pb >= 0.8 {
			conf = Medium
		}
		is := s.issue(l, field, FieldSparse, conf, loss)
		is.Detail = fmt.Sprintf("%s went from %s to %s of events", raw, pct(pb), pct(pc))
		is.Hint = s.rename(field, b)
		return effect{t: loss, issue: is}
	}
	return effect{}
}

func matching(list []profile.Weighted, l *sigma.Leaf) ([]profile.Weighted, float64) {
	var hit []profile.Weighted
	n, total := 0, 0
	for _, w := range list {
		total += w.N
		if l.MatchLowered(w.V, w.Low) {
			hit = append(hit, w)
			n += w.N
		}
	}
	if total == 0 {
		return nil, 0
	}
	return hit, float64(n) / float64(total)
}

// values asks whether an event that ought to match still would, given how the
// field's values have changed. It never treats silence alone as a fault.
func (s *scope) values(l *sigma.Leaf) effect {
	raw, b, c := s.fields(l.Field)
	if c == nil {
		return effect{}
	}
	if b == nil {
		_, rc := matching(c.List(), l)
		return effect{seen: rc > 0}
	}
	sh := s.shift(raw, b, c)
	hitB, rb := matching(sh.base, l)
	hitC, rc := matching(sh.cur, l)
	ok := effect{seen: len(hitC) > 0}
	if rb > 0 && rc >= 0.8*rb { // still matching at about the old rate
		return ok
	}
	fail := func(cause Cause, conf Confidence, loss float64, detail, before, after string) effect {
		is := s.issue(l, l.Field, cause, conf, loss)
		is.Detail, is.Before, is.After = detail, clip(before), clip(after)
		return effect{t: loss, seen: ok.seen, issue: is}
	}

	// 1. Typed operators need parseable values.
	if parse := parser(l.Op); parse != nil {
		pb, _ := share(sh.base, parse)
		pc, _ := share(sh.cur, parse)
		if pb >= 0.2 && pc <= 0.1*pb && c.Seen >= 30 {
			return fail(ValueFormat, High, 1-pc/pb, fmt.Sprintf("%s: %s of values could be parsed, now %s", raw, pct(pb), pct(pc)), top(sh.base), top(sh.cur))
		}
		return ok
	}

	// 2. A change we recognise: replay it on a value the rule should catch.
	if len(sh.Changes) > 0 {
		witnesses, real := hitB, len(hitB) > 0
		if !real {
			witnesses = synthesize(l, sh)
		}
		if loss, before, after, name := replay(l, sh, witnesses, real); loss >= minShare {
			conf := High
			if !real {
				conf = Medium
				if loss < 0.6*frac(sh) { // some made-up values survive, others don't
					conf = Low
				}
			}
			e := fail(ValueFormat, conf, loss, fmt.Sprintf("%s: %s (%s of values)", raw, name, pct(frac(sh))), before, after)
			e.issue.Example = !real
			return e
		}
		if !real {
			if cut := sh.cut(); cut != nil && l.Op == sigma.OpString {
				if e, bad := s.truncated(l, cut, raw, fail); bad {
					return e
				}
			}
			if l.Op == sigma.OpRegex && sh.matters(l) {
				return fail(ValueFormat, Low, frac(sh), fmt.Sprintf("%s: %s; a regex can't be replayed, check it by hand", raw, sh.Changes[0].Name), top(sh.base), top(sh.cur))
			}
		}
		if len(sh.Lost) == 0 && sh.Novel < 0.5 {
			return ok // everything is explained, and this value survives it
		}
	}

	// 3. The format changed in a way we can't name.
	if len(hitC) == 0 && l.Op == sigma.OpString {
		for _, lit := range l.Pat.Literals() {
			for _, r := range lit {
				if sh.Lost[r] {
					conf := Low
					if sh.Swapped {
						conf = Medium
					}
					return fail(ValueFormat, conf, 1, fmt.Sprintf("%s: %q was in most values and is now gone, and this rule needs it", raw, r), top(sh.base), top(sh.cur))
				}
			}
		}
	}
	if len(hitC) == 0 && c.Seen >= 30 && b.Seen >= 30 {
		expect := rb * float64(c.Seen)
		switch {
		case sh.Opaque >= 0.9:
			return fail(ValueFormat, Medium, sh.Opaque, fmt.Sprintf("%s: %s of values are now encoded, hashed or masked", raw, pct(sh.Opaque)), top(sh.base), top(sh.cur))
		case expect >= 10 && sh.Replaced && sh.Novel >= minShare:
			return fail(ValueSet, Medium, 1, fmt.Sprintf("%s: none of the old values appear any more", raw), hitB[0].V, top(sh.cur))
		case expect >= 10 && sh.Novel >= 0.9:
			return fail(ValueFormat, Medium, sh.Novel, fmt.Sprintf("%s: values now arrive as %s", raw, mainClass(sh.cc)), hitB[0].V, top(sh.cur))
		case len(hitB) == 0 && sh.Novel >= 0.9 && exactMisfit(l, sh):
			return fail(ValueFormat, Medium, sh.Novel, fmt.Sprintf("%s: values were %s, now %s", raw, mainClass(sh.bc), mainClass(sh.cc)), top(sh.base), top(sh.cur))
		case expect >= 10 && sh.Vanished:
			return fail(ValueSet, Medium, 1, fmt.Sprintf("%s: every value that used to be common is gone, including the ones this rule matched", raw), hitB[0].V, top(sh.cur))
		case sh.Vanished:
			return fail(ValueSet, Low, 1, fmt.Sprintf("%s: every value that used to be common is gone at once", raw), top(sh.base), top(sh.cur))
		case sh.Novel >= 0.5:
			return fail(ValueFormat, Low, sh.Novel, fmt.Sprintf("%s: %s of values are in a new format (%s)", raw, pct(sh.Novel), mainClass(sh.cc)), top(sh.base), top(sh.cur))
		case len(hitB) > 0 && sh.Replaced:
			return fail(ValueSet, Low, 1, fmt.Sprintf("%s: none of the old values appear any more, but the format is the same", raw), hitB[0].V, top(sh.cur))
		case expect >= 100 && rb >= 0.05:
			return fail(StoppedMatch, Low, 1, fmt.Sprintf("%s: %s of values matched before, none do now, and the format looks the same", raw, pct(rb)), hitB[0].V, top(sh.cur))
		}
	}
	return ok
}

func (sh *Shift) cut() *Change {
	for i := range sh.Changes {
		if sh.Changes[i].cut > 0 {
			return &sh.Changes[i]
		}
	}
	return nil
}

// matters is false when only letter case changed and the leaf ignores case.
func (sh *Shift) matters(l *sigma.Leaf) bool {
	for _, c := range sh.Changes {
		if !c.caseOnly || l.Cased() && (hasUpper(l.Raw) || hasLower(l.Raw)) {
			return true
		}
	}
	return false
}

// truncated handles cut-off values. Text near the front of a value survives, so
// this is a partial loss unless the pattern itself is longer than the limit.
func (s *scope) truncated(l *sigma.Leaf, cut *Change, raw string, fail func(Cause, Confidence, float64, string, string, string) effect) (effect, bool) {
	start, _ := l.Pat.Anchors()
	need := len(l.Pat.Fill())
	switch {
	case need > cut.cut:
		return fail(ValueFormat, High, 1, fmt.Sprintf("%s: %s, shorter than what this rule looks for", raw, cut.Name), "", ""), true
	case start || cut.Frac < minShare:
		return effect{}, false
	}
	return fail(ValueFormat, Medium, min(cut.Frac, 0.89), fmt.Sprintf("%s: %s; %s of baseline values were longer, and anything past the cut is invisible", raw, cut.Name, pct(cut.Frac)), "", ""), true
}

func frac(sh *Shift) float64 {
	m := 0.0
	for _, c := range sh.Changes {
		m = max(m, c.Frac)
	}
	return m
}

// replay rewrites each witness the way the field was rewritten and counts how
// many the rule would now miss.
func replay(l *sigma.Leaf, sh *Shift, ws []profile.Weighted, real bool) (loss float64, before, after, name string) {
	total := 0
	for _, w := range ws {
		total += w.N
	}
	for _, w := range ws {
		v := w.V
		for _, c := range sh.Changes {
			// Made-up values say nothing about length; truncated handles that.
			if !c.in(v) || c.cut > 0 && !real {
				continue
			}
			next := c.apply(v)
			if l.MatchValue(v) && !l.MatchValue(next) {
				if name == "" {
					before, after, name = w.V, next, c.Name
				}
				f := c.Frac
				if c.cut > 0 { // shorter matches would survive, so never a total loss
					f = 0.89
				}
				loss += f * float64(w.N) / float64(total)
				break
			}
			v = next
		}
	}
	return loss, before, after, name
}

// synthesize invents values the leaf would match, shaped like the baseline. It is
// used when the rule has never matched, which is normal for a rare attack.
func synthesize(l *sigma.Leaf, sh *Shift) []profile.Weighted {
	if l.Op != sigma.OpString {
		return nil
	}
	body := l.Pat.Fill()
	if body == "" {
		return nil
	}
	start, end := l.Pat.Anchors()
	touched := func(v string) bool {
		for _, c := range sh.Changes {
			if c.in(v) {
				return true
			}
		}
		return false
	}
	// A short, common value in the old form serves as the template.
	tmpl := ""
	for _, w := range sh.base {
		if touched(w.V) && len(w.V) < 200 {
			tmpl = w.V
			break
		}
	}
	if reDomUser.MatchString(tmpl) && !start && strings.HasPrefix(body, `\`) {
		body, start = "DOMAIN"+body, true
	}
	if reDomUser.MatchString(tmpl) && !end && strings.HasSuffix(body, `\`) {
		body, end = body+"name", true
	}
	var cands []string
	path := isPath(tmpl) && !strings.Contains(body, " ")
	glue := func(a, b string) string {
		return strings.TrimRight(a, `\/`) + `\` + strings.TrimLeft(b, `\/`)
	}
	if i := strings.Index(body, `:\`); path && !start && i >= 0 && i <= 1 {
		// The pattern names a drive, so it can only sit at the front of a path.
		if i == 0 {
			body = "C" + body
		}
		start = true
	}
	dir := tmpl
	if path && lastSep(tmpl) > 0 {
		dir = tmpl[:lastSep(tmpl)]
	}
	switch {
	case start && end || start && path && l.MatchValue(body):
		cands = []string{body}
	case end && path:
		cands = []string{glue(dir, body)}
	case start && path:
		cands = []string{glue(body, "file.exe")}
	case path && strings.ContainsAny(body, `\/`):
		cands = []string{glue(glue(dir, body), "file.exe")}
	case path:
		cands = []string{glue(glue(dir, body), "file.exe"), glue(dir, body+".exe")}
	case end:
		cands = []string{"x" + body, body}
	case start:
		cands = []string{body + "x", body}
	default:
		cands = []string{"x" + body + "x", body}
	}
	var out []profile.Weighted
	for _, v := range cands {
		if touched(v) && l.MatchValue(v) {
			out = append(out, profile.Weighted{V: v, N: 1})
		}
	}
	return out
}

// exactMisfit is true for a whole-value comparison written in a format the field
// used to have and doesn't have now.
func exactMisfit(l *sigma.Leaf, sh *Shift) bool {
	if l.Op != sigma.OpString {
		return false
	}
	if start, end := l.Pat.Anchors(); !start || !end {
		return false
	}
	k := classOf(l.Pat.Fill())
	return sh.bc[k] >= novelShare && sh.cc[k] < 0.01
}

func parser(op sigma.Op) func(string) bool {
	switch op {
	case sigma.OpNumber:
		return func(v string) bool { _, err := strconv.ParseFloat(strings.TrimSpace(v), 64); return err == nil }
	case sigma.OpCIDR:
		return func(v string) bool { _, err := netip.ParseAddr(v); return err == nil }
	}
	return nil
}

func mainClass(m map[string]float64) string {
	best, name := 0.0, ""
	for k, v := range m {
		if v > best || v == best && k < name {
			best, name = v, k
		}
	}
	return name
}

func top(list []profile.Weighted) string {
	for _, w := range list {
		if w.V != "" && w.V != "-" {
			return w.V
		}
	}
	return ""
}

func clip(s string) string {
	r := []rune(s)
	if len(r) > 90 {
		return string(r[:87]) + "..."
	}
	return s
}

func pct(f float64) string {
	switch p := f * 100; {
	case p > 0 && p < 1:
		return "<1%"
	case p > 99 && p < 100:
		return ">99%"
	default:
		return fmt.Sprintf("%.0f%%", p)
	}
}
