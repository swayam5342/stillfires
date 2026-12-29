// Package drift decides whether a change in the logs has broken a Sigma rule.
package drift

import (
	"fmt"
	"sort"
	"strings"

	"github.com/swayam5342/stillfires/internal/profile"
	"github.com/swayam5342/stillfires/internal/sigma"
)

// Status is the verdict on a rule.
type Status string

const (
	Broken   Status = "BROKEN"   // can't fire any more
	Degraded Status = "DEGRADED" // can fire, but misses some of what it caught
	Noisy    Status = "NOISY"    // an exclusion stopped working
	Suspect  Status = "SUSPECT"  // something is off, evidence is weak
	Quiet    Status = "QUIET"    // could fire; what it looks for hasn't happened
	Healthy  Status = "HEALTHY"  // every value it needs is in the current logs
	NoData   Status = "NO_DATA"  // too few events to judge
	Skipped  Status = "SKIPPED"  // rule or logsource isn't supported
)

// Order lists statuses from most to least urgent.
var Order = []Status{Broken, Degraded, Noisy, Suspect, NoData, Skipped, Quiet, Healthy}

// MinEvents is the fewest events a segment needs before it is judged.
const MinEvents = 30

const dead = 0.9 // losing this share of matches counts as broken

// Result is the verdict on one rule.
type Result struct {
	Rule    *sigma.Rule
	Status  Status
	Reason  string
	Issues  []*Issue
	Partial bool // part of the rule could not be evaluated
}

// Checker compares two profiles.
type Checker struct {
	Base, Cur *profile.Profile
	scopes    map[string]*scope
	lost      map[string][2]string // lostSelectors by the fields it looked at
	empty     *profile.Segment
}

// New returns a Checker.
func New(base, cur *profile.Profile) *Checker {
	return &Checker{Base: base, Cur: cur, scopes: map[string]*scope{}, lost: map[string][2]string{},
		empty: &profile.Segment{Fields: map[string]*profile.Field{}}}
}

type outcome struct {
	status Status
	issues []*Issue
	seen   bool
}

// Check judges one rule.
func (c *Checker) Check(r *sigma.Rule) Result {
	res := Result{Rule: r}
	if r.Err != nil {
		res.Status, res.Reason = Skipped, r.Err.Error()
		return res
	}
	r.Cond.Walk(false, func(l *sigma.Leaf, _ bool) {
		if l.Op == sigma.OpUnknown || l.Op == sigma.OpKeyword {
			res.Partial = true
		}
	})
	var outs []outcome
	served, thin := false, 0
	for i := range c.Cur.Config.Streams {
		cs := &c.Cur.Config.Streams[i]
		if !cs.Answers(r.Logsource) {
			continue
		}
		served = true
		o, t := c.stream(r, cs)
		outs = append(outs, o...)
		thin += t
	}
	switch {
	case !served:
		res.Status, res.Reason = Skipped, "no stream in the config answers this logsource"
		return res
	case len(outs) == 0:
		res.Status, res.Reason = NoData, fmt.Sprintf("fewer than %d matching events in one of the captures", MinEvents)
		return res
	}
	return combine(res, outs)
}

func combine(res Result, outs []outcome) Result {
	count := map[Status]int{}
	seen, fresh := false, false // fresh: a weak sign of something that changed
	for _, o := range outs {
		count[o.status]++
		seen = seen || o.seen
		if o.status == Suspect {
			for _, is := range o.issues {
				fresh = fresh || is.Cause != NeverPresent
			}
		}
	}
	switch {
	case count[Broken] == len(outs):
		res.Status = Broken
	case count[Broken]+count[Degraded] > 0:
		res.Status = Degraded
	case count[Noisy] > 0:
		res.Status = Noisy
	case count[Suspect] == len(outs) || fresh:
		res.Status = Suspect
	case seen:
		res.Status = Healthy
	default:
		res.Status = Quiet
	}
	if res.Status == Quiet || res.Status == Healthy {
		return res
	}
	dup := map[string]bool{}
	for _, o := range outs {
		if res.Status != Suspect && o.status == Suspect {
			continue
		}
		for _, is := range o.issues {
			k := is.Stream + is.Field + is.Value + string(is.Cause)
			if !dup[k] {
				dup[k] = true
				res.Issues = append(res.Issues, is)
			}
		}
	}
	sort.SliceStable(res.Issues, func(i, j int) bool {
		a, b := res.Issues[i], res.Issues[j]
		if a.Exclusion != b.Exclusion {
			return !a.Exclusion
		}
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		return a.Loss > b.Loss
	})
	return res
}

func tally(p *profile.Profile, name string) *profile.Tally {
	if t := p.Streams[name]; t != nil {
		return t
	}
	return &profile.Tally{Segments: map[string]*profile.Segment{}}
}

// stream judges a rule against every segment of a stream that it could match.
func (c *Checker) stream(r *sigma.Rule, cs *profile.Stream) (outs []outcome, thin int) {
	bs := cs
	for i := range c.Base.Config.Streams {
		if c.Base.Config.Streams[i].Name == cs.Name {
			bs = &c.Base.Config.Streams[i]
		}
	}
	bt, ct := tally(c.Base, cs.Name), tally(c.Cur, cs.Name)
	if ct.Events == 0 {
		return c.darkStream(r, cs, bt), 0
	}
	keys := map[string]bool{}
	for k := range bt.Segments {
		keys[k] = true
	}
	for k := range ct.Segments {
		keys[k] = true
	}
	order := make([]string, 0, len(keys))
	for k := range keys {
		order = append(order, k)
	}
	sort.Strings(order)

	split := ""
	if cs.Split != "" {
		split = c.Cur.Config.Raw(cs, cs.Split)
	}
	gone := []string{}
	for _, k := range order {
		if !c.relevant(r, cs, split, k) {
			continue
		}
		b, g := bt.Segments[k], ct.Segments[k]
		nb, nc := 0, 0
		if b != nil {
			nb = b.Events
		}
		if g != nil {
			nc = g.Events
		}
		switch {
		case nc >= MinEvents && nb >= MinEvents:
			outs = append(outs, c.judge(r, c.scope(cs, bs, k, b, g), split, k))
		case nc >= MinEvents:
			// No baseline for this event type, so there is nothing to compare.
			o := c.judge(r, c.scope(cs, bs, k, c.empty, g), split, k)
			if o.status != Suspect {
				outs = append(outs, o)
			} else {
				thin++
			}
		case nc == 0 && nb >= MinEvents:
			gone = append(gone, k)
		default:
			thin++
		}
	}
	if len(outs) == 0 {
		outs = c.goneSegments(r, cs, bs, bt, ct, split, gone)
	}
	return outs, thin
}

// darkStream handles a stream that produced nothing at all.
func (c *Checker) darkStream(r *sigma.Rule, cs *profile.Stream, bt *profile.Tally) []outcome {
	if bt.Events < MinEvents {
		return nil
	}
	raw := ""
	if cs.Split != "" {
		raw = c.Cur.Config.Raw(cs, cs.Split)
	}
	ok := false
	for k, g := range bt.Segments {
		ok = ok || g.Events >= MinEvents && c.relevant(r, cs, raw, k)
	}
	if !ok {
		return nil
	}
	is := &Issue{Cause: StreamDark, Stream: cs.Name, Loss: 1, Confidence: High,
		Detail: fmt.Sprintf("%s had %d events in the baseline and has none now", cs.Name, bt.Events)}
	if gone, hint := c.lostSelectors(cs); gone != "" {
		is.Stream = "all streams"
		is.Detail = fmt.Sprintf("none of %d events have %s, so the config can't tell what they are", c.Cur.Events, gone)
		is.Hint = hint
		return []outcome{{status: Broken, issues: []*Issue{is}}}
	}
	// A handful of events can stop by chance; a steady flow can't.
	if want := float64(bt.Events) / float64(c.Base.Events) * float64(c.Cur.Events); want < 100 {
		is.Confidence = Low
		return []outcome{{status: Suspect, issues: []*Issue{is}}}
	}
	return []outcome{{status: Broken, issues: []*Issue{is}}}
}

// lostSelectors names the fields a dead stream is recognised by, if no event at
// all has them any more, and where they seem to have gone.
func (c *Checker) lostSelectors(cs *profile.Stream) (gone, hint string) {
	if c.Cur.Unmatched < c.Cur.Events {
		return "", ""
	}
	names := make([]string, 0, len(cs.Match))
	for f := range cs.Match {
		names = append(names, f)
	}
	sort.Strings(names)
	key := strings.Join(names, "\x00")
	if v, ok := c.lost[key]; ok {
		return v[0], v[1]
	}
	defer func() { c.lost[key] = [2]string{gone, hint} }()
	var g, h []string
	for _, f := range names {
		sel := c.Cur.Config.Raw(cs, f)
		if c.Cur.Loose[sel] != nil {
			continue
		}
		g = append(g, sel)
		if old := c.selectorProfile(cs, f); old != nil {
			if to := bestRename(sel, old, nil, c.Cur.Loose); to != "" {
				h = append(h, sel+" -> "+to)
			}
		}
	}
	sort.Strings(g)
	sort.Strings(h)
	return strings.Join(g, " or "), strings.Join(h, ", ")
}

func (c *Checker) selectorProfile(cs *profile.Stream, f string) *profile.Field {
	merged := &profile.Field{Values: map[string]int{}}
	raw := c.Base.Config.Raw(cs, f)
	for _, t := range c.Base.Streams {
		for _, g := range t.Segments {
			if p := g.Fields[raw]; p != nil {
				for v, n := range p.Values {
					merged.Values[v] += n
				}
			}
		}
	}
	if len(merged.Values) == 0 {
		return nil
	}
	return merged
}

// goneSegments handles event types that stopped arriving in a live stream. The
// field that names the event type may itself have been rewritten.
func (c *Checker) goneSegments(r *sigma.Rule, cs, bs *profile.Stream, bt, ct *profile.Tally, split string, gone []string) []outcome {
	if len(gone) == 0 {
		return nil
	}
	if bt.SplitBy != nil && ct.SplitBy != nil {
		braw := c.Base.Config.Raw(bs, bs.Split)
		s := &scope{name: cs.Name, bcfg: c.Base.Config, ccfg: c.Cur.Config, bs: bs, cs: cs,
			b:      &profile.Segment{Events: bt.Events, Fields: map[string]*profile.Field{braw: bt.SplitBy}},
			c:      &profile.Segment{Events: ct.Events, Fields: map[string]*profile.Field{split: ct.SplitBy}},
			shifts: map[string]*Shift{}, hints: map[string]string{}}
		o := c.eval(r, s, func(l *sigma.Leaf) (effect, bool) {
			if c.Cur.Config.Raw(cs, l.Field) != split {
				return effect{seen: true}, true
			}
			return effect{}, false
		})
		if o.status == Broken {
			return []outcome{o}
		}
	}
	n := 0
	for _, k := range gone {
		n += bt.Segments[k].Events
	}
	want := float64(n) / float64(bt.Events) * float64(ct.Events)
	if want < 20 {
		return nil
	}
	return []outcome{{status: Suspect, issues: []*Issue{{Cause: StreamDark, Stream: cs.Name, Field: cs.Split, LogField: split,
		Value: fmt.Sprint(gone[0]), Loss: 1, Confidence: Low,
		Detail: fmt.Sprintf("%s %s had %d events in the baseline and has none now, though the stream is alive", cs.Split, gone[0], n)}}}}
}

func (c *Checker) scope(cs, bs *profile.Stream, k string, b, g *profile.Segment) *scope {
	name := cs.Name
	if k != "" {
		name += "#" + k
	}
	s := c.scopes[name]
	if s == nil {
		s = &scope{name: name, b: b, c: g, bcfg: c.Base.Config, ccfg: c.Cur.Config, bs: bs, cs: cs,
			shifts: map[string]*Shift{}, hints: map[string]string{}}
		c.scopes[name] = s
	}
	return s
}

// relevant reports whether a rule could match events of type k at all.
func (c *Checker) relevant(r *sigma.Rule, cs *profile.Stream, split, k string) bool {
	t, _ := propagate(r.Cond, func(l *sigma.Leaf) (float64, float64) {
		e, ok := c.fixed(cs, split, k, l)
		if !ok {
			return 0, 0
		}
		return e.t, e.f
	})
	return t < dead
}

// fixed resolves leaves whose answer follows from the segment itself: the split
// field, and the fields the stream is selected by.
func (c *Checker) fixed(cs *profile.Stream, split, k string, l *sigma.Leaf) (effect, bool) {
	if l.Op > sigma.OpNumber {
		return effect{}, false
	}
	raw := c.Cur.Config.Raw(cs, l.Field)
	vals := cs.Fixed(raw)
	if split != "" && raw == split {
		if k == profile.Overflow {
			return effect{seen: true}, true
		}
		vals = []string{k}
	}
	if vals == nil {
		return effect{}, false
	}
	n := 0
	for _, v := range vals {
		if l.MatchValue(v) {
			n++
		}
	}
	switch n {
	case 0:
		return effect{t: 1}, true
	case len(vals):
		return effect{f: 1, seen: true}, true
	}
	return effect{seen: true}, true
}

func (c *Checker) judge(r *sigma.Rule, s *scope, split, k string) outcome {
	return c.eval(r, s, func(l *sigma.Leaf) (effect, bool) { return c.fixed(s.cs, split, k, l) })
}

func (c *Checker) eval(r *sigma.Rule, s *scope, fixed func(*sigma.Leaf) (effect, bool)) outcome {
	eff := map[*sigma.Leaf]effect{}
	var o outcome
	firmPos, firmNeg := false, false
	r.Cond.Walk(false, func(l *sigma.Leaf, neg bool) {
		e, ok := fixed(l)
		if !ok {
			e = s.leaf(l)
		}
		eff[l] = e
		if e.issue == nil {
			return
		}
		is := *e.issue
		is.Exclusion = neg
		o.issues = append(o.issues, &is)
		if is.Confidence > Low {
			firmPos = firmPos || !neg
			firmNeg = firmNeg || neg
		}
	})
	loss := func(least Confidence) float64 {
		t, _ := propagate(r.Cond, func(l *sigma.Leaf) (float64, float64) {
			e := eff[l]
			if e.issue != nil && e.issue.Confidence < least {
				return 0, 0
			}
			return e.t, e.f
		})
		return t
	}
	o.seen = seen(r.Cond, false, eff)
	switch {
	case loss(Medium) >= dead:
		o.status = Broken
		o.issues = keep(o.issues, func(i *Issue) bool { return i.Confidence > Low })
	case firmPos:
		o.status = Degraded
		o.issues = keep(o.issues, func(i *Issue) bool { return i.Confidence > Low })
	case firmNeg:
		o.status = Noisy
		o.issues = keep(o.issues, func(i *Issue) bool { return i.Confidence > Low })
	case loss(Low) >= 0.5:
		o.status = Suspect
	default:
		o.status = Healthy
		o.issues = nil
	}
	return o
}

func keep(in []*Issue, f func(*Issue) bool) []*Issue {
	var out []*Issue
	for _, i := range in {
		if f(i) {
			out = append(out, i)
		}
	}
	return out
}

// propagate carries leaf losses up the condition. t is how far the node is from
// ever being true, f from ever being false: AND is as weak as its worst branch,
// OR as strong as its best, NOT swaps the two.
func propagate(n *sigma.Node, leaf func(*sigma.Leaf) (t, f float64)) (t, f float64) {
	switch n.Kind {
	case sigma.KLeaf:
		return leaf(n.Leaf)
	case sigma.KNot:
		t, f = propagate(n.Kids[0], leaf)
		return f, t
	}
	ts, fs := make([]float64, len(n.Kids)), make([]float64, len(n.Kids))
	for i, k := range n.Kids {
		ts[i], fs[i] = propagate(k, leaf)
	}
	sort.Float64s(ts)
	sort.Float64s(fs)
	last := len(ts) - 1
	switch n.Kind {
	case sigma.KAnd:
		return ts[last], fs[0]
	case sigma.KOr:
		return ts[0], fs[last]
	}
	if n.N > len(ts) {
		return 1, 0
	}
	return ts[n.N-1], fs[last-n.N+1]
}

// seen asks whether every value the rule needs has turned up in the current logs,
// each on its own. It separates HEALTHY from QUIET and is not a proof of a match.
func seen(n *sigma.Node, neg bool, eff map[*sigma.Leaf]effect) bool {
	switch n.Kind {
	case sigma.KLeaf:
		return neg || eff[n.Leaf].seen
	case sigma.KNot:
		return seen(n.Kids[0], !neg, eff)
	}
	c := 0
	for _, k := range n.Kids {
		if seen(k, neg, eff) {
			c++
		}
	}
	switch n.Kind {
	case sigma.KAnd:
		return c == len(n.Kids)
	case sigma.KOr:
		return c > 0
	}
	return c >= n.N
}
