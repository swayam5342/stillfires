package drift

import (
	"fmt"
	"html"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/swayam5342/stillfires/internal/profile"
)

// Change is a way a field's values were rewritten, inferred by comparing the
// baseline with the current logs.
type Change struct {
	Name string  // "full path to file name"
	Frac float64 // share of values that now arrive in the new form

	strict   bool // the forms are common anyway, so demand proof by replay
	caseOnly bool // only letter case differs
	cut      int  // values are cut at this length; 0 for other changes

	in    func(string) bool   // value is still in the old form
	out   func(string) bool   // value is in the new form
	apply func(string) string // rewrites old to new
}

func has(s string) func(string) bool { return func(v string) bool { return strings.Contains(v, s) } }

func lastSep(v string) int { return strings.LastIndexAny(v, `\/`) }

func singleBackslash(v string) bool {
	return strings.Contains(strings.ReplaceAll(v, `\\`, ""), `\`)
}

func doubledBackslash(v string) bool {
	return strings.Contains(v, `\\`) && !singleBackslash(v)
}

func bare(v string) bool { return v != "" && v != "-" && !strings.ContainsAny(v, `\/@`) }

func hasUpper(v string) bool { return strings.IndexFunc(v, unicode.IsUpper) >= 0 }
func hasLower(v string) bool { return strings.IndexFunc(v, unicode.IsLower) >= 0 }

func parseHex(v string) (*big.Int, bool) { return new(big.Int).SetString(v[2:], 16) }

var (
	// a path with forward slashes, as opposed to a /switch
	reSlashed    = regexp.MustCompile(`^[A-Za-z]:/|[\w)]/[\w .()-]+/[\w(]`)
	reHive       = regexp.MustCompile(`^(HKLM|HKU)\\`)
	reKernelHive = regexp.MustCompile(`(?i)^\\registry\\(machine|user)\\`)
	reLongHive   = regexp.MustCompile(`(?i)^HKEY_(LOCAL_MACHINE|USERS)\\`)
	longHives    = strings.NewReplacer(`HKLM\`, `HKEY_LOCAL_MACHINE\`, `HKU\`, `HKEY_USERS\`)
	shortHives   = strings.NewReplacer(`HKEY_LOCAL_MACHINE\`, `HKLM\`, `HKEY_USERS\`, `HKU\`)
	reWinDir     = regexp.MustCompile(`(?i)^C:\\Windows\\`)
	reEnvDir     = regexp.MustCompile(`(?i)^(%(SystemRoot|windir)%|\\SystemRoot)\\`)
	reHTML       = regexp.MustCompile(`&(quot|amp|lt|gt|#\d+);`)
	reExt        = regexp.MustCompile(`\.[A-Za-z0-9]{1,5}$`)
	reArgs       = regexp.MustCompile(`^("[^"]*"|[^\s"]+)\s+\S`)
	reProgram    = regexp.MustCompile(`^("[^"]*"|[^\s"]+)`)
	hives        = strings.NewReplacer(`HKLM\`, `\REGISTRY\MACHINE\`, `HKU\`, `\REGISTRY\USER\`)
	kernelHives  = strings.NewReplacer(`\REGISTRY\MACHINE\`, `HKLM\`, `\REGISTRY\USER\`, `HKU\`)
)

// catalogue lists the rewrites the checker can recognise and replay.
func catalogue(cur []profile.Weighted) []Change {
	hexWidth, signed := 0, false
	for _, w := range cur {
		if reHex.MatchString(w.V) && len(w.V) > 2 && w.V[2] == '0' && len(w.V)-2 > hexWidth {
			hexWidth = len(w.V) - 2
		}
		if strings.HasPrefix(w.V, "-") && reInt.MatchString(w.V) {
			signed = true
		}
	}
	cs := []Change{
		{Name: "full path to file name", in: isPath,
			out:   func(v string) bool { return v != "" && v != "-" && lastSep(v) < 0 },
			apply: func(v string) string { return v[lastSep(v)+1:] }},
		{Name: `drive path to device path`, in: reDrive.MatchString, out: reDevice.MatchString,
			apply: func(v string) string { return `\Device\HarddiskVolume3` + v[2:] }},
		{Name: `device path to drive path`, in: reDevice.MatchString, out: reDrive.MatchString,
			apply: func(v string) string {
				p := strings.SplitN(strings.TrimPrefix(v, `\`), `\`, 3)
				return `C:\` + p[len(p)-1]
			}},
		{Name: `backslashes to forward slashes`, in: has(`\`),
			out:   func(v string) bool { return reSlashed.MatchString(v) && !strings.Contains(v, `\`) },
			apply: func(v string) string { return strings.ReplaceAll(v, `\`, "/") }},
		{Name: `forward slashes to backslashes`,
			in:    func(v string) bool { return reSlashed.MatchString(v) && !strings.Contains(v, `\`) },
			out:   func(v string) bool { return strings.Contains(v, `\`) && !strings.Contains(v, "/") },
			apply: func(v string) string { return strings.ReplaceAll(v, "/", `\`) }},
		{Name: `backslashes doubled`, in: singleBackslash, out: doubledBackslash,
			apply: func(v string) string { return strings.ReplaceAll(v, `\`, `\\`) }},
		{Name: `doubled backslashes to single`, in: doubledBackslash, out: singleBackslash,
			apply: func(v string) string { return strings.ReplaceAll(v, `\\`, `\`) }},
		{Name: `registry hives to kernel names`, in: reHive.MatchString, out: reKernelHive.MatchString,
			apply: func(v string) string { return hives.Replace(v) }},
		{Name: `kernel registry names to hives`, in: reKernelHive.MatchString, out: reHive.MatchString,
			apply: func(v string) string { return kernelHives.Replace(v) }},
		{Name: `registry hives to long names`, in: reHive.MatchString, out: reLongHive.MatchString,
			apply: func(v string) string { return longHives.Replace(v) }},
		{Name: `long registry names to hives`, in: reLongHive.MatchString, out: reHive.MatchString,
			apply: func(v string) string { return shortHives.Replace(v) }},
		{Name: `C:\Windows to %SystemRoot%`, in: reWinDir.MatchString, out: reEnvDir.MatchString,
			apply: func(v string) string { return `%SystemRoot%` + v[len(`C:\Windows`):] }},
		{Name: `%SystemRoot% to C:\Windows`, in: reEnvDir.MatchString, out: reWinDir.MatchString,
			apply: func(v string) string { return reEnvDir.ReplaceAllLiteralString(v, `C:\Windows\`) }},
		{Name: "full path to folder", strict: true, in: func(v string) bool { return isPath(v) && reExt.MatchString(v) },
			out:   func(v string) bool { return isPath(v) && !reExt.MatchString(v) },
			apply: func(v string) string { return v[:max(lastSep(v), 0)] }},
		{Name: "HTML-escaped", in: func(v string) bool { return strings.ContainsAny(v, `"&<>'`) && !reHTML.MatchString(v) },
			out: reHTML.MatchString, apply: html.EscapeString},
		{Name: "arguments dropped", strict: true, in: reArgs.MatchString,
			out:   func(v string) bool { return v != "" && v != "-" && !reArgs.MatchString(v) },
			apply: func(v string) string { return reProgram.FindString(v) }},
		{Name: "hex to decimal", in: reHex.MatchString, out: reInt.MatchString,
			apply: func(v string) string {
				n, ok := parseHex(v)
				if !ok {
					return v
				}
				if signed && n.BitLen() == 32 {
					return strconv.Itoa(int(int32(uint32(n.Uint64()))))
				}
				return n.String()
			}},
		{Name: "decimal to hex", in: func(v string) bool { return reInt.MatchString(v) && v[0] != '-' && v[0] != '+' },
			out: reHex.MatchString,
			apply: func(v string) string {
				n, _ := new(big.Int).SetString(v, 10)
				return "0x" + fmt.Sprintf("%0*s", hexWidth, n.Text(16))
			}},
		{Name: `DOMAIN\name to name`, in: reDomUser.MatchString, out: bare,
			apply: func(v string) string { return v[lastSep(v)+1:] }},
		{Name: `name to DOMAIN\name`, in: bare, out: reDomUser.MatchString,
			apply: func(v string) string { return `DOMAIN\` + v }},
		{Name: `DOMAIN\name to name@domain`, in: reDomUser.MatchString, out: reEmail.MatchString,
			apply: func(v string) string { i := lastSep(v); return v[i+1:] + "@" + v[:i] }},
		{Name: "letters lowercased", caseOnly: true, in: hasUpper,
			out:   func(v string) bool { return hasLower(v) && !hasUpper(v) },
			apply: strings.ToLower},
		{Name: "letters uppercased", caseOnly: true, in: hasLower,
			out:   func(v string) bool { return hasUpper(v) && !hasLower(v) },
			apply: strings.ToUpper},
	}
	if hexWidth > 0 {
		padded := func(v string) bool { return reHex.MatchString(v) && len(v)-2 == hexWidth }
		cs = append(cs, Change{Name: fmt.Sprintf("hex zero-padded to %d digits", hexWidth),
			in:  func(v string) bool { return reHex.MatchString(v) && len(v)-2 < hexWidth },
			out: func(v string) bool { return padded(v) && v[2] == '0' },
			apply: func(v string) string {
				return v[:2] + strings.Repeat("0", hexWidth-(len(v)-2)) + v[2:]
			}})
	}
	for _, p := range [][2]string{{`"`, `"`}, {`["`, `"]`}, {"[", "]"}, {"{", "}"}, {"'", "'"}, {"(", ")"}} {
		open, end := p[0], p[1]
		wrapped := func(v string) bool {
			return len(v) >= len(open)+len(end) && strings.HasPrefix(v, open) && strings.HasSuffix(v, end)
		}
		plain := func(v string) bool { return v != "" && !wrapped(v) }
		cs = append(cs,
			Change{Name: "wrapped in " + open + end, in: plain, out: wrapped,
				apply: func(v string) string { return open + v + end }},
			Change{Name: open + end + " removed", in: wrapped, out: plain,
				apply: func(v string) string { return v[len(open) : len(v)-len(end)] }})
	}
	return cs
}

const (
	minShare   = 0.10 // smallest rewritten share worth reporting
	novelShare = 0.02 // a form this rare in the baseline counts as new
	minValues  = 10
)

func share(list []profile.Weighted, f func(string) bool) (float64, int) {
	hit, total := 0, 0
	for _, w := range list {
		total += w.N
		if f(w.V) {
			hit += w.N
		}
	}
	if total == 0 {
		return 0, 0
	}
	return float64(hit) / float64(total), hit
}

// measure fills in Frac and reports whether the change really happened.
//
// Ordinary shifts in activity also move these shares, so a partial change only
// counts when the new form was practically absent from the baseline.
func (c *Change) measure(base, cur []profile.Weighted) bool {
	bi, nbi := share(base, c.in)
	bo, _ := share(base, c.out)
	ci, _ := share(cur, c.in)
	co, nco := share(cur, c.out)
	if nbi < minValues || nco < minValues || bi < minShare || co < minShare {
		return false
	}
	rb, rc := bo/(bi+bo), co/(ci+co)
	c.Frac = (rc - rb) / (1 - rb)
	if co-bo < 0.5*(bi-ci) { // the old form left, but not for this new form
		return false
	}
	fresh := 0 // distinct new-form values the baseline never had
	known := map[string]bool{}
	for _, w := range base {
		known[w.V] = true
	}
	for _, w := range cur {
		if !known[w.V] && c.out(w.V) {
			fresh++
		}
	}
	switch {
	case c.strict:
		return c.Frac >= 0.9 && c.replayed(base, cur)
	case c.caseOnly:
		return rb <= 0.5 && c.Frac >= 0.9
	case rb <= novelShare && (c.Frac >= 0.9 || fresh >= 5):
		// One new odd value, like a process called "System", isn't a rollout.
		return c.Frac >= minShare
	case rb <= 0.5 && c.Frac >= 0.97:
		return true
	}
	return rb <= 0.5 && c.Frac >= minShare && c.replayed(base, cur)
}

// replayed looks for stronger proof when both forms were already common: values
// that are new to the field and are exactly what rewriting old ones would give.
func (c *Change) replayed(base, cur []profile.Weighted) bool {
	known, made := map[string]bool{}, map[string]bool{}
	for _, w := range base {
		known[w.V] = true
		if c.in(w.V) {
			made[c.apply(w.V)] = true
		}
	}
	fresh, explained, kinds, total := 0, 0, 0, 0
	for _, w := range cur {
		total += w.N
		if known[w.V] || !c.out(w.V) {
			continue
		}
		fresh += w.N
		if made[w.V] {
			explained += w.N
			kinds++
		}
	}
	return kinds >= 3 && explained >= minValues && float64(explained) >= 0.5*float64(fresh) &&
		float64(explained) >= minShare*float64(total)
}

// affixes looks for text that was added in front of or behind every value, or
// stripped from there. The text is learned from the data.
func affixes(base, cur []profile.Weighted) []Change {
	var out []Change
	bc := classShares(base)
	novel := make([]profile.Weighted, 0, len(cur))
	for _, w := range cur {
		if bc[classOf(w.V)] < novelShare {
			novel = append(novel, w)
		}
	}
	if s, n := share(cur, func(v string) bool { return bc[classOf(v)] < novelShare }); s < minShare || n < minValues {
		novel = cur
	}
	similar := func(list []profile.Weighted, f func(string) string) float64 {
		total, hit := 0, 0.0
		cs := map[string]int{}
		for _, w := range list {
			total += w.N
			cs[classOf(f(w.V))] += w.N
		}
		for k, n := range cs {
			hit += min(bc[k], float64(n)/float64(total))
		}
		return hit
	}
	id := func(v string) string { return v }
	for _, side := range []struct {
		name string
		has  func(v, a string) bool
		cut  func(v string, n int) string
		add  func(v, a string) string
		part func(a string, n int) string
	}{
		{"prefix", strings.HasPrefix, func(v string, n int) string { return v[n:] },
			func(v, a string) string { return a + v }, func(a string, n int) string { return a[:n] }},
		{"suffix", strings.HasSuffix, func(v string, n int) string { return v[:len(v)-n] },
			func(v, a string) string { return v + a }, func(a string, n int) string { return a[len(a)-n:] }},
	} {
		common := commonAffix(novel, side.name == "suffix")
		start, best, bestN := similar(novel, id), 0.0, 0
		if s, _ := share(base, func(v string) bool { return side.has(v, common) }); len(common) >= 2 && s <= novelShare && len(novel) >= 10 {
			start = -1 // many different values share text no old value had
		}
		for n := 1; n <= min(len(common), 40); n++ {
			if s := similar(novel, func(v string) string { return side.cut(v, n) }); s > best+1e-9 {
				best, bestN = s, n
			}
		}
		if bestN == 0 || best < start+0.3 {
			continue
		}
		a := side.part(common, bestN)
		edge := a[len(a)-1] // the character that touches the original value
		if side.name == "suffix" {
			edge = a[0]
		}
		if edge >= '0' && edge <= '9' || edge|0x20 >= 'a' && edge|0x20 <= 'z' {
			continue // values that merely share an ending, like hosts in one domain
		}
		if s, _ := share(base, func(v string) bool { return side.has(v, a) }); s > novelShare {
			continue
		}
		c := Change{Name: fmt.Sprintf("%s %q added", side.name, a),
			in:    func(v string) bool { return v != "" && !side.has(v, a) },
			out:   func(v string) bool { return side.has(v, a) },
			apply: func(v string) string { return side.add(v, a) }}
		if c.measure(base, cur) {
			out = append(out, c)
		}
	}
	return out
}

func commonAffix(list []profile.Weighted, suffix bool) string {
	if len(list) < 3 {
		return ""
	}
	c := list[0].V
	for _, w := range list[1:] {
		n := 0
		for n < len(c) && n < len(w.V) {
			if suffix && c[len(c)-1-n] != w.V[len(w.V)-1-n] || !suffix && c[n] != w.V[n] {
				break
			}
			n++
		}
		if suffix {
			c = c[len(c)-n:]
		} else {
			c = c[:n]
		}
	}
	return c
}

// truncation spots values that now stop dead at one length. A real cut leaves a
// pile of different values at exactly the limit, about as many as used to be longer.
func truncation(b, c *profile.Field, base, cur []profile.Weighted) (Change, bool) {
	n := c.MaxLen
	if n < 8 || c.AtMax < minValues || b.MaxLen <= n {
		return Change{}, false
	}
	long, hit := share(base, func(v string) bool { return len(v) > n })
	pile := float64(c.AtMax) / float64(c.Seen)
	near, _ := share(cur, func(v string) bool { return len(v) < n && len(v) >= n-5 })
	distinct := 0
	for _, w := range cur {
		if len(w.V) == n {
			distinct++
		}
	}
	if hit < minValues || long < 0.03 || distinct < 5 || pile < 0.3*long || pile < near {
		return Change{}, false
	}
	return Change{Name: fmt.Sprintf("values cut at %d characters", n), Frac: long, cut: n,
		in:    func(v string) bool { return len(v) > n },
		out:   func(v string) bool { return len(v) == n },
		apply: func(v string) string { return v[:n] }}, true
}

func classShares(list []profile.Weighted) map[string]float64 {
	m, total := map[string]float64{}, 0.0
	for _, w := range list {
		m[classOf(w.V)] += float64(w.N)
		total += float64(w.N)
	}
	for k := range m {
		m[k] /= total
	}
	return m
}

// Shift is everything that changed about one field's values.
type Shift struct {
	Changes  []Change
	Novel    float64       // share of values in formats the baseline didn't have
	Opaque   float64       // share of values now encoded, hashed or masked
	Vanished bool          // every value that used to be common is gone
	Replaced bool          // none of a small set of values survived
	Lost     map[rune]bool // punctuation most values had, now gone
	Swapped  bool          // and other punctuation, or a new format, took its place
	base     []profile.Weighted
	cur      []profile.Weighted
	bc, cc   map[string]float64
}

func compare(b, c *profile.Field) *Shift {
	s := &Shift{base: b.List(), cur: c.List()}
	s.bc, s.cc = classShares(s.base), classShares(s.cur)
	if b.Seen < minValues || c.Seen < minValues {
		return s
	}
	for _, ch := range catalogue(s.cur) {
		if ch.measure(s.base, s.cur) {
			s.Changes = append(s.Changes, ch)
		}
	}
	if ch, ok := truncation(b, c, s.base, s.cur); ok {
		s.Changes = append(s.Changes, ch)
	}
	if len(s.Changes) == 0 {
		s.Changes = affixes(s.base, s.cur)
	}
	// Apply what we know to the baseline. Whatever still differs is unexplained.
	want := s.base
	if len(s.Changes) > 0 {
		want = make([]profile.Weighted, len(s.base))
		for i, w := range s.base {
			for _, c := range s.Changes {
				if c.in(w.V) {
					w.V = c.apply(w.V)
				}
			}
			want[i] = w
		}
	}
	wc := classShares(want)
	blobs := 0
	for _, w := range s.cur {
		if opaque(classOf(w.V)) {
			blobs++
		}
	}
	for k, v := range s.cc {
		if s.bc[k] < novelShare && wc[k] < novelShare && k != "empty" {
			s.Novel += v
		}
		if s.bc[k] < novelShare && opaque(k) && (blobs >= 5 || k == "masked") {
			s.Opaque += v
		}
	}
	if !b.Overflow && !c.Overflow && len(b.Values) <= 64 && b.Seen >= 5*len(b.Values) && c.Seen >= 30 {
		old := map[string]bool{}
		for v := range b.Values {
			old[strings.ToLower(v)] = true
		}
		kept, _ := share(s.cur, func(v string) bool { return old[strings.ToLower(v)] })
		s.Replaced = kept <= 0.05
	}
	s.Vanished = len(s.Changes) == 0 && vanished(b, c)
	if b.Seen >= 30 && c.Seen >= 30 {
		s.Lost = lostRunes(want, s.cur, 0.5, 0.02)
		// Rewriting puts something in place of what it removes. If nothing new
		// turned up, the mix of events probably just shifted.
		s.Swapped = s.Novel >= 0.5 || len(lostRunes(s.cur, want, 0.5, 0.1)) > 0
	}
	return s
}

// vanished is the catch-all for rewrites nobody thought of. Most fields repeat
// themselves: the same programs, users and paths turn up every day. If all of
// the regulars disappear at once, something rewrote them.
func vanished(b, c *profile.Field) bool {
	now := map[string]bool{}
	for v := range c.Values {
		now[strings.ToLower(v)] = true
	}
	for _, v := range c.Sample {
		now[strings.ToLower(v)] = true
	}
	kinds, mass, kept := 0, 0, 0
	for v, n := range b.Values {
		// Scripts and stack traces never repeat for long, so they prove nothing.
		if n < 5 || len(v) > 260 || strings.Contains(v, "\n") || classOf(v) == "empty" {
			continue
		}
		kinds++
		mass += n
		if now[strings.ToLower(v)] {
			kept += n
		}
	}
	return kinds >= 5 && c.Seen >= 50 && float64(mass) >= 0.4*float64(b.Seen) && float64(kept) <= 0.02*float64(mass)
}

// lostRunes returns punctuation found in at least `from` of the values in base and
// at most `to` of those in cur.
func lostRunes(base, cur []profile.Weighted, from, to float64) map[rune]bool {
	count := func(list []profile.Weighted) (map[rune]float64, float64) {
		m, total := map[rune]float64{}, 0.0
		for _, w := range list {
			if classOf(w.V) == "empty" {
				continue
			}
			seen := map[rune]bool{}
			for _, r := range w.V {
				if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !seen[r] {
					seen[r] = true
					m[r] += float64(w.N)
				}
			}
			total += float64(w.N)
		}
		return m, total
	}
	b, nb := count(base)
	c, nc := count(cur)
	if nb < 30 || nc < 30 {
		return nil
	}
	var out map[rune]bool
	for r, n := range b {
		if n/nb >= from && c[r]/nc <= to {
			if out == nil {
				out = map[rune]bool{}
			}
			out[r] = true
		}
	}
	return out
}
