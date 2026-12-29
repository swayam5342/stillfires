package drift

import (
	"strings"

	"github.com/swayam5342/stillfires/internal/profile"
)

// rename looks for a field that appeared as this one vanished and holds the same
// kind of values.
func (s *scope) rename(field string, old *profile.Field) string {
	if h, ok := s.hints[field]; ok {
		return h
	}
	h := bestRename(s.bcfg.Raw(s.bs, field), old, s.b.Fields, s.c.Fields)
	if h == s.ccfg.Raw(s.cs, field) {
		h = ""
	}
	s.hints[field] = h
	return h
}

func bestRename(oldName string, old *profile.Field, before, after map[string]*profile.Field) string {
	best, name := 0.0, ""
	ol := old.List()
	oc := classShares(ol)
	vocab := map[string]bool{}
	for _, w := range ol {
		vocab[strings.ToLower(w.V)] = true
	}
	for cand, f := range after {
		if was := before[cand]; was != nil && was.Present*4 > f.Present {
			continue // it was already there
		}
		cl := f.List()
		vals := 0.0
		for k, v := range classShares(cl) {
			vals += min(v, oc[k])
		}
		now := map[string]bool{}
		for _, w := range cl {
			now[w.Low] = true
		}
		// Both ways round, or a field of SYSTEM users passes for a channel name.
		overlap, _ := share(cl, func(v string) bool { return vocab[strings.ToLower(v)] })
		back, _ := share(ol, func(v string) bool { return now[strings.ToLower(v)] })
		overlap = min(overlap, back)
		score := 0.35*nameLike(oldName, cand) + 0.15*vals + 0.5*overlap
		if score > best || score == best && cand < name {
			best, name = score, cand
		}
	}
	if best < 0.38 {
		return ""
	}
	return name
}

func norm(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("._- @#", r) {
			return -1
		}
		return r
	}, strings.ToLower(s))
}

func nameLike(a, b string) float64 {
	last := func(s string) string { return norm(s[strings.LastIndexByte(s, '.')+1:]) }
	na, nb := norm(a), norm(b)
	switch {
	case na == nb || last(a) == last(b):
		return 1
	case strings.HasSuffix(nb, last(a)) || strings.HasSuffix(na, last(b)):
		return 0.8
	}
	// Shared character pairs, for names like CommandLine and process.command_line.
	pairs := func(s string) map[string]bool {
		m := map[string]bool{}
		for i := 0; i+2 <= len(s); i++ {
			m[s[i:i+2]] = true
		}
		return m
	}
	pa, pb := pairs(last(a)), pairs(last(b))
	both := 0
	for k := range pa {
		if pb[k] {
			both++
		}
	}
	if len(pa)+len(pb) == 0 {
		return 0
	}
	return 0.8 * 2 * float64(both) / float64(len(pa)+len(pb))
}
