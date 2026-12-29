package sigma

import (
	"strings"
	"unicode/utf8"
)

// Pattern is a Sigma string: literal text mixed with * and ? wildcards.
type Pattern struct {
	toks  []tok
	cased bool
}

type tokKind uint8

const (
	lit tokKind = iota
	star
	quest
)

type tok struct {
	kind tokKind
	s    string
}

// parsePattern follows pySigma's escaping rules: a backslash escapes only *, ?
// and another backslash. Before any other character it is an ordinary backslash.
func parsePattern(s string) Pattern {
	var p Pattern
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			p.toks = append(p.toks, tok{lit, b.String()})
			b.Reset()
		}
	}
	esc := false
	for _, r := range s {
		switch {
		case esc:
			if r != '*' && r != '?' && r != '\\' {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
			esc = false
		case r == '\\':
			esc = true
		case r == '*':
			flush()
			if n := len(p.toks); n == 0 || p.toks[n-1].kind != star {
				p.toks = append(p.toks, tok{kind: star})
			}
		case r == '?':
			flush()
			p.toks = append(p.toks, tok{kind: quest})
		default:
			b.WriteRune(r)
		}
	}
	if esc {
		b.WriteByte('\\')
	}
	flush()
	return p
}

func literalPattern(s string) Pattern {
	if s == "" {
		return Pattern{}
	}
	return Pattern{toks: []tok{{lit, s}}}
}

func (p Pattern) withStars(before, after bool) Pattern {
	t := append([]tok(nil), p.toks...)
	if before && (len(t) == 0 || t[0].kind != star) {
		t = append([]tok{{kind: star}}, t...)
	}
	if after && (len(t) == 0 || t[len(t)-1].kind != star) {
		t = append(t, tok{kind: star})
	}
	return Pattern{toks: t, cased: p.cased}
}

func (p Pattern) fold() Pattern {
	t := make([]tok, len(p.toks))
	for i, x := range p.toks {
		t[i] = tok{x.kind, strings.ToLower(x.s)}
	}
	return Pattern{toks: t, cased: false}
}

// Match reports whether v matches. Sigma strings ignore case unless |cased is set.
func (p Pattern) Match(v string) bool {
	if !p.cased {
		v = strings.ToLower(v)
	}
	return matchToks(p.toks, v)
}

func matchToks(t []tok, v string) bool {
	for i := 0; i < len(t); i++ {
		switch t[i].kind {
		case lit:
			if !strings.HasPrefix(v, t[i].s) {
				return false
			}
			v = v[len(t[i].s):]
		case quest:
			if v == "" {
				return false
			}
			_, n := utf8.DecodeRuneInString(v)
			v = v[n:]
		case star:
			rest := t[i+1:]
			if len(rest) == 0 {
				return true
			}
			if rest[0].kind == lit {
				if len(rest) == 1 {
					return strings.HasSuffix(v, rest[0].s)
				}
				for {
					j := strings.Index(v, rest[0].s)
					if j < 0 {
						return false
					}
					if matchToks(rest[1:], v[j+len(rest[0].s):]) {
						return true
					}
					v = v[j+1:]
				}
			}
			for {
				if matchToks(rest, v) {
					return true
				}
				if v == "" {
					return false
				}
				_, n := utf8.DecodeRuneInString(v)
				v = v[n:]
			}
		}
	}
	return v == ""
}

// Literals returns the literal chunks of the pattern.
func (p Pattern) Literals() []string {
	var out []string
	for _, t := range p.toks {
		if t.kind == lit {
			out = append(out, t.s)
		}
	}
	return out
}

// Anchors reports whether the pattern is pinned to the start and end of the value.
func (p Pattern) Anchors() (start, end bool) {
	if len(p.toks) == 0 {
		return true, true
	}
	return p.toks[0].kind != star, p.toks[len(p.toks)-1].kind != star
}

// Fill builds one concrete value matching the pattern. Each * becomes empty and
// each ? becomes "x".
func (p Pattern) Fill() string {
	var b strings.Builder
	for _, t := range p.toks {
		switch t.kind {
		case lit:
			b.WriteString(t.s)
		case quest:
			b.WriteByte('x')
		}
	}
	return b.String()
}

func (p Pattern) String() string {
	var b strings.Builder
	for _, t := range p.toks {
		switch t.kind {
		case lit:
			b.WriteString(t.s)
		case star:
			b.WriteByte('*')
		case quest:
			b.WriteByte('?')
		}
	}
	return b.String()
}
