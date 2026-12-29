package sigma

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Op is what a leaf does with a field value.
type Op uint8

const (
	OpString   Op = iota // wildcard string match
	OpRegex              // |re
	OpCIDR               // |cidr
	OpNumber             // |gt |gte |lt |lte
	OpNull               // field: null
	OpExists             // |exists
	OpFieldRef           // |fieldref
	OpKeyword            // unbound keyword, searched across the whole event
	OpUnknown            // something this tool can't evaluate
)

// Leaf is one field compared with one value: the smallest unit a rule is made of.
type Leaf struct {
	Field string
	Op    Op
	Raw   string // as written in the rule, for messages
	Pat   Pattern
	Why   string // for OpUnknown

	re     *regexp.Regexp
	cidr   netip.Prefix
	cmp    string
	num    float64
	exists bool
	ref    string
	refFn  func(a, b string) bool
}

// Exists returns the operand of an |exists leaf.
func (l *Leaf) Exists() bool { return l.exists }

// Ref returns the other field named by a |fieldref leaf.
func (l *Leaf) Ref() string { return l.ref }

// Cased reports whether letter case matters to this leaf.
func (l *Leaf) Cased() bool {
	if l.Op == OpRegex {
		return !strings.HasPrefix(l.re.String(), "(?i")
	}
	return l.Op == OpString && l.Pat.cased
}

// MatchValue tests one concrete value. Ops that need the whole event return false.
func (l *Leaf) MatchValue(v string) bool {
	switch l.Op {
	case OpString:
		return l.Pat.Match(v)
	case OpRegex:
		return l.re.MatchString(v)
	case OpCIDR:
		a, err := netip.ParseAddr(v)
		return err == nil && l.cidr.Contains(a.Unmap())
	case OpNumber:
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return false
		}
		switch l.cmp {
		case "gt":
			return n > l.num
		case "gte":
			return n >= l.num
		case "lt":
			return n < l.num
		default:
			return n <= l.num
		}
	}
	return false
}

// MatchLowered is MatchValue for callers that already hold the lowercased value.
func (l *Leaf) MatchLowered(v, low string) bool {
	if l.Op == OpString && !l.Pat.cased {
		return matchToks(l.Pat.toks, low)
	}
	return l.MatchValue(v)
}

// Match tests the leaf against an event.
func (l *Leaf) Match(get func(string) []string, all func(func(string) bool) bool) bool {
	switch l.Op {
	case OpUnknown:
		return false
	case OpKeyword:
		return all(l.Pat.Match)
	}
	vals := get(l.Field)
	switch l.Op {
	case OpNull:
		return len(vals) == 0
	case OpExists:
		return (len(vals) > 0) == l.exists
	case OpFieldRef:
		for _, a := range vals {
			for _, b := range get(l.ref) {
				if l.refFn(strings.ToLower(a), strings.ToLower(b)) {
					return true
				}
			}
		}
		return false
	}
	for _, v := range vals {
		if l.MatchValue(v) {
			return true
		}
	}
	return false
}

func (l *Leaf) String() string {
	if l.Op == OpKeyword {
		return fmt.Sprintf("keyword %q", l.Raw)
	}
	return l.Field + ": " + l.Raw
}

var dashes = []string{"-", "/", "–", "—", "―"}

// buildLeaves compiles one "field|modifiers: value" pair. Several leaves come back
// when a modifier expands into alternatives; they are always joined with OR.
func buildLeaves(key string, val any) (leaves []*Leaf, all, neg bool) {
	parts := strings.Split(key, "|")
	field, mods := parts[0], parts[1:]
	rawVal := fmt.Sprint(val)
	if val == nil {
		rawVal = "null"
	}
	raw := rawVal
	unknown := func(why string) ([]*Leaf, bool, bool) {
		return []*Leaf{{Field: field, Op: OpUnknown, Raw: raw, Why: why}}, all, neg
	}
	var (
		contains, starts, ends, cased, wide, b64, b64off, windash, isRe, isRef bool
		reFlags                                                                string
	)
	for _, m := range mods {
		switch m {
		case "all":
			all = true
		case "neq":
			neg = true
		case "contains":
			contains = true
		case "startswith":
			starts = true
		case "endswith":
			ends = true
		case "cased":
			cased = true
		case "wide", "utf16le":
			wide = true
		case "base64":
			b64 = true
		case "base64offset":
			b64off = true
		case "windash":
			windash = true
		case "re":
			isRe = true
		case "i", "m", "s":
			reFlags += m
		case "fieldref":
			isRef = true
		case "cidr":
			pfx, err := netip.ParsePrefix(strings.TrimSpace(rawVal))
			if err != nil {
				return unknown("invalid CIDR")
			}
			return []*Leaf{{Field: field, Op: OpCIDR, Raw: raw, cidr: pfx.Masked()}}, all, neg
		case "gt", "gte", "lt", "lte":
			n, err := strconv.ParseFloat(rawVal, 64)
			if err != nil {
				return unknown("non-numeric comparison")
			}
			return []*Leaf{{Field: field, Op: OpNumber, Raw: m + " " + raw, cmp: m, num: n}}, all, neg
		case "exists":
			return []*Leaf{{Field: field, Op: OpExists, Raw: "exists=" + raw, exists: strings.EqualFold(rawVal, "true")}}, all, neg
		case "expand":
			return unknown("placeholder needs a value from your pipeline")
		default:
			return unknown("unsupported modifier |" + m)
		}
	}
	if val == nil {
		return []*Leaf{{Field: field, Op: OpNull, Raw: "null"}}, all, neg
	}
	if isRe {
		expr := rawVal
		if reFlags != "" {
			expr = "(?" + reFlags + ")" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return unknown("regex not supported by RE2")
		}
		return []*Leaf{{Field: field, Op: OpRegex, Raw: "/" + raw + "/", re: re}}, all, neg
	}
	if isRef {
		fn := func(a, b string) bool { return a == b }
		switch {
		case contains:
			fn = strings.Contains
		case starts:
			fn = strings.HasPrefix
		case ends:
			fn = strings.HasSuffix
		}
		return []*Leaf{{Field: field, Op: OpFieldRef, Raw: "= field " + raw, ref: rawVal, refFn: fn}}, all, neg
	}

	texts := []string{rawVal}
	if windash {
		texts = windashVariants(rawVal)
	}
	for _, t := range texts {
		pats := []Pattern{parsePattern(t)}
		if wide || b64 || b64off {
			data := []byte(parsePattern(t).Fill())
			if wide {
				data = utf16le(string(data))
			}
			switch {
			case b64off:
				pats = pats[:0]
				for _, s := range base64Offsets(data) {
					pats = append(pats, literalPattern(s))
				}
				cased = true
			case b64:
				pats = []Pattern{literalPattern(base64.StdEncoding.EncodeToString(data))}
				cased = true
			default:
				pats = []Pattern{literalPattern(string(data))}
			}
		}
		for _, p := range pats {
			p = p.withStars(contains || ends, contains || starts)
			if cased {
				p.cased = true
			} else {
				p = p.fold()
			}
			shown := parsePattern(t).withStars(contains || ends, contains || starts).String()
			op := OpString
			if field == "" {
				op, p = OpKeyword, p.withStars(true, true)
			}
			leaves = append(leaves, &Leaf{Field: field, Op: op, Raw: shown, Pat: p})
		}
	}
	return leaves, all, neg
}

func windashVariants(s string) []string {
	idx := -1
	for i := 0; i < len(s); i++ {
		if (s[i] == '-' || s[i] == '/') && (i == 0 || s[i-1] == ' ') {
			idx = i
			break
		}
	}
	if idx < 0 {
		return []string{s}
	}
	out := make([]string, 0, len(dashes))
	for _, d := range dashes {
		out = append(out, s[:idx]+d+s[idx+1:])
	}
	return out
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func base64Offsets(data []byte) []string {
	start := []int{0, 2, 3}
	end := []int{0, -3, -2}
	var out []string
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, i), data...))
		e := len(enc) + end[(len(data)+i)%3]
		if start[i] < e {
			out = append(out, enc[start[i]:e])
		}
	}
	return out
}
