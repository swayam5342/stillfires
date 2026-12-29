package sigma

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Kind is the type of a condition tree node.
type Kind uint8

const (
	KLeaf Kind = iota
	KAnd
	KOr
	KNot
	KAtLeast // N of ...
)

// Node is a rule's condition with every selection inlined.
type Node struct {
	Kind Kind
	Kids []*Node
	Leaf *Leaf
	N    int
}

func join(k Kind, kids []*Node) *Node {
	if len(kids) == 1 {
		return kids[0]
	}
	return &Node{Kind: k, Kids: kids}
}

// Eval runs the condition, with leaf deciding each leaf.
func (n *Node) Eval(leaf func(*Leaf) bool) bool {
	switch n.Kind {
	case KLeaf:
		return leaf(n.Leaf)
	case KNot:
		return !n.Kids[0].Eval(leaf)
	case KAnd:
		for _, k := range n.Kids {
			if !k.Eval(leaf) {
				return false
			}
		}
		return true
	case KOr:
		for _, k := range n.Kids {
			if k.Eval(leaf) {
				return true
			}
		}
		return false
	}
	c := 0
	for _, k := range n.Kids {
		if k.Eval(leaf) {
			c++
		}
	}
	return c >= n.N
}

// Walk visits every leaf. negated is true for leaves under an odd number of NOTs.
func (n *Node) Walk(negated bool, f func(l *Leaf, negated bool)) {
	if n.Kind == KLeaf {
		f(n.Leaf, negated)
		return
	}
	if n.Kind == KNot {
		negated = !negated
	}
	for _, k := range n.Kids {
		k.Walk(negated, f)
	}
}

func buildSelection(v any) (*Node, error) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var kids []*Node
		for _, k := range keys {
			kids = append(kids, buildField(k, x[k]))
		}
		if len(kids) == 0 {
			return nil, fmt.Errorf("empty selection")
		}
		return join(KAnd, kids), nil
	case []any:
		var kids []*Node
		for _, e := range x {
			if _, ok := e.(map[string]any); ok {
				k, err := buildSelection(e)
				if err != nil {
					return nil, err
				}
				kids = append(kids, k)
			} else {
				kids = append(kids, buildField("", e))
			}
		}
		if len(kids) == 0 {
			return nil, fmt.Errorf("empty selection")
		}
		return join(KOr, kids), nil
	default:
		return buildField("", x), nil
	}
}

func buildField(key string, v any) *Node {
	vals, ok := v.([]any)
	if !ok {
		vals = []any{v}
	}
	var kids []*Node
	all, neg := false, false
	for _, e := range vals {
		ls, a, n := buildLeaves(key, e)
		all, neg = all || a, neg || n
		alt := make([]*Node, len(ls))
		for i, l := range ls {
			alt[i] = &Node{Kind: KLeaf, Leaf: l}
		}
		kids = append(kids, join(KOr, alt))
	}
	if len(kids) == 0 { // "field: []" can never match
		return &Node{Kind: KLeaf, Leaf: &Leaf{Field: key, Op: OpUnknown, Raw: "[]", Why: "empty value list"}}
	}
	kind := KOr
	if all {
		kind = KAnd
	}
	n := join(kind, kids)
	if neg {
		n = &Node{Kind: KNot, Kids: []*Node{n}}
	}
	return n
}

type condParser struct {
	toks []string
	pos  int
	sel  map[string]*Node
}

func parseCondition(s string, sel map[string]*Node) (*Node, error) {
	if strings.Contains(s, "|") {
		return nil, fmt.Errorf("aggregation conditions are not supported")
	}
	s = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s)
	p := &condParser{toks: strings.Fields(s), sel: sel}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in condition", p.toks[p.pos])
	}
	return n, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) or() (*Node, error)  { return p.binary("or", KOr, p.and) }
func (p *condParser) and() (*Node, error) { return p.binary("and", KAnd, p.unary) }

func (p *condParser) binary(word string, k Kind, next func() (*Node, error)) (*Node, error) {
	n, err := next()
	if err != nil {
		return nil, err
	}
	kids := []*Node{n}
	for strings.EqualFold(p.peek(), word) {
		p.pos++
		if n, err = next(); err != nil {
			return nil, err
		}
		kids = append(kids, n)
	}
	return join(k, kids), nil
}

func (p *condParser) unary() (*Node, error) {
	t := p.peek()
	p.pos++
	switch {
	case t == "":
		return nil, fmt.Errorf("condition ends too early")
	case strings.EqualFold(t, "not"):
		n, err := p.unary()
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KNot, Kids: []*Node{n}}, nil
	case t == "(":
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing ) in condition")
		}
		p.pos++
		return n, nil
	case strings.EqualFold(p.peek(), "of"):
		p.pos++
		target := p.peek()
		p.pos++
		return p.quantifier(t, target)
	}
	n, ok := p.sel[t]
	if !ok {
		return nil, fmt.Errorf("condition refers to unknown selection %q", t)
	}
	return n, nil
}

func (p *condParser) quantifier(count, target string) (*Node, error) {
	var names []string
	for name := range p.sel {
		ok := false
		if strings.EqualFold(target, "them") {
			ok = !strings.HasPrefix(name, "_")
		} else {
			ok, _ = path.Match(target, name)
		}
		if ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%q matches no selection", target)
	}
	sort.Strings(names)
	kids := make([]*Node, len(names))
	for i, name := range names {
		kids[i] = p.sel[name]
	}
	if strings.EqualFold(count, "all") {
		return join(KAnd, kids), nil
	}
	if strings.EqualFold(count, "any") {
		return join(KOr, kids), nil
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("bad quantifier %q", count)
	}
	if n == 1 {
		return join(KOr, kids), nil
	}
	return &Node{Kind: KAtLeast, N: n, Kids: kids}, nil
}
