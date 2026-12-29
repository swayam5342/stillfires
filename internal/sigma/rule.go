// Package sigma parses Sigma rules into condition trees and matches them to events.
package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/goccy/go-yaml"
)

// Rule is one parsed Sigma rule. If Err is set the rule could not be analysed.
type Rule struct {
	ID        string
	Title     string
	Level     string
	Status    string
	File      string
	Logsource map[string]string // category, product, service
	Cond      *Node
	Err       error
}

type rawRule struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Level       string         `yaml:"level"`
	Status      string         `yaml:"status"`
	Logsource   map[string]any `yaml:"logsource"`
	Detection   map[string]any `yaml:"detection"`
	Correlation any            `yaml:"correlation"`
	Filter      any            `yaml:"filter"`
}

// Load reads every .yml or .yaml rule under the given files and directories.
func Load(paths ...string) ([]*Rule, error) {
	var out []*Rule
	for _, root := range paths {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ext := strings.ToLower(filepath.Ext(p))
			if d.IsDir() || (ext != ".yml" && ext != ".yaml") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out = append(out, Parse(b, p)...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Parse reads the rules in one YAML file. Documents that aren't rules are ignored.
func Parse(b []byte, file string) []*Rule {
	var out []*Rule
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var r rawRule
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			first, _, _ := strings.Cut(err.Error(), "\n")
			return append(out, &Rule{File: file, Title: filepath.Base(file), Err: fmt.Errorf("invalid YAML: %s", first)})
		}
		if r.Detection == nil && r.Correlation == nil {
			continue
		}
		rule := &Rule{ID: r.ID, Title: r.Title, Level: r.Level, Status: r.Status, File: file, Logsource: map[string]string{}}
		for _, k := range []string{"category", "product", "service"} {
			if v, ok := r.Logsource[k]; ok && v != nil {
				rule.Logsource[k] = strings.ToLower(fmt.Sprint(v))
			}
		}
		if r.Correlation != nil {
			rule.Err = errors.New("correlation rules are not supported")
		} else {
			rule.Cond, rule.Err = compile(r.Detection)
		}
		out = append(out, rule)
	}
}

func compile(det map[string]any) (*Node, error) {
	sel := map[string]*Node{}
	for name, v := range det {
		if name == "condition" || name == "timeframe" {
			continue
		}
		n, err := buildSelection(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		sel[name] = n
	}
	var conds []string
	switch c := det["condition"].(type) {
	case string:
		conds = []string{c}
	case []any:
		for _, e := range c {
			conds = append(conds, fmt.Sprint(e))
		}
	default:
		return nil, errors.New("rule has no condition")
	}
	var kids []*Node
	for _, c := range conds {
		n, err := parseCondition(c, sel)
		if err != nil {
			return nil, err
		}
		kids = append(kids, n)
	}
	return join(KOr, kids), nil
}
