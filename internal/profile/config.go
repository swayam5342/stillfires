package profile

import (
	"embed"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/swayam5342/stillfires/internal/event"
)

//go:embed presets/*
var presetFS embed.FS

// Config says how Sigma names relate to the logs.
type Config struct {
	Schema  Schema   `yaml:"schema" json:"schema"`
	Streams []Stream `yaml:"streams" json:"streams"`
}

// Schema maps Sigma field names to log field names.
type Schema struct {
	Prefix string            `yaml:"prefix" json:"prefix"`
	Fields map[string]string `yaml:"fields" json:"fields,omitempty"`
}

// Stream is one kind of event and the Sigma logsources it answers.
type Stream struct {
	Name       string              `yaml:"name" json:"name"`
	Logsources []map[string]string `yaml:"logsources" json:"logsources"`
	Match      map[string]any      `yaml:"match" json:"match,omitempty"`
	Split      string              `yaml:"split" json:"split,omitempty"`
	Fields     map[string]string   `yaml:"fields" json:"fields,omitempty"`

	sel []selector
}

type selector struct {
	raw  string
	vals []string
}

// Presets lists the built-in configs.
func Presets() []string {
	return []string{"windows-flat", "windows-winlogbeat7", "windows-winlogbeat6", "windows-evtx", "cloudtrail"}
}

// PresetText returns the YAML of a built-in config.
func PresetText(name string) ([]byte, bool) {
	if b, err := presetFS.ReadFile("presets/" + name + ".yml"); err == nil && name != "windows-streams" {
		return b, true
	}
	hdr, err := presetFS.ReadFile("presets/" + name + ".hdr")
	if err != nil {
		return nil, false
	}
	body, err := presetFS.ReadFile("presets/windows-streams.yml")
	return append(hdr, body...), err == nil
}

// LoadConfig reads a preset by name, or a YAML file.
func LoadConfig(name string) (*Config, error) {
	b, ok := PresetText(name)
	if !ok {
		var err error
		if b, err = os.ReadFile(name); err != nil {
			return nil, fmt.Errorf("config %q is neither a file nor a preset (%s)", name, strings.Join(Presets(), ", "))
		}
	}
	var c Config
	if err := yaml.UnmarshalWithOptions(b, &c, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("config %s: %w", name, err)
	}
	return &c, c.prepare()
}

func (c *Config) prepare() error {
	if len(c.Streams) == 0 {
		return fmt.Errorf("config has no streams")
	}
	seen := map[string]bool{}
	for i := range c.Streams {
		s := &c.Streams[i]
		if s.Name == "" || seen[s.Name] {
			return fmt.Errorf("stream %d needs a unique name", i+1)
		}
		if len(s.Logsources) == 0 {
			return fmt.Errorf("stream %s has no logsources", s.Name)
		}
		seen[s.Name] = true
		s.sel = nil
		for f, v := range s.Match {
			sel := selector{raw: c.Raw(s, f)}
			vals, ok := v.([]any)
			if !ok {
				vals = []any{v}
			}
			for _, x := range vals {
				sel.vals = append(sel.vals, strings.ToLower(scalar(x)))
			}
			s.sel = append(s.sel, sel)
		}
		sort.Slice(s.sel, func(a, b int) bool { return s.sel[a].raw < s.sel[b].raw })
	}
	return nil
}

// scalar prints a value the same way before and after a trip through JSON.
func scalar(v any) string {
	if f, ok := v.(float64); ok && f == float64(int64(f)) {
		return fmt.Sprint(int64(f))
	}
	return fmt.Sprint(v)
}

// Raw returns the log field that holds a Sigma field in this stream.
func (c *Config) Raw(s *Stream, field string) string {
	if s != nil {
		if r, ok := s.Fields[field]; ok {
			field = r
		}
	}
	if r, ok := c.Schema.Fields[field]; ok {
		return r
	}
	return c.Schema.Prefix + field
}

// Route returns the first stream that takes the event, or nil.
func (c *Config) Route(e event.Event) *Stream {
next:
	for i := range c.Streams {
		s := &c.Streams[i]
		for _, sel := range s.sel {
			if !sel.match(e[sel.raw]) {
				continue next
			}
		}
		return s
	}
	return nil
}

// Fixed returns the only values a log field can have in this stream, taken from
// the stream's match block, or nil if the block says nothing about it.
func (s *Stream) Fixed(raw string) []string {
	for _, sel := range s.sel {
		if sel.raw == raw {
			return sel.vals
		}
	}
	return nil
}

func (s selector) match(vals []event.Value) bool {
	for _, v := range vals {
		for _, want := range s.vals {
			if strings.EqualFold(v.S, want) {
				return true
			}
		}
	}
	return false
}

// Answers reports whether the stream serves a rule's logsource: every key the
// rule sets must have the same value in one of the stream's logsources.
func (s *Stream) Answers(rule map[string]string) bool {
	if len(rule) == 0 {
		return false
	}
next:
	for _, ls := range s.Logsources {
		for k, v := range rule {
			if ls[k] != v {
				continue next
			}
		}
		return true
	}
	return false
}
