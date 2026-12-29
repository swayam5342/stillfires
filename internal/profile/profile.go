// Package profile summarises logs: for every stream, which fields exist and what
// their values look like.
package profile

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/swayam5342/stillfires/internal/event"
)

const (
	formatVersion = 1
	maxDistinct   = 512  // distinct values counted exactly
	sampleSize    = 400  // values kept per field, drawn evenly from all events
	maxValueLen   = 2048 // longer values are cut in the profile
	maxSegments   = 2000
	Overflow      = "(other)"
)

// Profile is everything the checker knows about one capture of logs.
type Profile struct {
	Version   int               `json:"version"`
	Created   time.Time         `json:"created"`
	Inputs    []string          `json:"inputs"`
	Config    *Config           `json:"config"`
	Events    int               `json:"events"`
	Bad       int               `json:"bad_lines"`
	Unmatched int               `json:"unmatched"`
	Streams   map[string]*Tally `json:"streams"`
	Loose     map[string]*Field `json:"unmatched_fields"` // fields of events no stream took
}

// Tally is one stream. Unsplit streams have a single segment named "".
type Tally struct {
	Events   int                 `json:"events"`
	SplitBy  *Field              `json:"split_field,omitempty"`
	Segments map[string]*Segment `json:"segments"`
}

// Segment is one event type within a stream.
type Segment struct {
	Events int               `json:"events"`
	Fields map[string]*Field `json:"fields"`
}

// Field summarises one field.
type Field struct {
	Present  int            `json:"present"` // events that have the field
	Seen     int            `json:"seen"`    // values, more than Present for arrays
	Numbers  int            `json:"numbers,omitempty"`
	Bools    int            `json:"bools,omitempty"`
	MaxLen   int            `json:"max_len"`
	AtMax    int            `json:"at_max"`
	Overflow bool           `json:"overflow,omitempty"` // more than maxDistinct values
	Values   map[string]int `json:"values"`             // exact counts unless Overflow
	Sample   []string       `json:"sample,omitempty"`   // only kept on Overflow

	rng *rand.Rand
}

func (f *Field) add(name string, vals []event.Value) {
	f.Present++
	for _, v := range vals {
		f.Seen++
		switch v.K {
		case event.Number:
			f.Numbers++
		case event.Bool:
			f.Bools++
		}
		s := v.S
		switch {
		case len(s) > f.MaxLen:
			f.MaxLen, f.AtMax = len(s), 1
		case len(s) == f.MaxLen:
			f.AtMax++
		}
		if len(s) > maxValueLen {
			s = strings.ToValidUTF8(s[:maxValueLen], "")
		}
		if f.Values == nil {
			f.Values = map[string]int{}
		}
		if _, ok := f.Values[s]; ok || len(f.Values) < maxDistinct {
			f.Values[s]++
		} else {
			f.Overflow = true
		}
		// Reservoir sampling, seeded by name so runs are repeatable.
		if len(f.Sample) < sampleSize {
			f.Sample = append(f.Sample, s)
			continue
		}
		if f.rng == nil {
			h := fnv.New64a()
			h.Write([]byte(name))
			f.rng = rand.New(rand.NewSource(int64(h.Sum64())))
		}
		if i := f.rng.Intn(f.Seen); i < sampleSize {
			f.Sample[i] = s
		}
	}
}

// Weighted is a value and how often it was seen.
type Weighted struct {
	V   string
	N   int
	Low string // V in lower case
}

// List returns values with weights: all of them when they were counted exactly,
// otherwise the random sample.
func (f *Field) List() []Weighted {
	if f == nil {
		return nil
	}
	m := f.Values
	if f.Overflow {
		m = map[string]int{}
		for _, s := range f.Sample {
			m[s]++
		}
	}
	out := make([]Weighted, 0, len(m))
	for v, n := range m {
		out = append(out, Weighted{v, n, strings.ToLower(v)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].V < out[j].V
	})
	return out
}

// New starts an empty profile.
func New(c *Config) *Profile {
	return &Profile{Version: formatVersion, Created: time.Now().UTC().Truncate(time.Second), Config: c,
		Streams: map[string]*Tally{}, Loose: map[string]*Field{}}
}

// Add records one event.
func (p *Profile) Add(e event.Event) {
	p.Events++
	s := p.Config.Route(e)
	if s == nil {
		p.Unmatched++
		if p.Unmatched <= 20000 { // enough to suggest renames
			addAll(p.Loose, e)
		}
		return
	}
	t := p.Streams[s.Name]
	if t == nil {
		t = &Tally{Segments: map[string]*Segment{}}
		p.Streams[s.Name] = t
	}
	t.Events++
	key := ""
	if s.Split != "" {
		raw := p.Config.Raw(s, s.Split)
		vals := e[raw]
		if t.SplitBy == nil {
			t.SplitBy = &Field{}
		}
		if len(vals) > 0 {
			t.SplitBy.add(raw, vals)
			key = vals[0].S
		}
		if t.Segments[key] == nil && len(t.Segments) >= maxSegments {
			key = Overflow
		}
	}
	g := t.Segments[key]
	if g == nil {
		g = &Segment{Fields: map[string]*Field{}}
		t.Segments[key] = g
	}
	g.Events++
	addAll(g.Fields, e)
}

func addAll(m map[string]*Field, e event.Event) {
	for k, vals := range e {
		f := m[k]
		if f == nil {
			f = &Field{}
			m[k] = f
		}
		f.add(k, vals)
	}
}

// Finish drops samples that the exact counts make redundant.
func (p *Profile) Finish() {
	trim := func(m map[string]*Field) {
		for _, f := range m {
			if !f.Overflow {
				f.Sample = nil
			}
		}
	}
	trim(p.Loose)
	for _, t := range p.Streams {
		if t.SplitBy != nil && !t.SplitBy.Overflow {
			t.SplitBy.Sample = nil
		}
		for _, g := range t.Segments {
			trim(g.Fields)
		}
	}
}

// Build profiles log files.
func Build(c *Config, paths ...string) (*Profile, error) {
	p := New(c)
	p.Inputs = paths
	for _, path := range paths {
		st, err := event.Read(path, p.Add)
		p.Bad += st.Bad
		if err != nil {
			return nil, err
		}
	}
	p.Finish()
	if p.Events == 0 {
		return nil, fmt.Errorf("no JSON events found in %s", strings.Join(paths, ", "))
	}
	return p, nil
}

// Save writes the profile. Only the owner can read it, because it holds values
// from the logs. A .gz name is compressed.
func (p *Profile) Save(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	var w io.WriteCloser = f
	if strings.HasSuffix(path, ".gz") {
		w = gzip.NewWriter(f)
	}
	err = json.NewEncoder(w).Encode(p)
	if w != f {
		if e := w.Close(); err == nil {
			err = e
		}
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// Load reads a saved profile.
func Load(path string) (*Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		if r, err = gzip.NewReader(f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	var p Profile
	if err := json.NewDecoder(r).Decode(&p); err != nil || p.Config == nil {
		return nil, fmt.Errorf("%s is not a stillfires profile", path)
	}
	if p.Version != formatVersion {
		return nil, fmt.Errorf("%s uses profile format %d, this build reads %d; profile the logs again", path, p.Version, formatVersion)
	}
	return &p, p.Config.prepare()
}
