// Package event reads JSON logs and flattens each event into dotted field names.
package event

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Kind is the JSON type a value had before it was turned into a string.
type Kind uint8

const (
	String Kind = iota
	Number
	Bool
)

// Value is one scalar from an event.
type Value struct {
	S string
	K Kind
}

// Event maps dotted field names to values. Arrays give a field several values.
// Null fields are left out, which is how Sigma treats them.
type Event map[string][]Value

// Get returns a field's values as strings.
func (e Event) Get(name string) []string {
	vs := e[name]
	if len(vs) == 0 {
		return nil
	}
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.S
	}
	return out
}

// Flatten converts decoded JSON into an Event.
func Flatten(obj map[string]any) Event {
	e := make(Event, len(obj))
	flatten(e, "", obj)
	return e
}

func flatten(e Event, key string, v any) {
	switch x := v.(type) {
	case nil:
	case map[string]any:
		for k, c := range x {
			if key != "" {
				k = key + "." + k
			}
			flatten(e, k, c)
		}
	case []any:
		for _, c := range x {
			flatten(e, key, c)
		}
	case string:
		e[key] = append(e[key], Value{x, String})
	case json.Number:
		e[key] = append(e[key], Value{x.String(), Number})
	case bool:
		e[key] = append(e[key], Value{strconv.FormatBool(x), Bool})
	}
}

// Stats counts what a read saw.
type Stats struct {
	Events, Bad int
}

func open(path string) (io.ReadCloser, error) {
	if path == "-" {
		return io.NopCloser(os.Stdin), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return f, nil
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return struct {
		io.Reader
		io.Closer
	}{z, f}, nil
}

// Read streams every event in a file ("-" is stdin, .gz is decompressed). It takes
// one JSON object per line, a JSON array, concatenated objects, or a CloudTrail
// {"Records": [...]} wrapper. fn is called in input order from one goroutine.
func Read(path string, fn func(Event)) (Stats, error) {
	var st Stats
	rc, err := open(path)
	if err != nil {
		return st, err
	}
	defer rc.Close()
	br := bufio.NewReaderSize(rc, 1<<20)
	if bom, _ := br.Peek(3); bytes.Equal(bom, []byte{0xEF, 0xBB, 0xBF}) {
		br.Discard(3)
	}
	first, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return st, err
	}
	emit := func(evs []Event) {
		for _, e := range evs {
			st.Events++
			fn(e)
		}
	}
	if evs, ok := decode(first); ok && !bytes.HasPrefix(bytes.TrimSpace(first), []byte("[")) || len(bytes.TrimSpace(first)) > 2 && looksLikeLine(first) {
		if ok {
			emit(evs)
		} else {
			st.Bad++
		}
		err = readLines(br, &st, emit)
		return st, err
	}
	dec := json.NewDecoder(io.MultiReader(bytes.NewReader(first), br))
	dec.UseNumber()
	for {
		var v any
		if err := dec.Decode(&v); errors.Is(err, io.EOF) {
			return st, nil
		} else if err != nil {
			return st, fmt.Errorf("%s: %w", path, err)
		}
		emit(toEvents(v))
	}
}

// looksLikeLine tells a damaged first JSONL line from pretty-printed JSON.
func looksLikeLine(b []byte) bool {
	b = bytes.TrimSpace(b)
	return b[0] == '{' && b[len(b)-1] == '}'
}

func toEvents(v any) []Event {
	switch x := v.(type) {
	case map[string]any:
		if recs, ok := x["Records"].([]any); ok && len(x) == 1 {
			return toEvents(recs)
		}
		return []Event{Flatten(x)}
	case []any:
		var out []Event
		for _, c := range x {
			if m, ok := c.(map[string]any); ok {
				out = append(out, Flatten(m))
			}
		}
		return out
	}
	return nil
}

func decode(line []byte) ([]Event, bool) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	evs := toEvents(v)
	return evs, evs != nil
}

type batch struct {
	lines [][]byte
	evs   []Event
	bad   int
	done  chan struct{}
}

// readLines parses lines on every core but hands events back in order, so
// profiles come out identical from run to run.
func readLines(br *bufio.Reader, st *Stats, emit func([]Event)) error {
	workers := runtime.GOMAXPROCS(0)
	work := make(chan *batch, workers*2)
	order := make(chan *batch, workers*4)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := range work {
				for _, l := range b.lines {
					if evs, ok := decode(l); ok {
						b.evs = append(b.evs, evs...)
					} else {
						b.bad++
					}
				}
				b.lines = nil
				close(b.done)
			}
		}()
	}
	var readErr error
	go func() {
		cur := &batch{done: make(chan struct{})}
		send := func() {
			order <- cur
			work <- cur
			cur = &batch{done: make(chan struct{})}
		}
		for {
			l, err := br.ReadBytes('\n')
			if len(bytes.TrimSpace(l)) > 0 {
				if cur.lines = append(cur.lines, l); len(cur.lines) == 256 {
					send()
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					readErr = err
				}
				break
			}
		}
		if len(cur.lines) > 0 {
			send()
		}
		close(work)
		close(order)
	}()
	for b := range order {
		<-b.done
		st.Bad += b.bad
		emit(b.evs)
	}
	wg.Wait()
	return readErr
}
