package event

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func read(t *testing.T, name, body string) ([]Event, Stats) {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(name, ".gz") {
		z := gzip.NewWriter(f)
		z.Write([]byte(body))
		z.Close()
	} else {
		f.WriteString(body)
	}
	f.Close()
	var out []Event
	st, err := Read(p, func(e Event) { out = append(out, e) })
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out, st
}

func TestFormats(t *testing.T) {
	for name, body := range map[string]string{
		"lines.json":      `{"a":1}` + "\n" + `{"a":2}` + "\n",
		"noeol.json":      `{"a":1}` + "\n" + `{"a":2}`,
		"crlf.json":       `{"a":1}` + "\r\n" + `{"a":2}` + "\r\n",
		"bom.json":        "\xef\xbb\xbf" + `{"a":1}` + "\n" + `{"a":2}`,
		"array.json":      `[{"a":1},{"a":2}]`,
		"pretty.json":     "[\n {\n  \"a\": 1\n },\n {\"a\": 2}\n]\n",
		"concat.json":     "{\n \"a\": 1\n}\n{\n \"a\": 2\n}",
		"cloudtrail.json": `{"Records":[{"a":1},{"a":2}]}`,
		"lines.json.gz":   `{"a":1}` + "\n" + `{"a":2}` + "\n",
	} {
		evs, st := read(t, name, body)
		if len(evs) != 2 || st.Bad != 0 || evs[0].Get("a")[0] != "1" || evs[1].Get("a")[0] != "2" {
			t.Errorf("%s: %v %+v", name, evs, st)
		}
	}
}

func TestBadLinesAreCounted(t *testing.T) {
	evs, st := read(t, "x.json", "{\"a\":1}\nnot json\n{\"a\":\n42\n{\"a\":2}\n")
	if len(evs) != 2 || st.Bad != 3 {
		t.Errorf("events %d, bad %d", len(evs), st.Bad)
	}
	if evs, _ := read(t, "empty.json", ""); len(evs) != 0 {
		t.Errorf("empty file gave %d events", len(evs))
	}
}

func TestOrderSurvivesParallelParsing(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		b.WriteString(`{"i":` + strconv.Itoa(i) + "}\n")
	}
	evs, _ := read(t, "big.json", b.String())
	for i, e := range evs {
		if e.Get("i")[0] != strconv.Itoa(i) {
			t.Fatalf("event %d is %v", i, e)
		}
	}
	if len(evs) != 5000 {
		t.Fatalf("%d events", len(evs))
	}
}

func TestFlatten(t *testing.T) {
	e, _ := read(t, "x.json", `{"a":{"b":[1,2],"c":null},"big":9223372036854775807,"ok":true}`)
	if got := e[0].Get("a.b"); len(got) != 2 {
		t.Errorf("array: %v", got)
	}
	if e[0].Get("a.c") != nil {
		t.Error("null should count as absent")
	}
	if e[0].Get("big")[0] != "9223372036854775807" {
		t.Errorf("large number lost digits: %v", e[0].Get("big"))
	}
}
