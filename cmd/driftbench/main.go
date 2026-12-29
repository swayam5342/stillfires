// Command driftbench measures stillfires against real data.
//
// It damages one field of a real log capture, then asks stillfires which rules
// broke. The right answers come from SigmaHQ's regression events: a rule truly
// broke if its known true-positive event, damaged the same way, stops matching.
// stillfires never sees those events.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/swayam5342/stillfires/internal/drift"
	"github.com/swayam5342/stillfires/internal/event"
	"github.com/swayam5342/stillfires/internal/profile"
	"github.com/swayam5342/stillfires/internal/sigma"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) > 1 && os.Args[1] == "sample" {
		sample(os.Args[2:])
		return
	}
	sigmaDir := flag.String("sigma", "", "checkout of SigmaHQ/sigma")
	basePath := flag.String("baseline", "", "baseline events (windows-flat)")
	curPath := flag.String("current", "", "later events (windows-flat)")
	show := flag.Bool("v", false, "print every miss and false BROKEN")
	only := flag.String("only", "", "run mutations whose name contains this")
	skip := flag.Bool("tuning-only", false, "leave out the final holdout")
	flag.Parse()

	cfg, err := profile.LoadConfig("windows-flat")
	must(err)
	rules, err := sigma.Load(glob(*sigmaDir, "rules*")...)
	must(err)
	var win []*sigma.Rule
	byID := map[string]*sigma.Rule{}
	for _, r := range rules {
		byID[r.ID] = r
		if r.Logsource["product"] == "windows" {
			win = append(win, r)
		}
	}
	base, err := profile.Build(cfg, *basePath)
	must(err)
	cur := readAll(*curPath)
	tps := loadTPs(filepath.Join(*sigmaDir, "regression_data"), byID)

	fmt.Printf("rules: %d for Windows; baseline %d events; current %d events\n\n", len(win), base.Events, len(cur))
	controls(cfg, base, cur, win, *show)

	fmt.Printf("\nDamage one field, compare with ground truth\n%-34s %6s %7s %10s %8s %8s %6s   %s\n", "mutation", "broke", "caught", "as BROKEN", "suspect", "missed", "catch", "false BROKEN / unharmed")
	var known, unseen, fresh score
	for _, m := range mutations() {
		if !strings.Contains(m.name, *only) || *skip && m.final {
			continue
		}
		s := run(cfg, base, cur, tps, m, *show)
		if s.broke+s.fine == 0 {
			continue
		}
		s.print(m.name)
		switch {
		case m.final:
			fresh.add(s)
		case m.heldOut:
			unseen.add(s)
		default:
			known.add(s)
		}
	}
	fmt.Println()
	known.print("ALL: kinds in the catalogue")
	unseen.print("ALL: not in it, used for tuning")
	fresh.print("ALL: not in it, never tuned on")
}

type score struct{ broke, caught, broken, suspect, missed, fine, falseBroken int }

func (s *score) add(o score) {
	s.broke += o.broke
	s.caught += o.caught
	s.broken += o.broken
	s.suspect += o.suspect
	s.missed += o.missed
	s.fine += o.fine
	s.falseBroken += o.falseBroken
}

func (s *score) print(name string) {
	catch := "-"
	if s.broke > 0 {
		catch = fmt.Sprintf("%.0f%%", 100*float64(s.caught)/float64(s.broke))
	}
	fmt.Printf("%-34s %6d %7d %10d %8d %8d %6s   %d / %d\n", name, s.broke, s.caught, s.broken, s.suspect, s.missed, catch, s.falseBroken, s.fine)
}

// controls compares undamaged logs. Anything reported here is a false alarm or a
// real difference between the two captures.
func controls(cfg *profile.Config, base *profile.Profile, cur []event.Event, rules []*sigma.Rule, show bool) {
	report := func(name string, b, c *profile.Profile) {
		ck := drift.New(b, c)
		n := map[drift.Status]int{}
		var bad []string
		for _, r := range rules {
			res := ck.Check(r)
			n[res.Status]++
			if show && (res.Status == drift.Broken || res.Status == drift.Degraded || res.Status == drift.Noisy) {
				is := res.Issues[0]
				bad = append(bad, fmt.Sprintf("  %-8s %-60.60s %s [%s] %s -> %s", res.Status, r.Title, is.Detail, is.Value, is.Before, is.After))
			}
		}
		judged := len(rules) - n[drift.NoData] - n[drift.Skipped]
		fmt.Printf("%-34s judged %d:", name, judged)
		for _, s := range drift.Order {
			fmt.Printf(" %s=%d", s, n[s])
		}
		fmt.Println()
		for _, l := range bad {
			fmt.Println(l)
		}
	}
	fmt.Println("No damage")
	a, b := profile.New(cfg), profile.New(cfg)
	for i, e := range cur {
		if i%2 == 0 {
			a.Add(e)
		} else {
			b.Add(e)
		}
	}
	a.Finish()
	b.Finish()
	report("same capture, split in two", a, b)
	c := profile.New(cfg)
	for _, e := range cur {
		c.Add(e)
	}
	c.Finish()
	report("baseline day vs current day", base, c)
}

type tp struct {
	rule *sigma.Rule
	ev   event.Event
}

func match(r *sigma.Rule, e event.Event) bool {
	return r.Cond.Eval(func(l *sigma.Leaf) bool {
		return l.Match(e.Get, func(f func(string) bool) bool {
			for _, vs := range e {
				for _, v := range vs {
					if f(v.S) {
						return true
					}
				}
			}
			return false
		})
	})
}

func loadTPs(dir string, rules map[string]*sigma.Rule) []tp {
	var out []tp
	files, miss := 0, 0
	must(filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".json" {
			return err
		}
		r := rules[strings.TrimSuffix(filepath.Base(p), ".json")]
		if r == nil || r.Err != nil {
			return nil
		}
		files++
		hit := false
		_, err = event.Read(p, func(e event.Event) {
			if hit {
				return
			}
			if f := flat(e); match(r, f) {
				hit = true
				out = append(out, tp{r, f})
			}
		})
		if !hit {
			miss++
			fmt.Printf("engine check: %s does not match its own sample\n", r.Title)
		}
		return err
	}))
	fmt.Printf("engine check: %d of %d rules match their SigmaHQ sample event\n", files-miss, files)
	return out
}

// flat moves evtx-style fields to the top level, as NXLog does.
func flat(e event.Event) event.Event {
	out := event.Event{}
	for k, v := range e {
		switch {
		case strings.HasPrefix(k, "Event.EventData."):
			out[strings.TrimPrefix(k, "Event.EventData.")] = v
		case strings.HasPrefix(k, "Event.System."):
			k = strings.TrimPrefix(k, "Event.System.")
			if k == "Provider.#attributes.Name" {
				k = "Provider_Name"
			}
			out[strings.TrimSuffix(k, ".#text")] = v
		default:
			out[k] = v
		}
	}
	return out
}

func run(cfg *profile.Config, base *profile.Profile, cur []event.Event, tps []tp, m mutation, show bool) score {
	p := profile.New(cfg)
	for i, e := range cur {
		if !m.half || i%2 == 0 {
			e = m.damage(e)
		}
		p.Add(e)
	}
	p.Finish()
	ck := drift.New(base, p)
	var s score
	for _, t := range tps {
		uses := false
		t.rule.Cond.Walk(false, func(l *sigma.Leaf, _ bool) { uses = uses || m.fields[l.Field] })
		if !uses {
			continue
		}
		res := ck.Check(t.rule)
		if res.Status == drift.NoData || res.Status == drift.Skipped {
			continue
		}
		if match(t.rule, m.damage(t.ev)) {
			s.fine++
			if res.Status == drift.Broken {
				s.falseBroken++
				if show {
					fmt.Printf("  FALSE  %-60.60s %s [%s]\n", t.rule.Title, res.Issues[0].Detail, res.Issues[0].Value)
				}
			}
			continue
		}
		s.broke++
		if res.Status == drift.Broken {
			s.broken++
		}
		switch res.Status {
		case drift.Broken, drift.Degraded, drift.Noisy:
			s.caught++
		case drift.Suspect:
			s.suspect++
		default:
			s.missed++
			if show {
				fmt.Printf("  MISSED %-60.60s said %s\n", t.rule.Title, res.Status)
			}
		}
	}
	return s
}

// sample shrinks a large windows-flat capture, keeping at most -cap events of
// each type, spread evenly through the file.
func sample(args []string) {
	fl := flag.NewFlagSet("sample", flag.ExitOnError)
	limit := fl.Int("cap", 3000, "events to keep per channel and event ID")
	fl.Parse(args)
	if fl.NArg() != 2 {
		log.Fatal("usage: driftbench sample [-cap N] in.json out.json")
	}
	type key struct{ ch, id string }
	each := func(f func(k key, line []byte)) {
		in, err := os.Open(fl.Arg(0))
		must(err)
		defer in.Close()
		sc := bufio.NewScanner(in)
		sc.Buffer(nil, 64<<20)
		for sc.Scan() {
			var h struct {
				Channel string
				EventID json.Number
			}
			if json.Unmarshal(sc.Bytes(), &h) == nil {
				f(key{strings.ToLower(h.Channel), h.EventID.String()}, sc.Bytes())
			}
		}
		must(sc.Err())
	}
	total, pos := map[key]int{}, map[key]int{}
	each(func(k key, _ []byte) { total[k]++ })
	out, err := os.Create(fl.Arg(1))
	must(err)
	w := bufio.NewWriter(out)
	each(func(k key, line []byte) {
		i, n := pos[k], total[k]
		pos[k]++
		if n <= *limit || (i+1)**limit/n > i**limit/n {
			w.Write(line)
			w.WriteByte('\n')
		}
	})
	must(w.Flush())
	must(out.Close())
}

func readAll(path string) []event.Event {
	var out []event.Event
	_, err := event.Read(path, func(e event.Event) { out = append(out, e) })
	must(err)
	return out
}

func glob(dir, pat string) []string {
	m, err := filepath.Glob(filepath.Join(dir, pat))
	must(err)
	sort.Strings(m)
	if len(m) == 0 {
		log.Fatalf("no rules under %q", dir)
	}
	return m
}

func must(err error) {
	if err != nil {
		log.Fatal("driftbench: ", err)
	}
}
