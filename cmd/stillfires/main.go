// Command stillfires tells you which Sigma rules went quiet because the logs
// changed, not because nothing happened.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/swayam5342/stillfires/internal/drift"
	"github.com/swayam5342/stillfires/internal/profile"
	"github.com/swayam5342/stillfires/internal/report"
	"github.com/swayam5342/stillfires/internal/sigma"
)

var version = "dev"

const usage = `stillfires finds Sigma rules that went quiet because the logs changed,
not because nothing happened.

  stillfires init    [-preset NAME]                      print a config to start from
  stillfires profile [-config C] -o FILE LOGS...         summarise logs into a profile
  stillfires check   -baseline B -current P RULES...     compare profiles, judge the rules
  stillfires version

Logs are JSON: one event per line, an array, or CloudTrail Records. .gz works,
and - reads standard input. Run any command with -h for its options.

Exit codes: 0 fine, 1 findings at or above -fail-on, 2 the check could not run.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	code, err := 0, error(nil)
	switch args := os.Args[2:]; os.Args[1] {
	case "init":
		err = initCmd(args)
	case "profile":
		err = profileCmd(args)
	case "check":
		code, err = checkCmd(args)
	case "version", "-version", "--version":
		fmt.Println("stillfires", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q; run stillfires help", os.Args[1])
	}
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "stillfires:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard) // main prints errors, once
	f.Usage = func() {}
	return f
}

func parse(f *flag.FlagSet, args []string, synopsis string) error {
	err := f.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Printf("usage: stillfires %s %s\n\n", f.Name(), synopsis)
		f.SetOutput(os.Stdout)
		f.PrintDefaults()
	}
	return err
}

func initCmd(args []string) error {
	f := flags("init")
	name := f.String("preset", "windows-flat", "one of "+strings.Join(profile.Presets(), ", "))
	if err := parse(f, args, "[-preset NAME] > stillfires.yml"); err != nil {
		return err
	}
	b, ok := profile.PresetText(*name)
	if !ok {
		return fmt.Errorf("no preset %q; choose from %s", *name, strings.Join(profile.Presets(), ", "))
	}
	_, err := os.Stdout.Write(b)
	return err
}

func profileCmd(args []string) error {
	f := flags("profile")
	cfgName := f.String("config", "windows-flat", "config file or preset name")
	out := f.String("o", "", "where to write the profile (.json or .json.gz)")
	if err := parse(f, args, "[-config C] -o FILE LOGS..."); err != nil {
		return err
	}
	if *out == "" || f.NArg() == 0 {
		return errors.New("profile needs -o FILE and at least one log file")
	}
	cfg, err := profile.LoadConfig(*cfgName)
	if err != nil {
		return err
	}
	p, err := profile.Build(cfg, f.Args()...)
	if err != nil {
		return err
	}
	if err := p.Save(*out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "profiled %d events in %d streams -> %s\n", p.Events, len(p.Streams), *out)
	if p.Bad > 0 {
		fmt.Fprintf(os.Stderr, "warning: skipped %d lines that aren't JSON objects\n", p.Bad)
	}
	if p.Unmatched*2 > p.Events {
		fmt.Fprintf(os.Stderr, "warning: %d of %d events match no stream; is -config right for these logs?\n", p.Unmatched, p.Events)
	}
	return nil
}

func checkCmd(args []string) (int, error) {
	f := flags("check")
	basePath := f.String("baseline", "", "profile from when the rules were known to work")
	curPath := f.String("current", "", "profile of recent logs")
	format := f.String("format", "text", "text, json or sarif")
	out := f.String("o", "", "write the report here instead of standard output")
	failOn := f.String("fail-on", "degraded", "exit 1 at this severity or worse: broken, degraded, noisy, suspect or never")
	all := f.Bool("all", false, "list every rule, not just the ones with findings")
	if err := parse(f, args, "-baseline B -current P RULES..."); err != nil {
		return 2, err
	}
	if *basePath == "" || *curPath == "" || f.NArg() == 0 {
		return 2, errors.New("check needs -baseline, -current and at least one rule file or folder")
	}
	limit, ok := map[string]int{"never": -1, "broken": 0, "degraded": 1, "noisy": 2, "suspect": 3}[*failOn]
	if !ok {
		return 2, fmt.Errorf("-fail-on %q is not broken, degraded, noisy, suspect or never", *failOn)
	}
	write, ok := map[string]func(io.Writer, *report.Report) error{"text": report.Text, "json": report.JSON, "sarif": report.SARIF}[*format]
	if !ok {
		return 2, fmt.Errorf("-format %q is not text, json or sarif", *format)
	}
	base, err := profile.Load(*basePath)
	if err != nil {
		return 2, err
	}
	cur, err := profile.Load(*curPath)
	if err != nil {
		return 2, err
	}
	rules, err := sigma.Load(f.Args()...)
	if err != nil {
		return 2, err
	}
	if len(rules) == 0 {
		return 2, fmt.Errorf("no Sigma rules under %s", strings.Join(f.Args(), ", "))
	}
	ck := drift.New(base, cur)
	rep := &report.Report{Version: version, Base: base, Cur: cur, All: *all}
	code, judged := 0, 0
	for _, r := range rules {
		res := ck.Check(r)
		if res.Status != drift.Skipped && res.Status != drift.NoData {
			judged++
		}
		rep.Results = append(rep.Results, res)
		for i, s := range drift.Order {
			if s == res.Status && i <= limit {
				code = 1
			}
		}
	}
	w := io.Writer(os.Stdout)
	if *out != "" {
		file, err := os.Create(*out)
		if err != nil {
			return 2, err
		}
		defer file.Close()
		w = file
	}
	if err := write(w, rep); err != nil {
		return 2, err
	}
	if judged == 0 { // a green build that checked nothing would be worse than a red one
		return 2, errors.New("none of the rules could be judged; check that both profiles use the right -config and hold enough events")
	}
	return code, nil
}
