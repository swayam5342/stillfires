# stillfires

Finds Sigma rules that went quiet because the logs changed, not because nothing happened.

A shipper upgrade renames a field, or a parser starts sending `cmd.exe` instead of
`C:\Windows\System32\cmd.exe`. The rule still loads and still runs. It just never matches again,
and nothing reports an error. stillfires compares two captures of your logs and tells you which
rules that happened to.

[Website](https://github.swayam.li/stillfires/) | [Download](https://github.com/swayam5342/stillfires/releases/latest)

## Install

Download a build for Windows, macOS or Linux from the
[latest release](https://github.com/swayam5342/stillfires/releases/latest), or use Go 1.23 or later:

```sh
go install github.com/swayam5342/stillfires/cmd/stillfires@latest
```

## Try it

From a clone of this repository, with Go 1.23 or later:

```sh
go build ./cmd/stillfires

./stillfires profile -o baseline.json examples/baseline.jsonl
./stillfires profile -o current.json  examples/current.jsonl
./stillfires check -baseline baseline.json -current current.json examples/rules
```

```
WHAT CHANGED
     2 rules  sysmon/process_creation: Image: full path to file name (100% of values)
     1 rule   sysmon/process_creation: OriginalFileName was in 100% of events and is now in none of 240
              looks renamed to process.pe.original_file_name

BROKEN
  Office Starts Mshta [high]
    examples/rules/mshta_from_office.yml
    - needs Image: *\mshta.exe
      Image: full path to file name (100% of values) (medium confidence)
        for example  C:\Windows\System32\mshta.exe
        now arrives  mshta.exe
```

Neither capture contains `mshta.exe`. The rule had never fired, and it is still reported,
because it no longer could. `Encoded PowerShell Command` has never fired either, but it still
could, so it is QUIET and stays out of the findings.

## Verdicts

| Verdict | Meaning |
|---|---|
| BROKEN | Can't fire on the current logs |
| DEGRADED | Can fire, but misses some of what it used to catch |
| NOISY | An exclusion stopped working, so expect false positives |
| SUSPECT | Something looks off, but the evidence is weak |
| QUIET | Could fire. What it looks for hasn't happened |
| HEALTHY | Every value it needs is in the current logs (each on its own, not necessarily in one event) |
| NO_DATA | Fewer than 30 events of the right type in one of the captures |
| SKIPPED | Unsupported rule, or no stream answers its logsource |

## Use it on your logs

1. **Pick a config.** It says how Sigma field names map to yours, and which events answer which
   logsource. Presets: `windows-flat` (NXLog style), `windows-winlogbeat7`, `windows-winlogbeat6`,
   `windows-evtx`, `cloudtrail`. For anything else, start from one and edit it:

   ```sh
   ./stillfires init -preset windows-winlogbeat7 > stillfires.yml
   ```

   The mapping must be the one your SIEM really uses. If it differs, the verdicts describe the
   config and not your SIEM.

2. **Profile a period when detections worked**, then profile recent logs with the same command.
   Logs are JSON, one event per line; arrays, `.gz` and standard input (`-`) also work. A day of
   each is a good start.

3. **Check your rules.** `-format json` is for scripts and `-format sarif` for GitHub code
   scanning. `-all` lists every rule.

Exit codes: `0` fine, `1` findings at or above `-fail-on` (default `degraded`), `2` the check
couldn't run or couldn't judge a single rule.

**Profiles contain values from your logs**, such as command lines and user names. They are
written readable by you only, except on Windows, where they get the permissions of the folder they
are saved in. Don't commit them.

## How well it works

I damaged one field of a real log capture in 44 ways and asked which rules broke. The answers come
from SigmaHQ: each rule's known true-positive event is damaged the same way, and the rule is
broken if it stops matching. stillfires never sees those events.

| Kind of change | Rules broken | Caught | Suspect | Missed |
|---|---|---|---|---|
| In the built-in catalogue | 1,131 | 99% | 0% | 1% |
| Not in it at first, later used for tuning | 1,689 | 83% | 10% | 7% |
| **Never tuned on** | **643** | **46%** | **15%** | **39%** |

- **False alarms:** none of 6,803 checks called a rule BROKEN when its event still matched. With
  no damage, comparing two different days gave 0 BROKEN, DEGRADED or NOISY across 2,531 rules, and
  17 SUSPECT.
- **Expect the last row for surprises.** It is reliable on the usual pipeline changes, and
  catches about half of the strange ones.
- "Caught" means BROKEN, DEGRADED or NOISY. A rule served by two log sources is often DEGRADED,
  because the other source still works.
- The logs come from a small lab. A real network is messier, so expect more false alarms there.

Full table in [docs/benchmark.txt](docs/benchmark.txt).

## Limits

- It judges the Sigma rule, not the SPL, KQL or EQL your SIEM runs after conversion.
- QUIET doesn't mean the rule is good, only that no log change explains the silence.
- Compare the same environment over time. Two different networks differ for innocent reasons and
  will produce false findings.
- Keyword searches, `|expand` placeholders and regexes that RE2 can't compile are treated as working;
  JSON output marks those rules `partly_evaluated`. Correlation rules and `| count()` are skipped.
- A change that arrived before your baseline is invisible, because the baseline looks normal.
