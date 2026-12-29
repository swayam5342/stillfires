# stillfires

![A fire burns beside a lookout tower at night. The telephone line to the ranger station has snapped.](docs/banner.svg)

A fire lookout who never calls is good news, unless the phone line is down.

Sigma rules have the same problem. A log shipper upgrade renames a field, or starts sending
`mshta.exe` instead of `C:\Windows\System32\mshta.exe`, and a rule that wants `\mshta.exe` never
matches again. It still loads. It still runs. Nothing errors. If the rule was watching for something
rare, it was silent before too.

stillfires compares old logs with new ones and tells you which rules got cut off.

**[See it happen](https://github.swayam.li/stillfires/)**, or **[download it](https://github.com/swayam5342/stillfires/releases/latest)**
for Windows, macOS or Linux. With Go 1.23 or later:

```sh
go install github.com/swayam5342/stillfires/cmd/stillfires@latest
```

## Break something safely first

The repo has two small captures of the same made-up network, before and after its logs changed. From
a clone:

```sh
stillfires profile -o baseline.json examples/baseline.jsonl
stillfires profile -o current.json  examples/current.jsonl
stillfires check -baseline baseline.json -current current.json examples/rules
```

Part of what comes back:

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

Neither capture contains `mshta.exe`. That rule has never fired in its life, and stillfires still
knows it can't. `Encoded PowerShell Command` has never fired either, but it could, so it is only QUIET.

## How it knows

It doesn't wait for a real fire. It works out how each field was rewritten between the two captures,
takes a value the rule should catch, rewrites it the same way, and checks whether the rule still
matches. If no such value was ever logged, it makes one from the rule's own pattern.

Every rule ends up with one of these:

- **BROKEN**: can't fire on the current logs.
- **DEGRADED**: can fire, but misses some of what it used to catch.
- **NOISY**: an exclusion stopped working, so expect false alarms.
- **SUSPECT**: something looks off, but the evidence is weak.
- **QUIET**: could fire. What it looks for hasn't happened.
- **HEALTHY**: every value it needs is in the current logs, though not necessarily in one event.
- **NO_DATA**: fewer than 30 events of the right type in one of the captures.
- **SKIPPED**: a kind of rule it doesn't support, or no logs that match the rule's logsource.

## Now your own logs

**Pick a config.** It says what your logs call each Sigma field. There are presets for `windows-flat`
(NXLog style), `windows-winlogbeat7`, `windows-winlogbeat6`, `windows-evtx` and `cloudtrail`. For
anything else, start from the closest one and edit it:

```sh
stillfires init -preset windows-winlogbeat7 > stillfires.yml
```

Use the same mapping your SIEM uses. Get this wrong and you'll be grading the config, not the SIEM.

**Profile twice.** Once on logs from a time you trust, once on recent ones, both with
`-config stillfires.yml`. A day of each is a good start. It reads JSON, one event per line; arrays,
`.gz` files and standard input (`-`) work too.

**Check your rules.** Add `-all` to list every rule, `-format json` for scripts, or `-format sarif`
for GitHub code scanning. In CI, exit code `0` means fine, `1` means it found something at or above
`-fail-on` (`degraded` unless you change it), and `2` means it couldn't run or couldn't judge a single
rule.

> [!WARNING]
> Profiles hold real values from your logs, such as command lines and user names. Don't commit them.
> They are written readable by you only, except on Windows, where they get the permissions of the
> folder they are saved in.

## How often it's wrong

I damaged one field of a real log capture in 44 different ways and asked which rules broke. SigmaHQ
supplied the answers: each of its rules comes with an event that should trigger it, so I damaged that
event the same way and looked at whether the rule still matched. stillfires never saw those events.

| The change was | Rules broken | Caught | Suspect | Missed |
|---|---|---|---|---|
| in its catalogue | 1,131 | 99% | 0% | 1% |
| new to it, then used for tuning | 1,689 | 83% | 10% | 7% |
| **never tuned on** | **643** | **46%** | **15%** | **39%** |

The last row is the honest one for surprises. Trust it with the usual pipeline changes, and expect it
to catch fewer than half of the strange ones. "Caught" means BROKEN, DEGRADED or NOISY.

It rarely cries wolf. In 6,803 checks where the rule still matched, it never said BROKEN. Comparing two
undamaged days across 2,531 rules gave 17 SUSPECT and nothing worse. But those logs came from a small
lab, and a real network is messier. [All the numbers are here](docs/benchmark.txt).

## What it can't do

- It judges the Sigma rule, not the SPL, KQL or EQL your SIEM made from it.
- QUIET doesn't mean a rule is good, only that no log change explains the silence.
- It can't compare two different networks. They differ for innocent reasons and you'll get nonsense.
- It can't see a change that arrived before your baseline, because the broken logs look normal to it.
- Correlation rules and `| count()` are skipped. Keyword searches, `|expand` placeholders and regexes
  that RE2 can't compile are assumed to work, and JSON output marks those rules `partly_evaluated`.

If it misses something on your logs, [tell me](https://github.com/swayam5342/stillfires/issues). A
made-up event that shows the change is enough. Please don't send real logs.

MIT licensed.
