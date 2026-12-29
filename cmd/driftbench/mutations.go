package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"net/url"
	"path"
	"strings"

	"github.com/swayam5342/stillfires/internal/event"
)

// mutation is one way a pipeline change can damage a field. These are written
// separately from the checker's own catalogue so the test isn't circular, and
// heldOut ones have no counterpart in that catalogue.
type mutation struct {
	name    string
	fields  map[string]bool
	value   func(string) string // rewrites values
	rename  string              // or moves the field; "" with nil value drops it
	half    bool                // only every second event, like a part-finished rollout
	heldOut bool
	final   bool
}

func (m mutation) damage(e event.Event) event.Event {
	out := make(event.Event, len(e))
	for k, vs := range e {
		switch {
		case !m.fields[k]:
			out[k] = vs
		case m.value != nil:
			nv := make([]event.Value, len(vs))
			for i, v := range vs {
				nv[i] = event.Value{S: m.value(v.S), K: v.K}
			}
			out[k] = nv
		case m.rename != "":
			out[m.rename+strings.ToLower(k)] = vs
		}
	}
	return out
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

func mutations() []mutation {
	paths := "Image ParentImage ImageLoaded SourceImage TargetImage TargetFilename NewProcessName ParentProcessName ProcessName"
	base := func(v string) string { return v[strings.LastIndex(v, `\`)+1:] }
	afterDrive := func(to string) func(string) string {
		return func(v string) string {
			if len(v) > 2 && v[1] == ':' && v[2] == '\\' {
				return to + v[2:]
			}
			return v
		}
	}
	table := func(kv ...string) func(string) string {
		return func(v string) string {
			for i := 0; i < len(kv); i += 2 {
				if strings.EqualFold(kv[i], v) {
					return kv[i+1]
				}
			}
			return v
		}
	}
	registry := func(v string) string {
		v = strings.Replace(v, `HKLM\`, `\REGISTRY\MACHINE\`, 1)
		return strings.Replace(v, `HKU\`, `\REGISTRY\USER\`, 1)
	}
	return []mutation{
		{name: "rename paths", fields: set(paths), rename: "process."},
		{name: "rename CommandLine", fields: set("CommandLine"), rename: "process."},
		{name: "drop OriginalFileName", fields: set("OriginalFileName")},
		{name: "drop Hashes", fields: set("Hashes")},
		{name: "paths: file name only", fields: set(paths), value: base},
		{name: "paths: file name only, half", fields: set(paths), value: base, half: true},
		{name: "paths: device paths", fields: set(paths), value: afterDrive(`\Device\HarddiskVolume2`)},
		{name: "paths: forward slashes", fields: set(paths + " TargetObject"), value: func(v string) string { return strings.ReplaceAll(v, `\`, "/") }},
		{name: "paths: forward slashes, half", fields: set(paths + " TargetObject"), half: true, value: func(v string) string { return strings.ReplaceAll(v, `\`, "/") }},
		{name: "paths: escaped twice", fields: set(paths + " TargetObject"), value: func(v string) string { return strings.ReplaceAll(v, `\`, `\\`) }},
		{name: "paths: quoted", fields: set(paths), value: func(v string) string { return `"` + v + `"` }},
		{name: "paths: lowercased", fields: set(paths), value: strings.ToLower},
		{name: "CommandLine: cut at 64", fields: set("CommandLine"), value: func(v string) string { return v[:min(64, len(v))] }},
		{name: "CommandLine: lowercased", fields: set("CommandLine"), value: strings.ToLower},
		{name: "GrantedAccess: decimal", fields: set("GrantedAccess"), value: func(v string) string {
			if n, ok := new(big.Int).SetString(strings.TrimPrefix(v, "0x"), 16); ok {
				return n.String()
			}
			return v
		}},
		{name: "User: domain removed", fields: set("User"), value: base},
		{name: "paths: vendor prefix", fields: set(paths), value: func(v string) string { return "file:" + v }},

		{name: "TargetObject: kernel hives", fields: set("TargetObject"), value: registry},
		{name: "IntegrityLevel: SIDs", heldOut: true, fields: set("IntegrityLevel ParentIntegrityLevel"),
			value: table("Low", "S-1-16-4096", "Medium", "S-1-16-8192", "High", "S-1-16-12288", "System", "S-1-16-16384")},
		{name: "EventType: snake case", heldOut: true, fields: set("EventType"),
			value: table("SetValue", "registry_value_set", "CreateKey", "registry_key_created", "DeleteValue", "registry_value_deleted", "DeleteKey", "registry_key_deleted")},
		{name: "paths: percent-encoded", heldOut: true, fields: set(paths), value: url.QueryEscape},
		{name: "paths: drive letter lost", heldOut: true, fields: set(paths), value: afterDrive("")},
		{name: "paths: masked", heldOut: true, fields: set(paths), value: func(string) string { return "[REDACTED]" }},
		{name: "CommandLine: base64", heldOut: true, fields: set("CommandLine"),
			value: func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }},
		{name: "CommandLine: argv as JSON", heldOut: true, fields: set("CommandLine"), value: func(v string) string {
			b, _ := json.Marshal(strings.Fields(v))
			return string(b)
		}},
		{name: "CommandLine: spaces to +", heldOut: true, fields: set("CommandLine"), value: func(v string) string { return strings.ReplaceAll(v, " ", "+") }},

		// The next ten were the second holdout. The first score on them, before they
		// were used for tuning, was 40% of 990 broken rules caught.
		{name: "paths: %SystemRoot%", heldOut: true, fields: set(paths), value: func(v string) string {
			if len(v) > 11 && strings.EqualFold(v[:11], `C:\Windows\`) {
				return `%SystemRoot%\` + v[11:]
			}
			return v
		}},
		{name: "paths: SHA-256", heldOut: true, fields: set(paths), value: func(v string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(v))) }},
		{name: "paths: folder only", heldOut: true, fields: set(paths), value: func(v string) string { return v[:max(0, strings.LastIndex(v, `\`))] }},
		{name: "paths: | as separator", heldOut: true, fields: set(paths), value: func(v string) string { return strings.ReplaceAll(v, `\`, "|") }},
		{name: "paths: suffix added", heldOut: true, fields: set(paths), value: func(v string) string { return v + " (signed)" }},
		{name: "TargetObject: long hive names", heldOut: true, fields: set("TargetObject"),
			value: func(v string) string {
				return strings.Replace(strings.Replace(v, `HKLM\`, `HKEY_LOCAL_MACHINE\`, 1), `HKU\`, `HKEY_USERS\`, 1)
			}},
		{name: "CommandLine: arguments dropped", heldOut: true, fields: set("CommandLine"), value: func(v string) string {
			if strings.HasPrefix(v, `"`) {
				if i := strings.Index(v[1:], `"`); i >= 0 {
					return v[:i+2]
				}
			}
			a, _, _ := strings.Cut(v, " ")
			return a
		}},
		{name: "CommandLine: HTML-escaped", heldOut: true, fields: set("CommandLine"), value: html.EscapeString},
		{name: "CommandLine: hex-encoded", heldOut: true, fields: set("CommandLine"), value: func(v string) string { return hex.EncodeToString([]byte(v)) }},
		{name: "CommandLine: spaces removed", heldOut: true, fields: set("CommandLine"), value: func(v string) string { return strings.ReplaceAll(v, " ", "") }},

		// Final holdout: written before the last round of changes, run once after it.
		{name: "paths: name [folder]", final: true, fields: set(paths), value: func(v string) string {
			i := strings.LastIndex(v, `\`)
			if i < 0 {
				return v
			}
			return v[i+1:] + " [" + v[:i] + "]"
		}},
		{name: "paths: :: as separator", final: true, fields: set(paths), value: func(v string) string { return strings.ReplaceAll(v, `\`, "::") }},
		{name: "paths: admin share", final: true, fields: set(paths), value: afterDrive(`\\HOST01\C$`)},
		{name: "paths: extension removed", final: true, fields: set(paths), value: func(v string) string { return strings.TrimSuffix(v, path.Ext(v)) }},
		{name: "CommandLine: PID in front", final: true, fields: set("CommandLine"), value: func(v string) string { return fmt.Sprintf("%d %s", 1000+len(v)*37%9000, v) }},
		{name: "CommandLine: quotes stripped", final: true, fields: set("CommandLine"), value: func(v string) string { return strings.ReplaceAll(v, `"`, "") }},
		{name: "CommandLine: tabs for spaces", final: true, fields: set("CommandLine"), value: func(v string) string { return strings.ReplaceAll(v, " ", "\t") }},
		{name: "CommandLine: rot13", final: true, fields: set("CommandLine"), value: func(v string) string {
			return strings.Map(func(r rune) rune {
				switch {
				case r >= 'a' && r <= 'z':
					return 'a' + (r-'a'+13)%26
				case r >= 'A' && r <= 'Z':
					return 'A' + (r-'A'+13)%26
				}
				return r
			}, v)
		}},
	}
}
