package drift

import (
	"net/netip"
	"regexp"
	"strings"
)

var (
	reInt     = regexp.MustCompile(`^[+-]?\d+$`)
	reFloat   = regexp.MustCompile(`^[+-]?\d+\.\d+$`)
	reHex     = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
	reGUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	reSID     = regexp.MustCompile(`^S-1(-\d+)+$`)
	reDrive   = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	reDevice  = regexp.MustCompile(`(?i)^\\device\\|^\\\\[?.]\\|^\\\?\?\\`)
	reRooted  = regexp.MustCompile(`^\\[^\\/:]+\\`)
	reUNC     = regexp.MustCompile(`^\\\\[^\\?.]`)
	reUnix    = regexp.MustCompile(`^/[^/\s]`)
	reURL     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	reEmail   = regexp.MustCompile(`^[^\s@\\/]+@[^\s@\\/]+$`)
	reTime    = regexp.MustCompile(`^\d{4}[-/]\d\d[-/]\d\d([T ]|$)`)
	reHexRun  = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	reDomUser = regexp.MustCompile(`^[^\\/:"]+\\[^\\/:"]+$`)
	rePercent = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	reB64     = regexp.MustCompile(`^[A-Za-z0-9+/_-]{16,}={0,2}$`)
	reWord    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
	reSnake   = regexp.MustCompile(`^[A-Za-z0-9]+([_-][A-Za-z0-9]+)+$`)
	reFile    = regexp.MustCompile(`^[^\\/:\s]+\.[A-Za-z0-9]{1,5}$`)
	reMask    = regexp.MustCompile(`(?i)^[*x#]{3,}$|redact|masked`)
)

// classOf names the general format of a value. It is only used when no known
// change explains what happened to a field.
func classOf(v string) string {
	if reMask.MatchString(v) {
		return "masked"
	}
	if len(v) > 1 {
		a, z := v[0], v[len(v)-1]
		if a == '{' && z == '}' || a == '[' && z == ']' || a == '"' && z == '"' || a == '(' && z == ')' {
			return "wrapped " + string(a) + string(z)
		}
	}
	switch {
	case v == "" || v == "-":
		return "empty"
	case reInt.MatchString(v):
		return "integer"
	case reFloat.MatchString(v):
		return "decimal"
	case reHex.MatchString(v):
		return "hex number"
	case reGUID.MatchString(v):
		return "GUID"
	case reSID.MatchString(v):
		return "SID"
	case reDevice.MatchString(v):
		return "device path"
	case reDrive.MatchString(v):
		return "drive path"
	case reUNC.MatchString(v):
		return "UNC path"
	case reURL.MatchString(v):
		return "URL"
	case reTime.MatchString(v):
		return "timestamp"
	case reHexRun.MatchString(v):
		return "hash"
	case reRooted.MatchString(v):
		return "path without a drive"
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return "IP address"
	}
	switch {
	case len(rePercent.FindAllString(v, 2)) == 2 && !strings.Contains(v, " "):
		return "percent-encoded"
	case reUnix.MatchString(v):
		return "slash path"
	case reDomUser.MatchString(v):
		return `DOMAIN\name`
	case reEmail.MatchString(v):
		return "name@domain"
	case reFile.MatchString(v):
		return "file name"
	case reWord.MatchString(v) && !(len(v) >= 16 && strings.ContainsAny(v, "0123456789")):
		return "word"
	case reSnake.MatchString(v) && len(v) < 40:
		return "joined words"
	case reB64.MatchString(v):
		return "encoded blob"
	}
	return "text"
}

// opaque formats hide the original text, so no ordinary pattern can match them.
func opaque(class string) bool {
	return class == "masked" || class == "hash" || class == "encoded blob"
}

func isPath(v string) bool {
	return reDrive.MatchString(v) || reDevice.MatchString(v) || reUNC.MatchString(v) || reUnix.MatchString(v)
}
