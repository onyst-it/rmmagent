package agent

import (
	"strconv"
	"strings"
)

// compareStableAgentVersions compares published numeric releases without
// changing the server's eligibility decision for development builds.
func compareStableAgentVersions(current, target string) (int, bool) {
	parse := func(value string) ([4]uint64, bool) {
		var version [4]uint64
		parts := strings.Split(strings.TrimPrefix(value, "v"), ".")
		if len(parts) < 3 || len(parts) > len(version) {
			return version, false
		}
		for i, part := range parts {
			number, err := strconv.ParseUint(part, 10, 64)
			if err != nil || strconv.FormatUint(number, 10) != part {
				return version, false
			}
			version[i] = number
		}
		return version, true
	}

	installed, currentOK := parse(current)
	available, targetOK := parse(target)
	if !currentOK || !targetOK {
		return 0, false
	}
	for i, value := range installed {
		if value < available[i] {
			return -1, true
		}
		if value > available[i] {
			return 1, true
		}
	}
	return 0, true
}
