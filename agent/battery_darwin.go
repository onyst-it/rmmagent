package agent

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var darwinBatteryLine = regexp.MustCompile(`([0-9]{1,3})%;\s*([^;]+)`)

func readBatteryStatus() batteryStatus {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/pmset", "-g", "batt").Output()
	if err != nil {
		return batteryStatus{State: "unknown"}
	}
	return darwinBatteryStatus(string(out))
}

func darwinBatteryStatus(output string) batteryStatus {
	var acKnown, onAC, present, charging bool
	var percent *int
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Now drawing from 'AC Power'") {
			acKnown, onAC = true, true
		} else if strings.Contains(line, "Now drawing from 'Battery Power'") {
			acKnown = true
		}
		if !strings.Contains(line, "InternalBattery") {
			continue
		}
		present = true
		matches := darwinBatteryLine.FindStringSubmatch(line)
		if len(matches) == 3 {
			value, err := strconv.Atoi(matches[1])
			if err == nil {
				percent = batteryPercent(value)
			}
			charging = strings.TrimSpace(matches[2]) == "charging"
		}
	}
	if !acKnown {
		return batteryStatus{State: "unknown", Percent: percent}
	}
	return getBatteryStatus(onAC, charging, present, percent)
}
