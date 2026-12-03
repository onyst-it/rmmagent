package agent

type batteryStatus struct {
	State   string `json:"state"`
	Percent *int   `json:"percent"`
	Source  string `json:"source,omitempty"`
}

func getBatteryStatus(onAC, charging, present bool, percent *int) batteryStatus {
	switch {
	case !present && onAC:
		return batteryStatus{State: "no_battery"}
	case !present:
		return batteryStatus{State: "unknown"}
	case !onAC:
		return batteryStatus{State: "on_battery", Percent: percent}
	case charging:
		return batteryStatus{State: "charging", Percent: percent}
	default:
		return batteryStatus{State: "plugged_in", Percent: percent}
	}
}

func batteryPercent(value int) *int {
	if value < 0 || value > 100 {
		return nil
	}
	return &value
}

func (a *Agent) reportBatteryStatus() {
	resp, err := a.rClient.R().SetBody(readBatteryStatus()).Post("/api/v3/battery/")
	if err != nil {
		a.Logger.Debugln("Battery status could not be delivered")
	} else if resp.StatusCode() != 204 && resp.StatusCode() != 404 {
		a.Logger.Debugf("Battery status returned HTTP %d", resp.StatusCode())
	}
}
