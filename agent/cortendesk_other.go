//go:build !windows

package agent

func cortendeskRPC(_ string, _ map[string]string) map[string]string {
	return map[string]string{"status": "unsupported_platform"}
}

func (a *Agent) runCortenDeskPolicy() {}
func (a *Agent) runWindowsOverview()  {}
