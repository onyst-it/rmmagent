//go:build !windows

package agent

func rotationRPC(_ map[string]string) map[string]string {
	return map[string]string{"status": "unsupported_platform"}
}
