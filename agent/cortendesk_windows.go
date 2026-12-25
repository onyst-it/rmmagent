package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	cortendeskLock   = &sync.Mutex{}
	rustDeskID       = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	rustDeskPassword = regexp.MustCompile(`^[a-zA-Z0-9_-]{32}$`)
)

func cortendeskRPC(operation string, data map[string]string) map[string]string {
	status, id := cortendeskCommand(operation, data)
	return map[string]string{"status": status, "id": id}
}

func cortendeskCommand(operation string, data map[string]string) (status, id string) {
	if !cortendeskLock.TryLock() {
		return "busy", ""
	}
	defer cortendeskLock.Unlock()
	exe, library := rustDeskPaths()
	if !approvedRustDeskClient(exe, data["sha256"]) || !approvedRustDeskClient(library, data["library_sha256"]) {
		return "client_unverified", ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for _, option := range rustDeskOptions(data["id_server"], data["relay_server"], data["api_server"], data["public_key"], data["use_websocket"] == "true") {
		value, ok := runRustDesk(ctx, exe, "--option", option.name)
		if !ok || option.value == "" || !option.matches(value) {
			return "configuration_mismatch", ""
		}
	}
	id, ok := runRustDesk(ctx, exe, "--get-id")
	if !ok || !rustDeskID.MatchString(id) || (data["expected_id"] != "" && id != data["expected_id"]) {
		return "id_unverified", ""
	}
	if operation == "cortendesk_probe" {
		return "ok", id
	}
	if data["allow_cli_password_rotation"] != "true" {
		return "rotation_disabled", ""
	}
	if !rustDeskPassword.MatchString(data["password"]) || data["expected_id"] != id {
		return "invalid_request", ""
	}
	// The documented stock CLI uses a process argument. Windows auditing and
	// endpoint telemetry can capture it. The server enables this mode explicitly.
	if !rotationIdle() {
		return "in_use_or_unknown", ""
	}
	result, ok := runRustDesk(ctx, exe, "--password", data["password"])
	if !ok || result != "Done!" {
		return "apply_unconfirmed", ""
	}
	return "ok", id
}

func rustDeskPaths() (string, string) {
	programFiles := os.Getenv("ProgramW6432")
	if programFiles == "" {
		programFiles = os.Getenv("ProgramFiles")
	}
	if !filepath.IsAbs(programFiles) {
		return "", ""
	}
	dir := filepath.Join(programFiles, "RustDesk")
	return filepath.Join(dir, "rustdesk.exe"), filepath.Join(dir, "librustdesk.dll")
}

type rustDeskOption struct {
	name  string
	value string
}

func (option rustDeskOption) matches(actual string) bool {
	return actual == option.value || (actual == "" && option.value == "N" &&
		(option.name == "allow-websocket" || option.name == "direct-server"))
}

func rustDeskOptions(idServer, relayServer, apiServer, key string, useWebSocket bool) []rustDeskOption {
	websocket := "N"
	if useWebSocket {
		websocket = "Y"
	}
	return []rustDeskOption{
		{"direct-server", "N"},
		{"allow-websocket", websocket},
		{"key", key},
		{"relay-server", relayServer},
		{"api-server", apiServer},
		{"custom-rendezvous-server", idServer},
	}
}

func approvedRustDeskClient(path, expectedSHA string) bool {
	expected, err := hex.DecodeString(expectedSHA)
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !strings.EqualFold(resolved, path) {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<20 {
		return false
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, 256<<20)); err != nil {
		return false
	}
	return bytes.Equal(expected, hash.Sum(nil))
}

func runRustDesk(ctx context.Context, path string, args ...string) (string, bool) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = filepath.Dir(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.WaitDelay = time.Second
	stdout, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(stdout)), true
}
