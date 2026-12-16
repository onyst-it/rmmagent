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
	programFiles := os.Getenv("ProgramW6432")
	if programFiles == "" {
		programFiles = os.Getenv("ProgramFiles")
	}
	if !filepath.IsAbs(programFiles) {
		return "client_unverified", ""
	}
	exe := filepath.Join(programFiles, "RustDesk", "rustdesk.exe")
	library := filepath.Join(programFiles, "RustDesk", "librustdesk.dll")
	if !approvedRustDeskClient(exe, data["sha256"]) || !approvedRustDeskClient(library, data["library_sha256"]) {
		return "client_unverified", ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	options := []struct {
		name  string
		value string
	}{
		{"custom-rendezvous-server", data["id_server"]},
		{"relay-server", data["relay_server"]},
		{"api-server", data["api_server"]},
		{"key", data["public_key"]},
		{"direct-server", "N"},
	}
	for _, option := range options {
		value, ok := runRustDesk(ctx, exe, "", "--option", option.name)
		if !ok || option.value == "" || value != option.value {
			return "configuration_mismatch", ""
		}
	}
	id, ok := runRustDesk(ctx, exe, "", "--get-id")
	if !ok || !rustDeskID.MatchString(id) || (data["expected_id"] != "" && id != data["expected_id"]) {
		return "id_unverified", ""
	}
	capability, ok := runRustDesk(ctx, exe, "", "--password-stdin-capability")
	if !ok || capability != "onyst-password-stdin-v1" {
		return "rotation_unsupported", ""
	}
	if operation == "cortendesk_probe" {
		return "ok", id
	}
	if !rustDeskPassword.MatchString(data["password"]) || data["expected_id"] != id {
		return "invalid_request", ""
	}
	// The approved client reads the credential through an anonymous stdin pipe.
	// Never use the stock --password argument or log raw output from this child.
	result, ok := runRustDesk(ctx, exe, data["password"], "--password-stdin", id)
	if !ok || result != "onyst-password-applied-v1" {
		return "apply_unconfirmed", ""
	}
	return "ok", id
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

func runRustDesk(ctx context.Context, path, stdin string, args ...string) (string, bool) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = filepath.Dir(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.WaitDelay = time.Second
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	stdout, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(stdout)), true
}
