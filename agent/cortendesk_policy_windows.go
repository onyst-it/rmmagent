package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	cortenDeskPolicyURL = "/api/v3/cortendesk-policy/"
	maxRustDeskMSIBytes = 128 << 20
)

var stockRustDeskVersion = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)

type cortenDeskPolicy struct {
	Revision      string `json:"revision"`
	Version       string `json:"version"`
	MSISHA256     string `json:"msi_sha256"`
	ExeSHA256     string `json:"client_sha256"`
	LibrarySHA256 string `json:"client_library_sha256"`
	IDServer      string `json:"id_server"`
	RelayServer   string `json:"relay_server"`
	ClientAPI     string `json:"client_api_origin"`
	PublicKey     string `json:"public_key"`
	UseWebSocket  bool   `json:"use_websocket"`
}

func (a *Agent) fetchCortenDeskPolicy(ctx context.Context) *cortenDeskPolicy {
	var policy cortenDeskPolicy
	response, err := a.rClient.R().SetContext(ctx).SetResult(&policy).Get(cortenDeskPolicyURL)
	if err != nil || response.StatusCode() != http.StatusOK || policy.Revision == "" {
		return nil
	}
	return &policy
}

func (a *Agent) runCortenDeskPolicy() {
	if runtime.GOARCH != "amd64" {
		return
	}
	time.Sleep(time.Duration(randRange(20, 70)) * time.Second)
	var failedRevision string
	var retryAt time.Time
	for {
		policy := a.fetchCortenDeskPolicy(context.Background())
		if policy != nil && (policy.Revision != failedRevision || time.Now().After(retryAt)) {
			state := a.enforceCortenDeskPolicy(policy)
			if state != "" {
				a.Logger.Debugln("CortenDesk policy:", state)
				_, _ = a.rClient.R().SetBody(map[string]string{
					"revision": policy.Revision,
					"state":    state,
				}).Post(cortenDeskPolicyURL)
			}
			if state == "installer_download_failed" || state == "installer_failed" || state == "restart_required" {
				failedRevision = policy.Revision
				retryAt = time.Now().Add(time.Hour)
			}
		}
		time.Sleep(time.Duration(randRange(300, 420)) * time.Second)
	}
}

func (a *Agent) enforceCortenDeskPolicy(policy *cortenDeskPolicy) string {
	if !cortendeskLock.TryLock() {
		return ""
	}
	defer cortendeskLock.Unlock()
	exe, library := rustDeskPaths()
	if exe == "" {
		return "client_unverified"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	_, exeErr := os.Lstat(exe)
	_, libraryErr := os.Lstat(library)
	if os.IsNotExist(exeErr) && os.IsNotExist(libraryErr) {
		if state := a.installCortenDeskClient(ctx, policy); state != "installed" {
			return state
		}
	}
	if !approvedRustDeskClient(exe, policy.ExeSHA256) || !approvedRustDeskClient(library, policy.LibrarySHA256) {
		return "client_unverified"
	}
	return enforceRustDeskOptions(ctx, exe, policy)
}

func enforceRustDeskOptions(ctx context.Context, exe string, policy *cortenDeskPolicy) string {
	for _, option := range rustDeskOptions(policy.IDServer, policy.RelayServer, policy.ClientAPI, policy.PublicKey, policy.UseWebSocket) {
		value, ok := runRustDesk(ctx, exe, "--option", option.name)
		if !ok || option.value == "" {
			return "configuration_failed"
		}
		if option.matches(value) {
			continue
		}
		if _, ok := runRustDesk(ctx, exe, "--option", option.name, option.value); !ok {
			return "configuration_failed"
		}
		if actual, ok := runRustDesk(ctx, exe, "--option", option.name); !ok || !option.matches(actual) {
			return "configuration_failed"
		}
	}
	return "compliant"
}

func (a *Agent) installCortenDeskClient(ctx context.Context, policy *cortenDeskPolicy) string {
	file, err := os.CreateTemp(a.ProgramDir, "rustdesk-policy-*.msi")
	if err != nil {
		return "installer_download_failed"
	}
	defer os.Remove(file.Name())
	err = downloadRustDeskMSI(ctx, file, policy)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return "installer_download_failed"
	}
	if current := a.fetchCortenDeskPolicy(ctx); current == nil || *current != *policy {
		return ""
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return "installer_failed"
	}
	cmd := exec.CommandContext(ctx, filepath.Join(systemDir, "msiexec.exe"), "/i", file.Name(), "/qn", "/norestart", "INSTALLPRINTER=N", "CREATEDESKTOPSHORTCUTS=N")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 3010 {
			return "restart_required"
		}
		return "installer_failed"
	}
	return "installed"
}

func downloadRustDeskMSI(ctx context.Context, out io.Writer, policy *cortenDeskPolicy) error {
	if !stockRustDeskVersion.MatchString(policy.Version) {
		return errors.New("invalid RustDesk release")
	}
	address := fmt.Sprintf("https://github.com/rustdesk/rustdesk/releases/download/%s/rustdesk-%s-x86_64.msi", policy.Version, policy.Version)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			host := req.URL.Hostname()
			if req.URL.Scheme != "https" || (host != "release-assets.githubusercontent.com" && host != "objects.githubusercontent.com") || len(via) > 2 {
				return errors.New("unexpected RustDesk download redirect")
			}
			return nil
		},
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("RustDesk release download failed")
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(out, hash), io.LimitReader(res.Body, maxRustDeskMSIBytes+1))
	if err != nil || size == 0 || size > maxRustDeskMSIBytes || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), policy.MSISHA256) {
		return errors.New("RustDesk installer checksum mismatch")
	}
	return nil
}
