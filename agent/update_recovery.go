package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/kardianos/service"
	"github.com/nats-io/nats.go"
)

const (
	updateServiceName   = "tacticalagent-update-recovery"
	updateStateFile     = "transaction.json"
	updateReadyFile     = "ready.json"
	updateMaxBytes      = 128 << 20
	updateHealthTimeout = 90 * time.Second
)

type updateTransaction struct {
	ID, Version, CandidateSHA, PriorSHA, Phase, Result string
	RecoverySHA                                        string
}

type updateReady struct {
	ID  string
	PID int
}

type updateFiles struct {
	binary, directory string
}

type updateServiceControl interface {
	Status() (service.Status, error)
	Start() error
	Stop() error
	ActivePID() int
}

type managedUpdateAgent struct {
	service.Service
	name string
}

func (s managedUpdateAgent) ActivePID() int { return activeUpdatePID(s.name) }
func (s managedUpdateAgent) Stop() error    { return stopManagedAgent(s.Service, s.name) }

func installedUpdateFiles() updateFiles {
	binary := nixAgentBin
	if runtime.GOOS == "windows" {
		binary = filepath.Join(os.Getenv("ProgramFiles"), progFilesName, winExeName)
	}
	return updateFiles{binary: binary, directory: filepath.Join(filepath.Dir(binary), ".agent-update")}
}

func (f updateFiles) path(name string) string { return filepath.Join(f.directory, name) }

func (f updateFiles) state() (updateTransaction, error) {
	var state updateTransaction
	err := readUpdateJSON(f.path(updateStateFile), &state)
	return state, err
}

func (f updateFiles) save(state updateTransaction) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return writeUpdateFile(f.path(updateStateFile), strings.NewReader(string(data)), 0600)
}

func (a *Agent) stageRecoverableUpdate(payload map[string]string) error {
	rawURL, version, digest := payload["url"], payload["version"], payload["sha256"]
	if err := authorizeUpdate(payload, a.Version, a.GoArch, a.AgentID, time.Now()); err != nil {
		return err
	}
	files := installedUpdateFiles()
	self, err := os.Executable()
	if err != nil || !sameUpdatePath(self, files.binary) {
		return errors.New("recoverable updates require the standard TacticalRMM service path")
	}
	if err := secureUpdateDirectory(files.directory); err != nil {
		return err
	}
	state, err := files.state()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if state.Phase == "trial" {
		return errors.New("a prior update is still being recovered")
	}
	if state.Phase == "prepared" {
		if state.Version != version || state.CandidateSHA != digest {
			return errors.New("another update is already staged")
		}
		if state.RecoverySHA != "" {
			if err := verifyUpdateBinary(files.path("recovery.exe"), state.RecoverySHA); err != nil {
				return fmt.Errorf("verify staged recovery executable: %w", err)
			}
		}
		return startUpdateRecoveryService(files)
	}
	if state.Phase == "finished" && state.Version == version && state.Result != "installed" {
		return errors.New("this release already failed on the endpoint; publish a new revision")
	}
	recovery, err := recoveryService(files)
	if err != nil {
		return err
	}
	if status, err := recovery.Status(); err == nil && status == service.StatusRunning {
		return errors.New("the prior update supervisor is shutting down")
	}

	// A damaged or blocked candidate must leave the original service running.
	client := resty.New().SetTimeout(3 * time.Minute).SetRedirectPolicy(releaseRedirect{})
	if a.Proxy != "" {
		client.SetProxy(a.Proxy)
	}
	// The pinned release hostname uses public HTTPS. The agent's private CA
	// belongs to its enrolled API and NATS connections, not the release client.
	stream, err := client.R().SetDoNotParseResponse(true).Get(rawURL)
	if err != nil {
		return errors.New("download agent update failed")
	}
	defer stream.RawBody().Close()
	if stream.StatusCode() != http.StatusOK || stream.RawResponse.ContentLength > updateMaxBytes {
		return fmt.Errorf("agent update download rejected (HTTP %d)", stream.StatusCode())
	}
	candidate := files.path("candidate")
	if err := writeUpdateFile(candidate, io.LimitReader(stream.RawBody(), updateMaxBytes+1), 0700); err != nil {
		return fmt.Errorf("stage candidate: %w", err)
	}
	if err := verifyUpdateBinary(candidate, digest); err != nil {
		return err
	}

	priorDigest, err := updateDigest(files.binary)
	if err != nil {
		return err
	}
	if err := copyUpdateFile(files.binary, files.path("previous"), 0700); err != nil {
		return fmt.Errorf("stage the previous agent backup: %w", err)
	}
	if err := verifyUpdateBinary(files.path("previous"), priorDigest); err != nil {
		return err
	}
	recoveryDigest, err := files.prepareRecoveryBinary(priorDigest, state.RecoverySHA)
	if err != nil {
		return fmt.Errorf("prepare the independent recovery service: %w", err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	state = updateTransaction{ID: hex.EncodeToString(id[:]), Version: version, CandidateSHA: digest, PriorSHA: priorDigest, RecoverySHA: recoveryDigest, Phase: "prepared"}
	if err := files.save(state); err != nil {
		return fmt.Errorf("persist prepared update: %w", err)
	}
	return startUpdateRecoveryService(files)
}

func (f updateFiles) prepareRecoveryBinary(priorDigest, registeredDigest string) (string, error) {
	runner := f.path("recovery.exe")
	if registeredDigest != "" {
		return registeredDigest, verifyUpdateBinary(runner, registeredDigest)
	}
	err := verifyUpdateBinary(runner, priorDigest)
	if err == nil {
		return priorDigest, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("existing recovery executable could not be verified: %w", err)
	}
	// Install the first supervisor from the verified previous agent.
	if err := copyUpdateFile(f.path("previous"), runner, 0700); err != nil {
		return "", err
	}
	return priorDigest, verifyUpdateBinary(runner, priorDigest)
}

func validateUpdateArtifact(rawURL, version, digest, current, arch string) error {
	order, comparable := compareStableAgentVersions(current, version)
	if !comparable || order >= 0 {
		return errors.New("recoverable updates require a newer stable agent version")
	}
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != sha256.Size || digest != strings.ToLower(digest) {
		return errors.New("recoverable updates require an approved SHA-256 digest")
	}
	if expected, _ := githubRuntime(version, arch); rawURL == expected && strings.Count(version, ".") == 3 && !strings.HasPrefix(version, "v") {
		return nil
	}
	endpoint, err := url.Parse(rawURL)
	filename := fmt.Sprintf("tacticalagent-v%s-%s-%s", version, runtime.GOOS, arch)
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil ||
		(endpoint.Host != "rmm.onyst.it" && endpoint.Host != "rmm.onyst.it:18443") ||
		endpoint.ForceQuery || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.RawPath != "" ||
		endpoint.Path != "/downloads/agent-releases/"+version+"/"+filename {
		return errors.New("invalid ONYST runtime release URL")
	}
	return nil
}

func recoveryService(f updateFiles) (service.Service, error) {
	return service.New(&updateWorker{files: f}, &service.Config{
		Name:        updateServiceName,
		DisplayName: "TacticalRMM Agent Update Recovery",
		Description: "Restores the previous TacticalRMM agent if an update fails.",
		Executable:  f.path("recovery.exe"),
		Arguments:   []string{"-m", "update-recovery"},
		Option: service.KeyValue{
			"RunAtLoad": true, "KeepAlive": true, "Restart": "on-failure",
			"OnFailure": "restart", "OnFailureDelayDuration": "10s",
		},
	})
}

func startUpdateRecoveryService(f updateFiles) error {
	s, err := recoveryService(f)
	if err != nil {
		return err
	}
	status, err := s.Status()
	if errors.Is(err, service.ErrNotInstalled) {
		if err := s.Install(); err != nil {
			return fmt.Errorf("register update recovery service: %w", err)
		}
	} else if err != nil {
		return err
	}
	if status != service.StatusRunning {
		return s.Start()
	}
	return nil
}

func (a *Agent) removeUpdateRecovery() {
	f := installedUpdateFiles()
	if _, err := os.Stat(f.directory); err != nil {
		return
	}
	s, err := recoveryService(f)
	if err == nil {
		if status, statusErr := s.Status(); !errors.Is(statusErr, service.ErrNotInstalled) {
			if status == service.StatusRunning {
				err = s.Stop()
			}
			if err == nil {
				err = s.Uninstall()
			}
		}
	}
	if err != nil {
		a.Logger.Errorf("Unregister agent update recovery: %v", err)
		return
	}
	for _, name := range []string{"candidate", "previous", "recovery.exe", updateStateFile, updateReadyFile} {
		_ = os.Remove(f.path(name))
	}
	_ = os.Remove(f.directory)
}

// RunUpdateRecovery is only called by the independent recovery service.
func RunUpdateRecovery() error {
	files := installedUpdateFiles()
	self, err := os.Executable()
	if err != nil || !sameUpdatePath(self, files.path("recovery.exe")) {
		return errors.New("unexpected update recovery executable path")
	}
	if err := secureUpdateDirectory(files.directory); err != nil {
		return err
	}
	s, err := recoveryService(files)
	if err != nil {
		return err
	}
	return s.Run()
}

type updateWorker struct{ files updateFiles }

func (w *updateWorker) Start(self service.Service) error {
	name := "tacticalagent"
	if runtime.GOOS == "windows" {
		name = winSvcName
	}
	target, err := service.New(w, &service.Config{Name: name})
	if err != nil {
		return err
	}
	agent := managedUpdateAgent{Service: target, name: name}
	go func() {
		if err := applyUpdateTransaction(w.files, agent, waitForUpdatedAgent); err != nil {
			log.Printf("Agent update recovery: %v", err)
			// A durable trial is recovered on the next supervisor start, including after reboot.
			time.Sleep(10 * time.Second)
			os.Exit(1)
		}
		// Allow SCM to finish marking this service started, even when there is no pending transaction.
		time.Sleep(time.Second)
		if err := self.Stop(); err != nil {
			log.Printf("Stop agent update recovery service: %v", err)
			os.Exit(1)
		}
	}()
	return nil
}

func (w *updateWorker) Stop(service.Service) error { return nil }

func applyUpdateTransaction(f updateFiles, agent updateServiceControl, health func(updateFiles, updateTransaction, updateServiceControl) error) error {
	state, err := f.state()
	if errors.Is(err, os.ErrNotExist) || (err == nil && state.Phase == "finished") {
		return nil
	}
	if err != nil {
		return err
	}
	if state.Phase == "trial" {
		return restoreAgentUpdate(f, state, agent, errors.New("update was interrupted"))
	}
	if state.Phase != "prepared" {
		return errors.New("invalid update transaction state")
	}
	if err := verifyUpdateBinary(f.path("previous"), state.PriorSHA); err != nil {
		return f.finish(state, "prior agent backup did not validate: "+err.Error())
	}
	if err := verifyUpdateBinary(f.binary, state.PriorSHA); err != nil {
		return f.finish(state, "installed agent changed before update: "+err.Error())
	}
	if err := verifyUpdateBinary(f.path("candidate"), state.CandidateSHA); err != nil {
		return f.finish(state, "candidate rejected: "+err.Error())
	}
	state.Phase = "trial"
	if err := f.save(state); err != nil {
		return err
	}
	if err := stopUpdateService(agent); err != nil {
		return restoreAgentUpdate(f, state, agent, fmt.Errorf("stop previous agent: %w", err))
	}
	if err := installUpdateBinary(f.path("candidate"), f.binary); err != nil {
		return restoreAgentUpdate(f, state, agent, fmt.Errorf("activate candidate: %w", err))
	}
	if err := verifyUpdateBinary(f.binary, state.CandidateSHA); err != nil {
		return restoreAgentUpdate(f, state, agent, fmt.Errorf("verify installed candidate: %w", err))
	}
	if err := agent.Start(); err != nil {
		return restoreAgentUpdate(f, state, agent, fmt.Errorf("start candidate: %w", err))
	}
	if err := health(f, state, agent); err != nil {
		return restoreAgentUpdate(f, state, agent, err)
	}
	return f.finish(state, "installed")
}

func stopUpdateService(agent updateServiceControl) error {
	err := agent.Stop()
	if err == nil || updateServiceAlreadyStopped(err) {
		return nil
	}
	return err
}

func restoreAgentUpdate(f updateFiles, state updateTransaction, agent updateServiceControl, failure error) error {
	log.Printf("Agent update %s failed, restoring previous version: %v", state.Version, failure)
	if err := verifyUpdateBinary(f.path("previous"), state.PriorSHA); err != nil {
		return errors.Join(failure, fmt.Errorf("refusing to restore a damaged backup: %w", err))
	}
	if verifyUpdateBinary(f.binary, state.PriorSHA) != nil {
		if err := stopUpdateService(agent); err != nil {
			return errors.Join(failure, err)
		}
		if err := copyUpdateFile(f.path("previous"), f.binary, 0755); err != nil {
			return errors.Join(failure, err)
		}
		if err := verifyUpdateBinary(f.binary, state.PriorSHA); err != nil {
			return errors.Join(failure, err)
		}
	}
	if err := applyUpdateBinaryPolicy(f.binary); err != nil {
		return errors.Join(failure, err)
	}
	status, err := agent.Status()
	if err != nil || status != service.StatusRunning {
		if err := agent.Start(); err != nil {
			return errors.Join(failure, fmt.Errorf("restart previous agent: %w", err))
		}
	}
	var priorPID int
	if err := waitForUpdateHealth(25*time.Second, func() bool {
		active := agent.ActivePID()
		if priorPID != active {
			priorPID = active
			return false
		}
		return active > 0
	}); err != nil {
		return errors.Join(failure, fmt.Errorf("previous agent did not stay running: %w", err))
	}
	return f.finish(state, "rolled back: "+failure.Error())
}

func (f updateFiles) finish(state updateTransaction, result string) error {
	state.Phase, state.Result = "finished", result
	if err := f.save(state); err != nil {
		return err
	}
	log.Printf("Agent update %s: %s", state.Version, result)
	_ = os.Remove(f.path("candidate"))
	_ = os.Remove(f.path(updateReadyFile))
	return nil
}

func waitForUpdatedAgent(f updateFiles, state updateTransaction, agent updateServiceControl) error {
	var pid int
	return waitForUpdateHealth(updateHealthTimeout, func() bool {
		var ready updateReady
		if readUpdateJSON(f.path(updateReadyFile), &ready) != nil || ready.ID != state.ID ||
			ready.PID <= 0 || agent.ActivePID() != ready.PID {
			return false
		}
		if pid != ready.PID {
			pid = ready.PID
			return false
		}
		return true
	})
}

func waitForUpdateHealth(timeout time.Duration, check func() bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var healthySince time.Time
	for {
		if !check() {
			healthySince = time.Time{}
		} else if healthySince.IsZero() {
			healthySince = time.Now()
		} else if time.Since(healthySince) >= 5*time.Second {
			return nil
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return errors.New("agent health check timed out")
		}
	}
}

func (a *Agent) confirmUpdateReady(nc *nats.Conn) {
	f := installedUpdateFiles()
	state, err := f.state()
	if err != nil || state.Phase != "trial" || state.Version != a.Version {
		return
	}
	deadline := time.Now().Add(updateHealthTimeout)
	for time.Now().Before(deadline) {
		if nc.IsConnected() && nc.FlushTimeout(5*time.Second) == nil {
			if err := a.NatsMessage(nc, "agent-hello"); err == nil && nc.FlushTimeout(5*time.Second) == nil {
				a.markUpdateReady(f, state)
				return
			}
		}
		time.Sleep(time.Second)
	}
}

func (a *Agent) markUpdateReady(f updateFiles, state updateTransaction) {
	current, err := f.state()
	if err != nil || current.ID != state.ID || current.Phase != "trial" {
		return
	}
	data, err := json.Marshal(updateReady{ID: state.ID, PID: os.Getpid()})
	if err == nil {
		err = writeUpdateFile(f.path(updateReadyFile), strings.NewReader(string(data)), 0600)
	}
	if err != nil {
		a.Logger.Errorf("Write update readiness: %v", err)
	}
}

func readUpdateJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}

func copyUpdateFile(from, to string, mode os.FileMode) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	return writeUpdateFile(to, src, mode)
}

func writeUpdateFile(path string, contents io.Reader, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".update-write-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, copyErr := io.Copy(tmp, contents)
	chmodErr := tmp.Chmod(mode)
	syncErr := tmp.Sync()
	if err := errors.Join(copyErr, chmodErr, syncErr, tmp.Close()); err != nil {
		return err
	}
	return atomicUpdateReplace(tmp.Name(), path)
}

func updateDigest(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > updateMaxBytes {
		return "", errors.New("invalid agent binary file")
	}
	src, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer src.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, io.LimitReader(src, updateMaxBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func verifyUpdateBinary(path, expected string) error {
	found, err := updateDigest(path)
	if err != nil {
		return err
	}
	if found != expected {
		return errors.New("agent binary SHA-256 mismatch")
	}
	return nil
}
