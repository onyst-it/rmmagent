package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kardianos/service"
)

type testUpdateService struct {
	binary    string
	running   bool
	failStart bool
	starts    int
	stops     int
}

func (s *testUpdateService) Status() (service.Status, error) {
	if s.running {
		return service.StatusRunning, nil
	}
	return service.StatusStopped, nil
}

func (s *testUpdateService) ActivePID() int {
	if s.running {
		return 1
	}
	return 0
}

func (s *testUpdateService) Stop() error {
	s.running = false
	s.stops++
	return nil
}

func (s *testUpdateService) Start() error {
	s.starts++
	data, err := os.ReadFile(s.binary)
	if err != nil {
		return err
	}
	if s.failStart && string(data) == "candidate agent" {
		return errors.New("candidate could not start")
	}
	s.running = true
	return nil
}

func testUpdateFiles(t *testing.T) (updateFiles, updateTransaction, *testUpdateService) {
	t.Helper()
	root := t.TempDir()
	files := updateFiles{binary: filepath.Join(root, "installed.exe"), directory: root}
	for path, content := range map[string]string{
		files.binary: "prior agent", files.path("previous"): "prior agent",
		files.path("candidate"): "candidate agent",
	} {
		if err := os.WriteFile(path, []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	prior, err := updateDigest(files.binary)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := updateDigest(files.path("candidate"))
	if err != nil {
		t.Fatal(err)
	}
	state := updateTransaction{ID: "example", Version: "2.12.0.10", PriorSHA: prior, CandidateSHA: candidate, Phase: "prepared"}
	if err := files.save(state); err != nil {
		t.Fatal(err)
	}
	return files, state, &testUpdateService{binary: files.binary, running: true}
}

func TestUpdateRejectsCorruptCandidateWithoutStoppingAgent(t *testing.T) {
	t.Parallel()
	files, state, svc := testUpdateFiles(t)
	if err := os.WriteFile(files.path("candidate"), []byte("corrupt candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := applyUpdateTransaction(files, svc, nil); err != nil {
		t.Fatal(err)
	}
	if !svc.running || svc.stops != 0 || verifyUpdateBinary(files.binary, state.PriorSHA) != nil {
		t.Fatal("the running agent changed after candidate verification failed")
	}
}

func TestUpdateRollsBackAndRestartsPriorAgent(t *testing.T) {
	for _, scenario := range []string{"start error", "readiness timeout", "interrupted transaction"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			files, state, svc := testUpdateFiles(t)
			if scenario == "start error" {
				svc.failStart = true
			}
			if scenario == "interrupted transaction" {
				state.Phase = "trial"
				if err := files.save(state); err != nil {
					t.Fatal(err)
				}
				if err := installUpdateBinary(files.path("candidate"), files.binary); err != nil {
					t.Fatal(err)
				}
				svc.running = false
			}
			if err := applyUpdateTransaction(files, svc, func(updateFiles, updateTransaction, updateServiceControl) error {
				return errors.New("candidate never connected")
			}); err != nil {
				t.Fatal(err)
			}
			record, err := files.state()
			if err != nil || record.Phase != "finished" || record.Result == "installed" {
				t.Fatalf("missing rollback result: %+v, %v", record, err)
			}
			if !svc.running || svc.starts == 0 || verifyUpdateBinary(files.binary, state.PriorSHA) != nil {
				t.Fatal("the exact prior agent was not restored and restarted")
			}
		})
	}
}

func TestUpdateCommitsAfterHealthAndRetainsBackup(t *testing.T) {
	t.Parallel()
	files, state, svc := testUpdateFiles(t)
	err := applyUpdateTransaction(files, svc, func(f updateFiles, _ updateTransaction, _ updateServiceControl) error {
		if !svc.running {
			t.Fatal("candidate must be running before checking health")
		}
		return verifyUpdateBinary(f.binary, state.CandidateSHA)
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := files.state()
	if err != nil || record.Result != "installed" || verifyUpdateBinary(files.path("previous"), state.PriorSHA) != nil {
		t.Fatalf("expected a committed candidate and a verified backup: %+v, %v", record, err)
	}
}

func TestRecoverableUpdateRequiresPinnedRuntime(t *testing.T) {
	digest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	path := "https://rmm.onyst.it/downloads/agent-releases/2.12.0.10/tacticalagent-v2.12.0.10-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if err := validateUpdateArtifact(path, "2.12.0.10", digest, "2.12.0.9", runtime.GOARCH); err != nil {
		t.Fatal(err)
	}
	if validateUpdateArtifact(path, "2.12.0.10", "", "2.12.0.9", runtime.GOARCH) == nil ||
		validateUpdateArtifact(path+"?changed", "2.12.0.10", digest, "2.12.0.9", runtime.GOARCH) == nil {
		t.Fatal("accepted an update without an exact URL and digest")
	}
}
