package agent

import (
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/amidaware/rmmagent/releases"
)

const releaseRepo = "https://github.com/onyst-it/rmmagent/releases/download/"

func githubRuntime(version, arch string) (string, string) {
	suffix := runtime.GOOS + "-" + arch
	if runtime.GOOS == "windows" {
		suffix += ".exe"
	}
	return fmt.Sprintf("%sv%s/tacticalagent-v%s-%s", releaseRepo, version, version, suffix), suffix
}

// Only a GitHub release page can redirect, once, to GitHub's HTTPS asset CDN.
type releaseRedirect struct{}

func (releaseRedirect) Apply(req *http.Request, via []*http.Request) error {
	if len(via) != 1 || !strings.HasPrefix(via[0].URL.String(), releaseRepo) || req.URL.Scheme != "https" ||
		req.URL.Host != "release-assets.githubusercontent.com" || req.URL.User != nil || req.URL.Fragment != "" {
		return errors.New("unapproved agent release redirect")
	}
	return nil
}

// An authenticated update RPC authorizes a single version pair for this device.
// Unlike a normal upgrade, an intentional downgrade also needs a digest baked
// into this agent at build time. Neither a numeric pin nor force is sufficient.
func authorizeUpdate(p map[string]string, current, arch, agentID string, now time.Time) error {
	version, raw, digest := p["version"], p["url"], p["sha256"]
	order, ok := compareStableAgentVersions(current, version)
	if !ok || order == 0 {
		return errors.New("invalid or unchanged agent version")
	}
	if order < 0 && p["rollback"] == "" {
		return validateUpdateArtifact(raw, version, digest, current, arch)
	}
	expected, suffix := githubRuntime(version, arch)
	expires, err := strconv.ParseInt(p["expires"], 10, 64)
	if order <= 0 || p["rollback"] != "approved" || p["from"] != current || agentID == "" ||
		p["device"] != agentID || raw != expected || err != nil || expires <= now.Unix() ||
		expires > now.Unix()+600 || !releases.Approved(version, suffix, digest) {
		return errors.New("rollback requires a current device approval and a pinned GitHub runtime")
	}
	return nil
}
