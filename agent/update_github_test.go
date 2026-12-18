package agent

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestUpdateGitHubApproval(t *testing.T) {
	now := time.Unix(100, 0)
	target, suffix := githubRuntime("2.12.0.12", "amd64")
	pins := map[string]string{"windows-amd64.exe": "1adb96476fefe8d6c332ea67e678bf5f2f41e1166e7e490b9f17947715ab6757", "linux-amd64": "8765f55cf1a8486540632717a9ad75b241b2c03089d8aa039b81ebe5e49c2e8c"}
	if pins[suffix] == "" {
		t.Skip("no test artifact")
	}
	p := map[string]string{"rollback": "approved", "device": "one", "from": "2.12.0.13", "version": "2.12.0.12", "expires": "400", "url": target, "sha256": pins[suffix]}
	check := func() error { return authorizeUpdate(p, "2.12.0.13", "amd64", "one", now) }
	if err := check(); err != nil {
		t.Fatal(err)
	}
	for field, val := range map[string]string{"rollback": "", "device": "two", "from": "2.12.0.14", "url": target + "?extra", "sha256": "a", "expires": "100", "version": "2.12.0.9"} {
		before := p[field]
		p[field] = val
		if check() == nil {
			t.Fatal(field)
		}
		p[field] = before
	}
	if validateUpdateArtifact(target, p["version"], p["sha256"], "2.12.0.13", "amd64") == nil {
		t.Fatal("unapproved rollback")
	}
	if validateUpdateArtifact(target, p["version"], p["sha256"], "2.12.0.11", "amd64") != nil {
		t.Fatal("upgrade")
	}
	req := func(s string) *http.Request { u, _ := url.Parse(s); return &http.Request{URL: u} }
	via := []*http.Request{req(target)}
	r := releaseRedirect{}
	if r.Apply(req("https://release-assets.githubusercontent.com/files"), via) != nil {
		t.Fatal("CDN")
	}
	for _, bad := range []string{"https://evil.example", "http://release-assets.githubusercontent.com/x", "https://release-assets.githubusercontent.com.evil.example"} {
		if r.Apply(req(bad), via) == nil {
			t.Fatal("unsafe redirect")
		}
	}
}
