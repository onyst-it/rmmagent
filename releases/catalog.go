// Package releases contains the approved historical digests present at build time.
package releases

import (
	_ "embed"
	"encoding/json"
)

//go:embed approved.json
var catalog []byte

func Approved(version, platform, digest string) bool {
	var versions map[string]struct{ Artifacts map[string]string }
	return digest != "" && json.Unmarshal(catalog, &versions) == nil && versions[version].Artifacts[platform] == digest
}
