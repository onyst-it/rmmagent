package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	rmm "github.com/amidaware/rmmagent/shared"
)

const maxFieldBytes = 128 << 10

type writeResult struct {
	Status string `json:"status"`
	Count  int    `json:"count"`
}

type fieldSources struct {
	overview func(string) map[string]interface{}
	records  func(string, json.RawMessage) (json.RawMessage, error)
}

// This client is deliberately separate from the agent's diagnostic logging,
// insecure test mode, redirects and general-purpose command handlers.
func writeAsset(cfg *rmm.AgentConfig, in io.Reader, out io.Writer, sources fieldSources) error {
	raw, err := io.ReadAll(io.LimitReader(in, maxFieldBytes+1))
	if err != nil || len(raw) > maxFieldBytes || !json.Valid(raw) {
		return fmt.Errorf("invalid or oversized JSON request")
	}
	var body map[string]json.RawMessage
	var operation string
	if json.Unmarshal(raw, &body) != nil || json.Unmarshal(body["operation"], &operation) != nil {
		return fmt.Errorf("invalid request")
	}
	switch operation {
	case "custom", "metadata":
		if len(body) != 2 || body["fields"] == nil {
			return fmt.Errorf("expected fields only")
		}
	case "bitlocker":
		if len(body) != 2 || body["records"] == nil {
			return fmt.Errorf("expected sealed records only")
		}
	case "rotate_admin", "refresh_overview":
		if len(body) != 1 {
			return fmt.Errorf("operation does not take input")
		}
	default:
		return fmt.Errorf("invalid operation")
	}
	endpoint, err := url.Parse(cfg.BaseURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" || (endpoint.Path != "" && endpoint.Path != "/") ||
		cfg.Token == "" || cfg.AgentID == "" || strings.EqualFold(cfg.Insecure, "true") {
		return fmt.Errorf("verified HTTPS agent configuration required")
	}
	endpoint.Path = "/api/v3/asset-fields/"
	if operation == "refresh_overview" {
		// Never forward caller-supplied inventory, opt-ins or target IDs.
		if sources.overview == nil {
			return fmt.Errorf("native overview not available")
		}
		endpoint.Path = "/api/v3/windows-overview/"
		raw, err = json.Marshal(sources.overview(cfg.AgentID))
		if err != nil {
			return fmt.Errorf("could not encode native inventory")
		}
	} else {
		if operation == "bitlocker" {
			if sources.records == nil {
				return fmt.Errorf("approved escrow provider required")
			}
			body["records"], err = sources.records(cfg.AgentID, body["records"])
			if err != nil {
				return fmt.Errorf("verify local escrow approval and signed records")
			}
		}
		// Send exactly the same unambiguous operation we validated above.
		raw, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("invalid request")
		}
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	if cfg.Cert != "" {
		pem, err := os.ReadFile(cfg.Cert)
		pool, perr := x509.SystemCertPool()
		if err != nil || perr != nil || !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("invalid configured CA")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	if cfg.Proxy != "" {
		proxy, err := url.Parse(cfg.Proxy)
		if err != nil || proxy.Host == "" {
			return fmt.Errorf("invalid configured proxy")
		}
		transport.Proxy = http.ProxyURL(proxy)
	}
	client := http.Client{Timeout: 20 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequest(http.MethodPost, endpoint.String(), bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("invalid HTTPS configuration")
	}
	request.Header.Set("Authorization", "Token "+cfg.Token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("field service unreachable or TLS verification failed")
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusNoContent:
		if operation != "refresh_overview" {
			return fmt.Errorf("missing write receipt")
		}
		return json.NewEncoder(out).Encode(writeResult{Status: "reported", Count: 1})
	case http.StatusOK, http.StatusAccepted:
		if operation == "refresh_overview" {
			return fmt.Errorf("unexpected inventory receipt")
		}
	case 400:
		return fmt.Errorf("check field type, option, name and batch size")
	case 401:
		return fmt.Errorf("agent authentication failed")
	case 403:
		return fmt.Errorf("write not permitted by field, group or managed-record policy")
	case 404, 405:
		return fmt.Errorf("field writeback route unavailable")
	case 409:
		return fmt.Errorf("unknown or ambiguous field, stale inventory or conflicting record")
	case 429:
		return fmt.Errorf("field request rate exceeded")
	default:
		return fmt.Errorf("unexpected field service status %d", response.StatusCode)
	}
	result := writeResult{Count: -1}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1025))
	if err != nil || len(data) > 1024 || json.Unmarshal(data, &result) != nil || result.Count < 0 || result.Count > 64 {
		return fmt.Errorf("invalid field service receipt")
	}
	switch result.Status {
	case "updated", "unchanged":
		if response.StatusCode != 200 || operation == "rotate_admin" || (result.Status == "updated") != (result.Count > 0) {
			return fmt.Errorf("unexpected write receipt")
		}
	case "queued", "pending":
		if response.StatusCode != 202 || operation != "rotate_admin" || result.Count > 1 || (result.Status == "queued") != (result.Count == 1) {
			return fmt.Errorf("unexpected rotation receipt")
		}
	default:
		return fmt.Errorf("invalid field service receipt")
	}
	// Never forward arbitrary response bodies, including proxy error pages.
	return json.NewEncoder(out).Encode(result)
}
