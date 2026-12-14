package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultHTTPTimeout = 45 * time.Second
	maxResponseBytes   = 64 << 20 // 64 MiB defensive cap (accommodates 16-node remediation reports)
	maxSSELineBytes    = 1 << 20  // 1 MiB max SSE line
)

// APIError captures structured HTTP error responses returned by veriboot-core.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Endpoint   string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("veriboot-core %s returned HTTP %d (%s): %s", e.Endpoint, e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("veriboot-core %s returned HTTP %d: %s", e.Endpoint, e.StatusCode, e.Message)
}

type rawErrorEnvelope struct {
	Code    string `json:"code"`
	Error   string `json:"error"`
	Message string `json:"message"`
}

// Client is a typed HTTP/JSON and SSE client for the Rust veriboot-core v2.0 API.
type Client struct {
	baseURL      string
	httpClient   *http.Client
	streamClient *http.Client
}

// NewClient constructs a Client pointing at the given veriboot-core base URL.
func NewClient(baseURL string) (*Client, error) {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return nil, errors.New("veriboot-core base URL must not be empty")
	}
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		trimmed = "http://" + trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid veriboot-core base URL %q: %w", baseURL, err)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("veriboot-core base URL %q is missing host", baseURL)
	}
	normalized := strings.TrimRight(parsed.String(), "/")

	transport := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     60 * time.Second,
	}

	return &Client{
		baseURL: normalized,
		httpClient: &http.Client{
			Timeout:   defaultHTTPTimeout,
			Transport: transport,
		},
		streamClient: &http.Client{
			Timeout:   0,
			Transport: transport.Clone(),
		},
	}, nil
}

// BaseURL returns the normalized HTTP base URL of veriboot-core.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Health calls GET /api/v1/health.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Scenarios calls GET /api/v1/scenarios.
func (c *Client) Scenarios(ctx context.Context) (*ScenariosListResponse, error) {
	var out ScenariosListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/scenarios", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPolicies calls GET /api/v1/policies (v2.0).
func (c *Client) ListPolicies(ctx context.Context) (*PoliciesListResponse, error) {
	var out PoliciesListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/policies", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AttestScenario calls POST /api/v1/attest/scenario (v1 + v2.0 backwards-compatible).
func (c *Client) AttestScenario(ctx context.Context, req AttestScenarioRequest) (*ScenarioAttestationReport, error) {
	if strings.TrimSpace(req.ScenarioID) == "" {
		return nil, errors.New("scenario_id is required")
	}
	var out ScenarioAttestationReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/attest/scenario", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AttestScenarioWithPolicy attests a single scenario against a specific Zero-Trust policy profile.
func (c *Client) AttestScenarioWithPolicy(ctx context.Context, scenarioID, nonceHex string, seed uint64, policyProfile string) (*ScenarioAttestationReport, error) {
	req := AttestScenarioRequest{
		ScenarioID:    scenarioID,
		NonceHex:      strings.TrimSpace(nonceHex),
		PolicyProfile: strings.TrimSpace(policyProfile),
	}
	if seed != 0 {
		s := seed
		req.Seed = &s
	}
	return c.AttestScenario(ctx, req)
}

// AttestFleet calls POST /api/v1/attest/fleet with default policy and fleet size (v1 compat).
func (c *Client) AttestFleet(ctx context.Context, seed *uint64) (*FleetAttestationReport, error) {
	req := AttestFleetRequest{Seed: seed}
	var out FleetAttestationReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/attest/fleet", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AttestFleetWithOptions calls POST /api/v1/fleet/attest with explicit seed, policy profile, and fleet size (v2.0).
func (c *Client) AttestFleetWithOptions(ctx context.Context, seed uint64, policyProfile string, fleetSize int) (*FleetAttestationReport, error) {
	req := AttestFleetRequest{
		PolicyProfile: strings.TrimSpace(policyProfile),
	}
	if seed != 0 {
		s := seed
		req.Seed = &s
	}
	if fleetSize > 0 {
		fs := fleetSize
		req.FleetSize = &fs
	}
	var out FleetAttestationReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/fleet/attest", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemediateFleet executes a closed-loop multi-zone autonomous remediation cycle via POST /api/v1/remediate/fleet.
func (c *Client) RemediateFleet(ctx context.Context, seed uint64, policyProfile string, fleetSize int) (*FleetRemediationReport, error) {
	req := RemediateFleetRequest{
		PolicyProfile: strings.TrimSpace(policyProfile),
	}
	if seed != 0 {
		s := seed
		req.Seed = &s
	}
	if fleetSize > 0 {
		fs := fleetSize
		req.FleetSize = &fs
	}
	var out FleetRemediationReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/remediate/fleet", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemediateNode executes a single-node autonomous remediation cycle via POST /api/v1/remediate/node.
func (c *Client) RemediateNode(ctx context.Context, nodeID, scenarioID string, seed uint64, policyProfile string) (*NodeRemediationReport, error) {
	if strings.TrimSpace(scenarioID) == "" {
		return nil, errors.New("scenario_id is required")
	}
	req := RemediateNodeRequest{
		NodeID:        strings.TrimSpace(nodeID),
		ScenarioID:    strings.TrimSpace(scenarioID),
		PolicyProfile: strings.TrimSpace(policyProfile),
	}
	if seed != 0 {
		s := seed
		req.Seed = &s
	}
	var out NodeRemediationReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/remediate/node", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSBOM fetches the signed canonical hardware/firmware SBOM and hex diffs via GET /api/v1/sbom/{scenario_id}.
func (c *Client) GetSBOM(ctx context.Context, scenarioID string, seed uint64) (*SbomEndpointResponse, error) {
	trimmed := strings.TrimSpace(scenarioID)
	if trimmed == "" {
		return nil, errors.New("scenario_id is required")
	}
	path := "/api/v1/sbom/" + url.PathEscape(trimmed)
	if seed != 0 {
		path += "?seed=" + strconv.FormatUint(seed, 10)
	}
	var out SbomEndpointResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AuditCustomSPI submits a hex-encoded SPI-flash image to POST /api/v1/audit/custom-spi.
func (c *Client) AuditCustomSPI(ctx context.Context, spiImageHex, policyProfile string) (*CustomSpiAuditResponse, error) {
	return c.AuditCustomSPIWithOptions(ctx, CustomSpiAuditRequest{
		SpiImageHex:   spiImageHex,
		PolicyProfile: strings.TrimSpace(policyProfile),
	})
}

// AuditCustomSPIWithOptions submits a full CustomSpiAuditRequest to POST /api/v1/audit/custom-spi.
func (c *Client) AuditCustomSPIWithOptions(ctx context.Context, req CustomSpiAuditRequest) (*CustomSpiAuditResponse, error) {
	if strings.TrimSpace(req.SpiImageHex) == "" {
		return nil, errors.New("spi_image_hex is required")
	}
	var out CustomSpiAuditResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/audit/custom-spi", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyLedger calls GET /api/v1/ledger/verify.
func (c *Client) VerifyLedger(ctx context.Context) (*LedgerVerificationReport, error) {
	var out LedgerVerificationReport
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/ledger/verify", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Reset calls POST /api/v1/reset.
func (c *Client) Reset(ctx context.Context) (*ResetResponse, error) {
	var out ResetResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/reset", struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StreamEvents subscribes to GET /api/v1/stream and invokes handler for each SSE
// frame until ctx is cancelled, the handler returns a non-nil error, or the stream closes.
func (c *Client) StreamEvents(ctx context.Context, handler func(StreamEvent) error) error {
	if handler == nil {
		return errors.New("stream event handler must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	endpoint := c.baseURL + "/api/v1/stream"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build SSE request: %w", err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := c.streamClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("connect SSE stream %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return parseAPIError("/api/v1/stream", resp.StatusCode, body)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 16*1024), maxSSELineBytes)

	var (
		eventID   string
		eventName string
		dataLines []string
	)

	dispatch := func() error {
		if len(dataLines) == 0 && eventName == "" {
			return nil
		}
		raw := strings.Join(dataLines, "\n")
		ev := StreamEvent{
			ID:      eventID,
			Event:   eventName,
			RawData: raw,
		}
		if raw != "" {
			var payload SseEventPayload
			if jsonErr := json.Unmarshal([]byte(raw), &payload); jsonErr == nil {
				ev.Payload = &payload
				if ev.Event == "" {
					ev.Event = payload.EventType
				}
			}
		}
		eventID = ""
		eventName = ""
		dataLines = dataLines[:0]
		return handler(ev)
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if err := dispatch(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, hasColon := strings.Cut(line, ":")
		if hasColon {
			val = strings.TrimPrefix(val, " ")
		}
		switch field {
		case "id":
			eventID = val
		case "event":
			eventName = val
		case "data":
			dataLines = append(dataLines, val)
		}
	}

	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("read SSE stream: %w", err)
	}

	if err := dispatch(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, dest any) error {
	if ctx == nil {
		ctx = context.Background()
	}

	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal %s %s request: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build %s %s request: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read %s %s response: %w", method, path, err)
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("%s %s response exceeded %d-byte safety limit", method, path, maxResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(path, resp.StatusCode, raw)
	}

	if dest == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		return fmt.Errorf("decode %s %s response: %w", method, path, err)
	}
	return nil
}

func parseAPIError(endpoint string, statusCode int, body []byte) error {
	var env rawErrorEnvelope
	if err := json.Unmarshal(body, &env); err == nil {
		msg := strings.TrimSpace(env.Error)
		if msg == "" {
			msg = strings.TrimSpace(env.Message)
		}
		if msg != "" || env.Code != "" {
			return &APIError{
				StatusCode: statusCode,
				Code:       strings.TrimSpace(env.Code),
				Message:    msg,
				Endpoint:   endpoint,
			}
		}
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = http.StatusText(statusCode)
	}
	return &APIError{
		StatusCode: statusCode,
		Message:    msg,
		Endpoint:   endpoint,
	}
}
