// Package webui serves the embedded "VERIBOOT-TPM" v2.0 Hardware-Assurance & Fleet
// Attestation Web Console, Go control-plane endpoints (/api/v1/control/*), and
// an unbuffered HTTP/SSE reverse proxy to the live Rust veriboot-core daemon.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package webui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
	"github.com/limitless-mario/veriboot-tpm/go/internal/dossier"
	"github.com/limitless-mario/veriboot-tpm/go/internal/relyingparty"
)

//go:embed static/*
var embeddedStaticFS embed.FS

const (
	strictUICSP       = "default-src 'self'; style-src 'self'; script-src 'self'"
	standaloneHTMLCSP = "default-src 'none'; style-src 'unsafe-inline'"
	maxProxyReqBytes  = 4 << 20  // 4 MiB max intercepted request body
	maxProxyRespBytes = 64 << 20 // 64 MiB max intercepted response body (16-node remediation reports)
)

// ControlStatus is the JSON response for GET /api/v1/control/status.
type ControlStatus struct {
	Status        string                          `json:"status"`
	Author        string                          `json:"author"`
	Platform      string                          `json:"platform"`
	ControlPlane  string                          `json:"control_plane"`
	Version       string                          `json:"version"`
	GoVersion     string                          `json:"go_version"`
	EngineURL     string                          `json:"engine_url"`
	EngineHealthy bool                            `json:"engine_healthy"`
	Engine        *client.HealthResponse          `json:"engine,omitempty"`
	CachedFleet   *relyingparty.FleetCacheSummary `json:"cached_fleet,omitempty"`
}

// Server serves the embedded VERIBOOT-TPM Web Console, Go control-plane API,
// and unbuffered HTTP/SSE reverse proxy to veriboot-core.
type Server struct {
	engineURL    *url.URL
	rp           *relyingparty.RelyingParty
	proxy        *httputil.ReverseProxy
	apiClient    *http.Client
	streamClient *http.Client
	staticSubFS  fs.FS
	mux          *http.ServeMux

	dossierMu sync.Mutex
}

// NewServer constructs a VERIBOOT-TPM Console Server backed by the given RelyingParty.
func NewServer(rp *relyingparty.RelyingParty) (*Server, error) {
	if rp == nil || rp.Client() == nil {
		return nil, errors.New("relying party with valid veriboot-core client is required")
	}

	parsedURL, err := url.Parse(rp.Client().BaseURL())
	if err != nil {
		return nil, fmt.Errorf("parse engine base URL: %w", err)
	}

	subFS, err := fs.Sub(embeddedStaticFS, "static")
	if err != nil {
		return nil, fmt.Errorf("mount embedded static assets: %w", err)
	}

	transport := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     60 * time.Second,
	}

	proxy := httputil.NewSingleHostReverseProxy(parsedURL)
	proxy.Transport = transport
	proxy.FlushInterval = -1
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, proxyErr error) {
		if errors.Is(proxyErr, context.Canceled) {
			return
		}
		writeJSONError(w, http.StatusBadGateway, "proxy_error", fmt.Sprintf("veriboot-core proxy error: %v", proxyErr))
	}

	s := &Server{
		engineURL: parsedURL,
		rp:        rp,
		proxy:     proxy,
		apiClient: &http.Client{
			Timeout:   120 * time.Second,
			Transport: transport,
		},
		streamClient: &http.Client{
			Timeout:   0,
			Transport: transport.Clone(),
		},
		staticSubFS: subFS,
		mux:         http.NewServeMux(),
	}

	s.registerRoutes()
	return s, nil
}

// Handler returns the root http.Handler wrapped with strict security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applyBaseSecurityHeaders(w)
		s.mux.ServeHTTP(w, r)
	})
}

func applyBaseSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", strictUICSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

func (s *Server) registerRoutes() {
	// Go control-plane endpoints
	s.mux.HandleFunc("GET /api/v1/control/status", s.handleControlStatus)
	s.mux.HandleFunc("GET /api/v1/control/dossier", s.handleControlDossier)

	// Unbuffered SSE proxy
	s.mux.HandleFunc("GET /api/v1/stream", s.handleSSEProxy)

	// Cache-aware proxy routes keeping dossier state synchronized with live console runs
	s.mux.HandleFunc("POST /api/v1/fleet/attest", func(w http.ResponseWriter, r *http.Request) {
		s.handleAttestFleetProxy(w, r, "/api/v1/fleet/attest")
	})
	s.mux.HandleFunc("POST /api/v1/attest/fleet", func(w http.ResponseWriter, r *http.Request) {
		s.handleAttestFleetProxy(w, r, "/api/v1/attest/fleet")
	})
	s.mux.HandleFunc("POST /api/v1/remediate/fleet", s.handleRemediateFleetProxy)
	s.mux.HandleFunc("POST /api/v1/attest/scenario", s.handleAttestScenarioProxy)
	s.mux.HandleFunc("GET /api/v1/ledger/verify", s.handleVerifyLedgerProxy)
	s.mux.HandleFunc("POST /api/v1/reset", s.handleResetProxy)

	// Transparent reverse proxy for /health and all remaining /api/v1/* endpoints
	// (including /api/v1/health, /api/v1/scenarios, /api/v1/policies, /api/v1/sbom/{id},
	// /api/v1/remediate/node, /api/v1/audit/custom-spi).
	s.mux.Handle("GET /health", s.proxy)
	s.mux.Handle("/api/v1/", s.proxy)

	// Embedded VERIBOOT-TPM Web Console static assets
	fileServer := http.FileServer(http.FS(s.staticSubFS))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET and HEAD are supported for static assets")
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) handleControlStatus(w http.ResponseWriter, r *http.Request) {
	healthCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	health, err := s.rp.Client().Health(healthCtx)
	cancel()

	healthy := err == nil && health != nil && strings.EqualFold(health.Status, "ok")
	if !healthy {
		health = nil
	}

	resp := ControlStatus{
		Status:        "ok",
		Author:        client.AuthorAttribution,
		Platform:      client.PlatformName,
		ControlPlane:  client.ControlPlaneName,
		Version:       client.Version,
		GoVersion:     runtime.Version(),
		EngineURL:     s.rp.Client().BaseURL(),
		EngineHealthy: healthy,
		Engine:        health,
		CachedFleet:   s.rp.CachedSummary(),
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleControlDossier(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "html"
	}
	switch format {
	case "html", "md", "markdown", "json":
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid_format", fmt.Sprintf("unsupported dossier format %q (expected html, md, or json)", format))
		return
	}

	seed := client.DefaultSeed
	if rawSeed := strings.TrimSpace(q.Get("seed")); rawSeed != "" {
		parsed, err := strconv.ParseUint(rawSeed, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_seed", fmt.Sprintf("invalid seed %q: %v", rawSeed, err))
			return
		}
		seed = parsed
	}

	policy := strings.TrimSpace(q.Get("policy"))
	fleetSize := client.DefaultFleetSize
	if rawSize := strings.TrimSpace(q.Get("fleet_size")); rawSize != "" {
		parsedSize, err := strconv.Atoi(rawSize)
		if err != nil || parsedSize <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid_fleet_size", fmt.Sprintf("invalid fleet_size %q", rawSize))
			return
		}
		fleetSize = parsedSize
	}

	refresh := q.Get("refresh") == "1" || strings.EqualFold(q.Get("refresh"), "true")
	bundle, err := s.ensureBundle(r.Context(), seed, policy, fleetSize, refresh)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "dossier_generation_failed", fmt.Sprintf("generate compliance dossier: %v", err))
		return
	}

	disposition := "inline"
	if q.Get("download") == "1" || strings.EqualFold(q.Get("download"), "true") {
		disposition = "attachment"
	}

	w.Header().Set("Cache-Control", "no-store")
	switch format {
	case "html":
		out, err := dossier.RenderHTML(bundle)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "render_error", fmt.Sprintf("render HTML dossier: %v", err))
			return
		}
		w.Header().Set("Content-Security-Policy", standaloneHTMLCSP)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="veriboot-tpm-dossier.html"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, out)
	case "md", "markdown":
		out, err := dossier.RenderMarkdown(bundle)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "render_error", fmt.Sprintf("render Markdown dossier: %v", err))
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="veriboot-tpm-dossier.md"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, out)
	case "json":
		out, err := dossier.RenderJSON(bundle)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "render_error", fmt.Sprintf("render JSON dossier: %v", err))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="veriboot-tpm-dossier.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, out)
	}
}

func (s *Server) ensureBundle(ctx context.Context, seed uint64, policy string, fleetSize int, refresh bool) (*relyingparty.ComplianceBundle, error) {
	if !refresh {
		cached, err := s.rp.CachedBundle(ctx)
		if err == nil && cached != nil {
			return cached, nil
		}
	}

	s.dossierMu.Lock()
	defer s.dossierMu.Unlock()

	if !refresh {
		cached, err := s.rp.CachedBundle(ctx)
		if err == nil && cached != nil {
			return cached, nil
		}
	}
	return s.rp.RunFleetAuditWithOptions(ctx, seed, policy, fleetSize)
}

func (s *Server) handleAttestFleetProxy(w http.ResponseWriter, r *http.Request, upstreamPath string) {
	s.proxyAndInspectJSON(w, r, upstreamPath, func(status int, body []byte) {
		if status >= 200 && status < 300 {
			var fleet client.FleetAttestationReport
			if err := json.Unmarshal(body, &fleet); err == nil {
				s.rp.RecordFleetReport(&fleet)
			}
		}
	})
}

func (s *Server) handleRemediateFleetProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/remediate/fleet", func(status int, body []byte) {
		if status >= 200 && status < 300 {
			var rem client.FleetRemediationReport
			if err := json.Unmarshal(body, &rem); err == nil {
				s.rp.RecordRemediationReport(&rem)
			}
		}
	})
}

func (s *Server) handleAttestScenarioProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/attest/scenario", func(status int, body []byte) {
		if status >= 200 && status < 300 {
			var sc client.ScenarioAttestationReport
			if err := json.Unmarshal(body, &sc); err == nil {
				s.rp.RecordScenarioReport(&sc)
			}
		}
	})
}

func (s *Server) handleVerifyLedgerProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/ledger/verify", func(status int, body []byte) {
		if status >= 200 && status < 300 {
			var ledger client.LedgerVerificationReport
			if err := json.Unmarshal(body, &ledger); err == nil {
				s.rp.RecordLedgerReport(&ledger)
			}
		}
	})
}

func (s *Server) handleResetProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/reset", func(status int, _ []byte) {
		if status >= 200 && status < 300 {
			s.rp.ResetCache()
		}
	})
}

func (s *Server) proxyAndInspectJSON(w http.ResponseWriter, r *http.Request, upstreamPath string, onResponse func(status int, body []byte)) {
	var reqBytes []byte
	if r.Body != nil {
		limited := io.LimitReader(r.Body, maxProxyReqBytes+1)
		raw, err := io.ReadAll(limited)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "read_body_failed", fmt.Sprintf("read request body: %v", err))
			return
		}
		if len(raw) > maxProxyReqBytes {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds maximum allowed size")
			return
		}
		reqBytes = raw
	}

	target := s.engineURL.String() + upstreamPath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	var bodyReader io.Reader
	if len(reqBytes) > 0 {
		bodyReader = bytes.NewReader(reqBytes)
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, bodyReader)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "upstream_request_error", fmt.Sprintf("build upstream request: %v", err))
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	} else if r.Method == http.MethodPost {
		upReq.Header.Set("Content-Type", "application/json")
	}
	upReq.Header.Set("Accept", "application/json")

	resp, err := s.apiClient.Do(upReq)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		writeJSONError(w, http.StatusBadGateway, "upstream_unreachable", fmt.Sprintf("veriboot-core request failed: %v", err))
		return
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxProxyRespBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_read_error", fmt.Sprintf("read veriboot-core response: %v", err))
		return
	}
	if len(respBytes) > maxProxyRespBytes {
		writeJSONError(w, http.StatusBadGateway, "upstream_too_large", "veriboot-core response exceeded maximum allowed size")
		return
	}

	if onResponse != nil {
		onResponse(resp.StatusCode, respBytes)
	}

	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBytes)
}

func (s *Server) handleSSEProxy(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming_unsupported", "HTTP response writer does not support unbuffered flushing")
		return
	}

	target := s.engineURL.String() + "/api/v1/stream"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "sse_request_error", fmt.Sprintf("build SSE upstream request: %v", err))
		return
	}
	upReq.Header.Set("Accept", "text/event-stream")
	upReq.Header.Set("Cache-Control", "no-cache")

	resp, err := s.streamClient.Do(upReq)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		writeJSONError(w, http.StatusBadGateway, "sse_upstream_error", fmt.Sprintf("connect veriboot-core SSE stream: %v", err))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	buf := make([]byte, 4096)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			flusher.Flush()
		}
		if readErr != nil {
			return
		}
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}
