// Command veriboot-ctl is the zero-dependency pure-Go Distributed Fleet
// Remote-Attestation Relying Party, Closed-Loop Autonomous Remediation
// Orchestrator, Rust IPC Supervisor, Concurrent Challenge-Nonce Stress Verifier,
// Compliance Dossier Generator, and Live "VERIBOOT-TPM" v2.0 Web Console Server.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
	"github.com/limitless-mario/veriboot-tpm/go/internal/dossier"
	"github.com/limitless-mario/veriboot-tpm/go/internal/relyingparty"
	"github.com/limitless-mario/veriboot-tpm/go/internal/webui"
)

const (
	defaultBindAddr         = "127.0.0.1:8666"
	defaultStressWorkers    = 4
	defaultStressChallenges = 13
	ctlListenPrefix         = "VERIBOOT_CTL_LISTEN="
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	subcmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	var err error
	switch subcmd {
	case "fleet-demo":
		err = runFleetDemo(ctx, rest, stdout, stderr)
	case "remediate-demo":
		err = runRemediateDemo(ctx, rest, stdout, stderr)
	case "sbom":
		err = runSBOM(ctx, rest, stdout, stderr)
	case "policy-check":
		err = runPolicyCheck(ctx, rest, stdout, stderr)
	case "audit-spi":
		err = runAuditSPI(ctx, rest, stdout, stderr)
	case "attest":
		err = runAttest(ctx, rest, stdout, stderr)
	case "scenarios":
		err = runScenarios(ctx, rest, stdout, stderr)
	case "report":
		err = runReport(ctx, rest, stdout, stderr)
	case "serve":
		err = runServe(ctx, rest, stdout, stderr)
	case "verify":
		err = runVerify(ctx, rest, stdout, stderr)
	case "version", "-v", "--version":
		err = runVersion(rest, stdout)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", subcmd)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `VERIBOOT-TPM // %s v%s — Author: %s

Usage:
  veriboot-ctl <command> [flags]

Commands:
  fleet-demo      Run multi-zone classified fleet attestation (16-node v2 default, optional --stress & dossier export)
  remediate-demo  Execute closed-loop autonomous remediation (5/16 -> 16/16 ADMITTED + PQ ML-KEM-1024+X25519 sessions)
  sbom            Export and verify signed canonical firmware SBOM (veriboot-sbom-v2) + hex diffs for a scenario
  policy-check    Evaluate a scenario against a Zero-Trust admission policy profile with rule-by-rule trace
  audit-spi       Audit a custom SPI-flash firmware image (--hex or --file) with forensic hex-diff & entropy scan
  attest          Attest a single hardware-assurance scenario with optional nonce and replay simulation
  scenarios       List all 12 built-in hardware-assurance scenarios
  report          Generate a standalone compliance dossier in ascii, md, html, or json format
  serve           Start the live 5-tab VERIBOOT-TPM Dark-Ops Web Console & Rust IPC reverse proxy
  verify          Verify the RFC 6962 BLAKE3 + Ed25519 Transparency Ledger of a veriboot-core engine
  version         Print version, runtime, and author attribution

Run "veriboot-ctl <command> --help" for command-specific flags.
`, client.ControlPlaneName, client.Version, client.AuthorAttribution)
}

func runVersion(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "output version metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *asJSON {
		payload := map[string]string{
			"control_plane": client.ControlPlaneName,
			"platform":      client.PlatformName,
			"version":       client.Version,
			"author":        client.AuthorAttribution,
			"go_version":    runtime.Version(),
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	fmt.Fprintf(stdout, "%s v%s (%s) | Author: %s | Runtime: %s\n",
		client.ControlPlaneName, client.Version, client.PlatformName, client.AuthorAttribution, runtime.Version())
	return nil
}

func pickEngineURL(engineURL, coreURL string) string {
	if s := strings.TrimSpace(coreURL); s != "" {
		return s
	}
	return strings.TrimSpace(engineURL)
}

func connectOrStartEngine(ctx context.Context, engineURL, engineBin string) (*client.Client, func(), error) {
	if trimmedURL := strings.TrimSpace(engineURL); trimmedURL != "" {
		cli, err := client.NewClient(trimmedURL)
		if err != nil {
			return nil, nil, err
		}
		return cli, func() {}, nil
	}

	managed, err := client.StartManagedEngine(ctx, engineBin)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = managed.Stop(stopCtx)
	}
	return managed.Client(), cleanup, nil
}

func renderBundleByFormat(bundle *relyingparty.ComplianceBundle, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "ascii", "text":
		return dossier.RenderASCII(bundle)
	case "json":
		return dossier.RenderJSON(bundle)
	case "md", "markdown":
		return dossier.RenderMarkdown(bundle)
	case "html":
		return dossier.RenderHTML(bundle)
	default:
		return "", fmt.Errorf("unsupported format %q (expected ascii, json, md, or html)", format)
	}
}

func runFleetDemo(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("fleet-demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary (defaults to VERIBOOT_CORE_BIN or auto-discovery)")
	engineURL := fs.String("engine-url", "", "optional URL of an already running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	seed := fs.Uint64("seed", client.DefaultSeed, "deterministic seed for the classified fleet")
	policy := fs.String("policy", client.DefaultPolicyProfile, "Zero-Trust policy profile (CLASSIFIED_TOP_SECRET, CONFIDENTIAL_CLOUD, STANDARD_ENTERPRISE)")
	fleetSize := fs.Int("fleet-size", client.DefaultFleetSize, "classified bare-metal fleet size (16 or 8)")
	stress := fs.Bool("stress", false, "run concurrent crypto/rand challenge-nonce anti-replay stress verification")
	workers := fs.Int("workers", defaultStressWorkers, "concurrent verifier goroutines when --stress is enabled")
	challenges := fs.Int("challenges", defaultStressChallenges, "challenges per worker when --stress is enabled")
	asJSON := fs.Bool("json", false, "output JSON compliance dossier to stdout")
	format := fs.String("format", "ascii", "output format: ascii, json, md, or html")
	dossierHTML := fs.String("dossier-html", "", "optional output path for standalone Dark-Ops HTML compliance dossier")
	dossierMD := fs.String("dossier-md", "", "optional output path for GFM Markdown compliance dossier")
	outPath := fs.String("out", "", "optional output file path for primary rendered dossier")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	rp, err := relyingparty.New(cli)
	if err != nil {
		return err
	}

	bundle, err := rp.RunFleetAuditWithOptions(ctx, *seed, *policy, *fleetSize)
	if err != nil {
		return err
	}

	if *stress {
		stressReport, err := rp.RunAttestationStress(ctx, *workers, *challenges)
		if err != nil {
			return err
		}
		ledgerAfterStress, err := cli.VerifyLedger(ctx)
		if err != nil {
			return fmt.Errorf("verify ledger after stress run: %w", err)
		}
		bundle = relyingparty.BuildComplianceBundle(
			*seed,
			bundle.GeneratedAt,
			bundle.Health,
			bundle.Fleet,
			ledgerAfterStress,
			bundle.LatestScenario,
			stressReport,
		)
	}

	if bundle.Ledger == nil || !bundle.Ledger.Valid {
		return errors.New("transparency ledger verification failed")
	}

	if path := strings.TrimSpace(*dossierHTML); path != "" {
		htmlOut, err := dossier.RenderHTML(bundle)
		if err != nil {
			return err
		}
		if err := writeFileWithParents(path, []byte(htmlOut)); err != nil {
			return fmt.Errorf("write HTML dossier %q: %w", path, err)
		}
		fmt.Fprintf(stderr, "Wrote HTML compliance dossier: %s\n", path)
	}

	if path := strings.TrimSpace(*dossierMD); path != "" {
		mdOut, err := dossier.RenderMarkdown(bundle)
		if err != nil {
			return err
		}
		if err := writeFileWithParents(path, []byte(mdOut)); err != nil {
			return fmt.Errorf("write Markdown dossier %q: %w", path, err)
		}
		fmt.Fprintf(stderr, "Wrote Markdown compliance dossier: %s\n", path)
	}

	chosenFormat := *format
	if *asJSON {
		chosenFormat = "json"
	}
	rendered, err := renderBundleByFormat(bundle, chosenFormat)
	if err != nil {
		return err
	}
	if path := strings.TrimSpace(*outPath); path != "" {
		if err := writeFileWithParents(path, []byte(rendered)); err != nil {
			return fmt.Errorf("write output %q: %w", path, err)
		}
		fmt.Fprintf(stderr, "Wrote %s dossier: %s\n", chosenFormat, path)
		return nil
	}
	_, err = io.WriteString(stdout, rendered)
	return err
}

func runRemediateDemo(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("remediate-demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary")
	engineURL := fs.String("engine-url", "", "optional URL of running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	seed := fs.Uint64("seed", client.DefaultSeed, "deterministic seed")
	policy := fs.String("policy", client.DefaultPolicyProfile, "Zero-Trust policy profile")
	fleetSize := fs.Int("fleet-size", client.DefaultFleetSize, "classified bare-metal fleet size (16 or 8)")
	format := fs.String("format", "ascii", "output format: ascii, json, md, or html")
	asJSON := fs.Bool("json", false, "output JSON remediation dossier")
	outPath := fs.String("out", "", "optional output file path")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	rp, err := relyingparty.New(cli)
	if err != nil {
		return err
	}

	bundle, err := rp.RunRemediationCycle(ctx, *seed, *policy, *fleetSize)
	if err != nil {
		return err
	}

	chosenFormat := *format
	if *asJSON {
		chosenFormat = "json"
	}
	rendered, err := renderBundleByFormat(bundle, chosenFormat)
	if err != nil {
		return err
	}
	if path := strings.TrimSpace(*outPath); path != "" {
		if err := writeFileWithParents(path, []byte(rendered)); err != nil {
			return fmt.Errorf("write remediation output %q: %w", path, err)
		}
		fmt.Fprintf(stderr, "Wrote remediation dossier (%s): %s\n", chosenFormat, path)
		return nil
	}
	_, err = io.WriteString(stdout, rendered)
	return err
}

func runSBOM(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scenario := fs.String("scenario", client.ScenarioHealthy, "scenario ID to export signed SBOM for")
	seed := fs.Uint64("seed", client.DefaultSeed, "deterministic seed")
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary")
	engineURL := fs.String("engine-url", "", "optional URL of running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	outPath := fs.String("out", "", "optional file path to write signed SBOM JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	scID := strings.TrimSpace(*scenario)
	if fs.NArg() > 0 {
		scID = strings.TrimSpace(fs.Arg(0))
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	rp, err := relyingparty.New(cli)
	if err != nil {
		return err
	}

	sbomResp, err := rp.ExportSBOM(ctx, scID, *seed)
	if err != nil {
		return err
	}

	encoded, err := json.MarshalIndent(sbomResp, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal SBOM JSON: %w", err)
	}
	encoded = append(encoded, '\n')

	if path := strings.TrimSpace(*outPath); path != "" {
		if err := writeFileWithParents(path, encoded); err != nil {
			return fmt.Errorf("write SBOM file %q: %w", path, err)
		}
		fmt.Fprintf(stderr, "Wrote verified signed SBOM (%s, %d components): %s\n",
			sbomResp.SBOM.Schema, len(sbomResp.SBOM.Components), path)
		return nil
	}
	_, err = stdout.Write(encoded)
	return err
}

func runPolicyCheck(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("policy-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scenario := fs.String("scenario", client.ScenarioHealthy, "scenario ID to evaluate")
	policy := fs.String("policy", client.DefaultPolicyProfile, "Zero-Trust policy profile")
	seed := fs.Uint64("seed", client.DefaultSeed, "deterministic seed")
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary")
	engineURL := fs.String("engine-url", "", "optional URL of running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	format := fs.String("format", "ascii", "output format: ascii or json")
	asJSON := fs.Bool("json", false, "output JSON policy evaluation")

	if err := fs.Parse(args); err != nil {
		return err
	}
	scID := strings.TrimSpace(*scenario)
	if fs.NArg() > 0 {
		scID = strings.TrimSpace(fs.Arg(0))
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	rp, err := relyingparty.New(cli)
	if err != nil {
		return err
	}

	rep, err := rp.CheckPolicy(ctx, scID, *seed, *policy)
	if err != nil {
		return err
	}

	if *asJSON || strings.EqualFold(strings.TrimSpace(*format), "json") {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	out, err := dossier.RenderScenarioASCII(rep)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, out)
	return err
}

func runAuditSPI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit-spi", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hexInput := fs.String("hex", "", "hex-encoded SPI-flash firmware image bytes")
	filePath := fs.String("file", "", "path to raw binary or hex SPI-flash firmware image file")
	policy := fs.String("policy", client.DefaultPolicyProfile, "Zero-Trust policy profile")
	seed := fs.Uint64("seed", client.DefaultSeed, "deterministic seed for golden reference")
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary")
	engineURL := fs.String("engine-url", "", "optional URL of running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	asJSON := fs.Bool("json", false, "output JSON audit result")

	if err := fs.Parse(args); err != nil {
		return err
	}

	spiHex := strings.TrimSpace(*hexInput)
	if spiHex == "" && strings.TrimSpace(*filePath) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*filePath))
		if err != nil {
			return fmt.Errorf("read SPI file %q: %w", *filePath, err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if _, decErr := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(trimmed, "0x"), "0X")); decErr == nil && len(trimmed) > 0 && len(trimmed)%2 == 0 {
			spiHex = trimmed
		} else {
			spiHex = hex.EncodeToString(raw)
		}
	}
	if spiHex == "" {
		return errors.New("audit-spi requires either --hex <hex> or --file <path>")
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	s := *seed
	res, err := cli.AuditCustomSPIWithOptions(ctx, client.CustomSpiAuditRequest{
		SpiImageHex:   spiHex,
		PolicyProfile: strings.TrimSpace(*policy),
		Seed:          &s,
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	fmt.Fprintf(stdout, "VERIBOOT-TPM v2.0 Custom SPI-Flash Audit | Author: %s\n", res.Author)
	fmt.Fprintf(stdout, "  Verdict: %s | Decision: %s | Score: %d/100 | Policy: %s\n",
		res.Verdict, res.Decision, res.AssuranceScore, res.PolicyProfile)
	fmt.Fprintf(stdout, "  Bytes Inspected: %d (Golden: %d) | Valid FVH1: %v | Max Entropy: %.3f bits/byte\n",
		res.BytesInspected, res.GoldenBytes, res.ValidFvh1Header, res.MaxPaddingEntropy)
	fmt.Fprintf(stdout, "  Hex Diff Hunks: %d | Changed Bytes: %d | Changed Bits: %d | Findings: %d\n",
		res.DiffHunkCount, res.TotalChangedBytes, res.TotalChangedBits, len(res.Findings))
	return nil
}

func runAttest(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scenario := fs.String("scenario", client.ScenarioHealthy, "scenario ID to attest")
	policy := fs.String("policy", client.DefaultPolicyProfile, "Zero-Trust policy profile")
	seed := fs.Uint64("seed", client.DefaultSeed, "deterministic seed")
	nonce := fs.String("nonce", "", "optional 64-char hex verifier nonce")
	replay := fs.Bool("simulate-nonce-replay", false, "simulate stale-nonce replay attack")
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary")
	engineURL := fs.String("engine-url", "", "optional URL of running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	asJSON := fs.Bool("json", false, "output JSON attestation report")

	if err := fs.Parse(args); err != nil {
		return err
	}
	scID := strings.TrimSpace(*scenario)
	if fs.NArg() > 0 {
		scID = strings.TrimSpace(fs.Arg(0))
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	s := *seed
	rep, err := cli.AttestScenario(ctx, client.AttestScenarioRequest{
		ScenarioID:          scID,
		Seed:                &s,
		NonceHex:            strings.TrimSpace(*nonce),
		SimulateNonceReplay: *replay,
		PolicyProfile:       strings.TrimSpace(*policy),
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	out, err := dossier.RenderScenarioASCII(rep)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, out)
	return err
}

func runScenarios(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scenarios", flag.ContinueOnError)
	fs.SetOutput(stderr)
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary")
	engineURL := fs.String("engine-url", "", "optional URL of running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	asJSON := fs.Bool("json", false, "output JSON scenario list")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	list, err := cli.Scenarios(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}
	fmt.Fprintf(stdout, "VERIBOOT-TPM v2.0 Hardware-Assurance Scenarios (%d total) — Author: %s\n", list.Count, client.AuthorAttribution)
	for _, sc := range list.Scenarios {
		fmt.Fprintf(stdout, "  %-28s %-11s (%3d/100)  %s\n", sc.ID, sc.ExpectedDecision, sc.ExpectedScore, sc.Title)
	}
	return nil
}

func runReport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	return runFleetDemo(ctx, args, stdout, stderr)
}

func runServe(ctx context.Context, args []string, _ io.Writer, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindAddr := fs.String("bind", defaultBindAddr, "listen address for VERIBOOT-TPM Web Console")
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary")
	engineURL := fs.String("engine-url", "", "optional URL of an already running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	rp, err := relyingparty.New(cli)
	if err != nil {
		return err
	}

	uiServer, err := webui.NewServer(rp)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", strings.TrimSpace(*bindAddr))
	if err != nil {
		return fmt.Errorf("listen on %q: %w", *bindAddr, err)
	}
	defer ln.Close()

	actualURL := "http://" + ln.Addr().String()
	fmt.Fprintf(stderr, "%s%s\n", ctlListenPrefix, actualURL)
	fmt.Fprintf(stderr, "VERIBOOT-TPM v%s Console listening on %s (Rust core: %s) — Author: %s\n",
		client.Version, actualURL, cli.BaseURL(), client.AuthorAttribution)

	httpServer := &http.Server{
		Handler:           uiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
		close(serveErrCh)
	}()

	select {
	case err := <-serveErrCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutCtx)
		return nil
	}
}

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	engineURL := fs.String("engine-url", "", "URL of running veriboot-core server")
	coreURL := fs.String("core-url", "", "alias for --engine-url")
	engineBin := fs.String("engine-bin", "", "path to Rust veriboot-core binary (used if --engine-url is unset)")
	asJSON := fs.Bool("json", false, "output verification result as JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cli, cleanup, err := connectOrStartEngine(ctx, pickEngineURL(*engineURL, *coreURL), *engineBin)
	if err != nil {
		return err
	}
	defer cleanup()

	health, err := cli.Health(ctx)
	if err != nil {
		return fmt.Errorf("health check failed: %w", err)
	}
	ledger, err := cli.VerifyLedger(ctx)
	if err != nil {
		return fmt.Errorf("ledger verification failed: %w", err)
	}

	if *asJSON {
		out := map[string]any{
			"author": client.AuthorAttribution,
			"health": health,
			"ledger": ledger,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return err
		}
	} else {
		status := "VERIFIED"
		if !ledger.Valid {
			status = "FAILED"
		}
		fmt.Fprintf(stdout, "VERIBOOT-TPM Ledger Verification [%s] | Service: %s v%s | Author: %s\n",
			status, health.Service, health.Version, client.AuthorAttribution)
		fmt.Fprintf(stdout, "  Tree Size: %d | Verified Leaves: %d | Checkpoints: %d | Sig=%v Merkle=%v Inclusion=%v Consistency=%v\n",
			ledger.TreeSize, ledger.VerifiedEntries, ledger.SthCheckpointsVerified,
			ledger.SignatureValid, ledger.MerkleRootValid, ledger.AllInclusionProofsValid, ledger.ConsistencyValid)
		fmt.Fprintf(stdout, "  Merkle Root: %s\n", ledger.RootHash)
	}

	if !ledger.Valid {
		return errors.New("veriboot-core transparency ledger reported invalid state")
	}
	return nil
}

func writeFileWithParents(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
