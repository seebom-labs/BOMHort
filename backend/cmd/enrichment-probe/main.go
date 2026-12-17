// Command enrichment-probe inspects a local SBOM file using BOMHort's parser,
// extracts package checksums (#516), enforces private-package and hardened HTTP
// SSRF/size-limit boundaries, and prints a per-ecosystem coverage report.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/enrichmentprobe"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "enrichment-probe: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("enrichment-probe", flag.ContinueOnError)
	sbomPath := fs.String("sbom", "../sboms/_example-intoto.spdx.json", "Path to SPDX, CycloneDX, or in-toto SBOM JSON")
	offline := fs.Bool("offline", true, "Run without outbound network requests (set -offline=false to query deps.dev via hardened HTTP client)")
	asJSON := fs.Bool("json", false, "Emit full JSON report")
	privatePrefixes := fs.String("private-prefixes", "", "Comma-separated private PURL/package prefixes")
	ttl := fs.Duration("ttl", 24*time.Hour, "Cache freshness TTL")
	maxBytes := fs.Int64("max-bytes", enrichmentprobe.DefaultMaxResponseBytes, "Max upstream HTTP response size in bytes")
	if err := fs.Parse(args); err != nil {
		return err
	}

	raw, err := os.ReadFile(*sbomPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", *sbomPath, err)
	}

	var prefixes []string
	for _, p := range strings.Split(*privatePrefixes, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			prefixes = append(prefixes, trimmed)
		}
	}

	guard := enrichmentprobe.DefaultGuardConfig()
	guard.MaxResponseBytes = *maxBytes
	src := enrichmentprobe.NewDepsDevSource("", guard)

	prober := enrichmentprobe.NewProber(
		enrichmentprobe.ProberConfig{
			PrivatePrefixes: prefixes,
			Offline:         *offline,
		},
		enrichmentprobe.NewTTLCache(*ttl),
		enrichmentprobe.NewRateLimitTracker(),
		src,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	report, err := prober.AnalyzeSBOM(ctx, raw, *sbomPath)
	if err != nil {
		return fmt.Errorf("analyze %s: %w", *sbomPath, err)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	fmt.Fprintf(stdout, "SBOM: %s (%s, %d packages, offline=%v)\n",
		report.SBOMName, report.Format, report.PackageCount, *offline)
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tECOSYSTEM\tTOTAL\tOK\tSTALE\tNO_RECORD\tPRIVATE\tUNSUPPORTED\tNO_PURL\tOFFLINE/FAIL\tWITH_HASH\tMAJOR_BEHIND")
	for _, s := range report.Summaries {
		other := s.Total - (s.OK + s.Stale + s.NoRecord + s.Private + s.Unsupported + s.NoPURL)
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n",
			s.Source, s.Ecosystem, s.Total, s.OK, s.Stale, s.NoRecord, s.Private,
			s.Unsupported, s.NoPURL, other, s.WithSBOMHash, s.OutdatedMajor)
	}
	return tw.Flush()
}
