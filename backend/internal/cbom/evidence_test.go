package cbom

import (
	"fmt"
	"strings"
	"testing"

	json "github.com/goccy/go-json"
)

func TestEndpointEvidence(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","metadata":{"timestamp":"2026-01-02T03:04:05Z",
	 "tools":{"components":[{"name":"scanner"}]},"component":{"description":"source claim"}},
	 "components":[
	  {"type":"application","bom-ref":"endpoint","name":"service","properties":[
	   {"name":"tls:default:group","value":"X25519"},
	   {"name":"tls:default:signature","value":"ECDSA"},
	   {"name":"tls:default:cipher-suite","value":"TLS_AES_256_GCM_SHA384"},
	   {"name":"tls:tls1.2:group","value":"P-256"},
	   {"name":"tls:tls1.2:signature","value":"RSA-PSS"},
	   {"name":"tls:tls1.2:cipher-suite","value":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
	   {"name":"tls:tls1.2:accepted-groups","value":"P-256 P-384"},
	   {"name":"tls:tls1.3:accepted-groups","value":"X25519 P-256"},
	   {"name":"private:key","value":{"secret":"must-not-leak"}}]},
	  {"type":"application","bom-ref":"workload","name":"workload","properties":"not-an-array"},
	  {"type":"cryptographic-asset","bom-ref":"alg","name":"ECDSA","cryptoProperties":{"assetType":"algorithm"}}],
	 "dependencies":[{"ref":"endpoint","dependsOn":["alg","missing","alg"]}]}`
	assets, evidence, err := ExtractDocument(strings.NewReader(input))
	if err != nil || len(assets) != 1 || len(evidence.Endpoints) != 1 {
		t.Fatalf("assets %v evidence %+v err %v", assets, evidence, err)
	}
	e := evidence.Endpoints[0]
	if evidence.Source == nil || evidence.Source.Timestamp != "2026-01-02T03:04:05Z" ||
		evidence.Source.Description != "source claim" || len(evidence.Source.Tools) != 1 ||
		e.DefaultProbe.Group != "X25519" || e.DefaultProbe.Signature != "ECDSA" ||
		e.TLS12Probe.Group != "P-256" || e.TLS12Probe.Signature != "RSA-PSS" ||
		e.TLS12Probe.CipherSuite != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" || len(e.TLS12AcceptedGroups) != 2 ||
		len(e.TLS13AcceptedGroups) != 2 || len(e.DependencyRefs) != 1 || e.DependencyRefs[0] != "alg" || e.DependencyRefsStatus != "incomplete" {
		t.Fatalf("unexpected evidence %+v", evidence)
	}
	raw, err := json.Marshal(evidence)
	if err != nil || strings.Contains(string(raw), "must-not-leak") {
		t.Fatalf("private property leaked: %s (%v)", raw, err)
	}
}

func TestEndpointAmbiguityAndLimits(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
	 {"type":"application","bom-ref":"duplicate","properties":[
	  {"name":"tls:default:group","value":"X25519"},{"name":"tls:default:group","value":"X25519"},
	  {"name":"tls:default:signature","value":{"secret":"no"}},
	  {"name":"tls:tls1.2:group","value":"` + strings.Repeat("x", 257) + `"}]},
	 {"type":"application","bom-ref":"duplicate"},
	 {"type":"cryptographic-asset","bom-ref":"alg"}],
	 "dependencies":[{"ref":"duplicate","dependsOn":["alg"]}]}`
	_, evidence, err := ExtractDocument(strings.NewReader(input))
	if err != nil || len(evidence.Endpoints) != 1 {
		t.Fatalf("evidence %+v err %v", evidence, err)
	}

	e := evidence.Endpoints[0]
	if !e.AmbiguousRef || e.DependencyRefsStatus != "incomplete" || len(e.DependencyRefs) != 0 || len(e.AmbiguousProperties) != 3 ||
		e.DefaultProbe.Group != "" || e.DefaultProbe.Signature != "" || e.TLS12Probe.Group != "" {
		t.Fatalf("ambiguous data accepted: %+v", e)
	}

	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","components":[`)
	for i := 0; i < 1001; i++ {
		if i != 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"application","bom-ref":"e%d","properties":[{"name":"tls:default:group","value":"X25519"}]}`, i)
	}
	b.WriteString(`]}`)
	_, evidence, err = ExtractDocument(strings.NewReader(b.String()))
	if err != nil || len(evidence.Endpoints) != 1000 || !evidence.EndpointsTruncated {
		t.Fatalf("endpoint limit %d truncated %v err %v", len(evidence.Endpoints), evidence.EndpointsTruncated, err)
	}
}

func TestEndpointDependencyStatuses(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","components":[
	  {"type":"application","bom-ref":"missing","properties":[{"name":"tls:default:group","value":"X25519"}]},
	  {"type":"application","bom-ref":"empty","properties":[{"name":"tls:default:group","value":"X25519"}]},
	  {"type":"application","bom-ref":"valid","properties":[{"name":"tls:default:group","value":"X25519"}]},
	  {"type":"application","bom-ref":"bad","properties":[{"name":"tls:default:group","value":"X25519"}]},
	  {"type":"application","bom-ref":"no-list","properties":[{"name":"tls:default:group","value":"X25519"}]},
	  {"type":"cryptographic-asset","bom-ref":"alg"},
	  {"type":"library","bom-ref":"dup"},{"type":"library","bom-ref":"dup"}],
	  "dependencies":[{"ref":"empty","dependsOn":[]},{"ref":"valid","dependsOn":["alg","alg"]},
	  {"ref":"bad","dependsOn":["unknown","dup","bad\nref"]},{"ref":"no-list"}]}`
	_, evidence, err := ExtractDocument(strings.NewReader(input))
	if err != nil || len(evidence.Endpoints) != 5 {
		t.Fatalf("evidence: %+v %v", evidence, err)
	}

	for i, want := range []string{"unreported", "complete", "complete", "incomplete", "incomplete"} {
		if got := evidence.Endpoints[i].DependencyRefsStatus; got != want {
			t.Errorf("endpoint %d status %q, want %q", i, got, want)
		}
	}
}

func TestNestedEndpointEvidenceWithoutCrypto(t *testing.T) {
	input := `{"bomFormat":"CycloneDX","metadata":{"timestamp":"2026-01-02T03:04:05Z",
	  "component":{"type":"application","components":[
	    {"type":"application","bom-ref":"endpoint","properties":[{"name":"tls:default:gr\u006fup","value":"X25519"},{"name":"private","value":"secret"}]},
	    {"type":"application","properties":[{"name":"tls:default:group","value":"P-256"}]}]}},
	  "components":[{"type":"library","bom-ref":"valid"},{"type":"library","bom-ref":"dup"},{"type":"library","bom-ref":"dup"}],
	  "dependencies":[{"ref":"endpoint","dependsOn":["valid","dup","missing"]},{"ref":"endpoint"}]}`
	assets, evidence, err := ExtractDocument(strings.NewReader(input))
	if err != nil || len(assets) != 0 || evidence.Source == nil || len(evidence.Endpoints) != 2 {
		t.Fatalf("assets %+v evidence %+v err %v", assets, evidence, err)
	}
	e := evidence.Endpoints[0]
	if e.DefaultProbe.Group != "X25519" || e.DependencyRefsStatus != "incomplete" ||
		len(e.DependencyRefs) != 1 || e.DependencyRefs[0] != "valid" {
		t.Fatalf("endpoint %+v", e)
	}
	if e = evidence.Endpoints[1]; !e.AmbiguousRef || e.DependencyRefsStatus != "incomplete" || e.DefaultProbe.Group != "P-256" {
		t.Fatalf("endpoint without ref %+v", e)
	}
	raw, err := json.Marshal(evidence)
	if err != nil || strings.Contains(string(raw), "secret") {
		t.Fatalf("unsafe evidence: %s (%v)", raw, err)
	}
}
