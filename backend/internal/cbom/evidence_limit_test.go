package cbom

import (
	"fmt"
	"strings"
	"testing"
)

func TestEndpointDependencyLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","components":[{"type":"application","bom-ref":"endpoint","properties":[{"name":"tls:default:group","value":"X25519"}]}`)
	for i := 0; i < 257; i++ {
		fmt.Fprintf(&b, `,{"type":"cryptographic-asset","bom-ref":"a%d"}`, i)
	}
	b.WriteString(`],"dependencies":[{"ref":"endpoint","dependsOn":[`)
	for i := 0; i < 257; i++ {
		if i != 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"a%d"`, i)
	}
	b.WriteString(`]}]}`)
	_, evidence, err := ExtractDocument(strings.NewReader(b.String()))
	if err != nil || len(evidence.Endpoints) != 1 || len(evidence.Endpoints[0].DependencyRefs) != 256 || !evidence.Endpoints[0].DependencyRefsTruncated {
		t.Fatalf("evidence %+v err %v", evidence, err)
	}
}
