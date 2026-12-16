package sbom

import (
	"bytes"
	"fmt"
	"testing"
)

func BenchmarkCycloneDXParse(b *testing.B) {
	for _, cryptoCount := range []int{0, 1000} {
		b.Run(fmt.Sprintf("crypto-%d", cryptoCount), func(b *testing.B) {
			var doc bytes.Buffer
			doc.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","bom-ref":"root","name":"app"}},"components":[`)
			for i := 0; i < 11000; i++ {
				if i > 0 {
					doc.WriteByte(',')
				}
				if i < cryptoCount {
					fmt.Fprintf(&doc, `{"type":"cryptographic-asset","bom-ref":"n%d","name":"RSA","cryptoProperties":{"assetType":"algorithm"}}`, i)
				} else {
					fmt.Fprintf(&doc, `{"type":"library","bom-ref":"n%d","name":"lib%d","purl":"pkg:generic/lib%d@1"}`, i, i, i)
				}
			}
			doc.WriteString(`],"dependencies":[{"ref":"root","dependsOn":["n0"]}`)
			for i := 0; i < 10999; i++ {
				fmt.Fprintf(&doc, `,{"ref":"n%d","dependsOn":["n%d"]}`, i, i+1)
			}
			doc.WriteString(`]}`)
			data := doc.Bytes()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := Parse(bytes.NewReader(data), "benchmark.json", "", false); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
