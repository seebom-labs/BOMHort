package s3

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetObjectIfMatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-Match") != `"current"` {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, "<Error><Code>PreconditionFailed</Code></Error>")
			return
		}
		w.Header().Set("ETag", `"current"`)
		w.Header().Set("Content-Length", "4")
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "data")
		}
	}))
	defer server.Close()
	useSSL := false
	client, err := NewClient([]BucketConfig{{
		Name: "test-bucket", Endpoint: strings.TrimPrefix(server.URL, "http://"),
		Region: "us-east-1", UseSSL: &useSSL, UsePathStyle: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		etag string
		ok   bool
	}{{"current", true}, {"old", false}, {"", false}} {
		reader, err := client.GetObjectIfMatch(context.Background(), "test-bucket", "key", tt.etag)
		if err == nil {
			_, err = io.ReadAll(reader)
			_ = reader.Close()
		}
		if (err == nil) != tt.ok {
			t.Errorf("ETag %q: error = %v", tt.etag, err)
		}
	}
}
