package osv

import (
	"context"
	"fmt"
	"log"
	"strings"
)

// SkippedPURL records a PURL that was not evaluated by OSV along with the
// reason it was skipped.
type SkippedPURL struct {
	PURL   string
	Reason string
}

// BatchResult holds the outcome of querying a slice of PURLs against OSV in
// chunks.
type BatchResult struct {
	// Results preserves 1:1 positional alignment with the input purls slice.
	// Entries for empty, skipped, or failed PURLs are zero-value QueryResults.
	Results []QueryResult
	// Checked is the number of non-empty PURLs for which OSV returned a
	// successful response.
	Checked int
	// Skipped lists PURLs rejected locally before querying or isolated as
	// HTTP 400 by recursive chunk splitting.
	Skipped []SkippedPURL
	// Failed lists PURLs whose request failed after retries for a non-400
	// error (such as persistent 5xx responses or network errors).
	Failed []string
}

type indexedPURL struct {
	index int
	purl  string
}

// ValidatePURL reports whether s is syntactically plausible as a Package URL
// for OSV's /v1/querybatch endpoint. If invalid, it returns false and a short
// reason string.
func ValidatePURL(s string) (bool, string) {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false, "purl contains control character"
		}
	}
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return false, `purl scheme is not "pkg"`
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		if reason := validateQualifiers(rest[i+1:]); reason != "" {
			return false, reason
		}
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimLeft(rest, "/")
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" {
		return false, "purl is missing type or name"
	}
	if !isValidPURLType(typ) {
		return false, fmt.Sprintf("invalid purl type: %q", typ)
	}
	if path == "" {
		return false, "purl is missing name"
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 && path[i+1:] == "" {
		return false, "purl is missing name"
	}
	return true, ""
}

func isValidPURLType(typ string) bool {
	if typ == "" || !isASCIIAlpha(typ[0]) {
		return false
	}
	for i := 1; i < len(typ); i++ {
		c := typ[i]
		if !isASCIIAlphaNum(c) && c != '.' && c != '+' && c != '-' {
			return false
		}
	}
	return true
}

func validateQualifiers(raw string) string {
	if raw == "" {
		return ""
	}
	for _, kv := range strings.Split(raw, "&") {
		if kv == "" {
			continue
		}
		k, _, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			return fmt.Sprintf("invalid qualifier: %q", kv)
		}
		if !isValidQualifierKey(k) {
			return fmt.Sprintf("invalid qualifier key: %q", k)
		}
	}
	return ""
}

func isValidQualifierKey(k string) bool {
	if k == "" || !isASCIIAlpha(k[0]) {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if !isASCIIAlphaNum(c) && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlphaNum(c byte) bool {
	return isASCIIAlpha(c) || (c >= '0' && c <= '9')
}

// QueryBatchChunked queries purls in chunks of at most chunkSize using query.
// Empty strings are silently ignored. Malformed PURLs are skipped before any
// request is sent. If query returns an HTTP 400 error (see IsBadRequest) for a
// chunk of size > 1, the chunk is recursively halved and retried so a single
// invalid PURL costs only itself. Non-400 errors record the affected chunk's
// PURLs in BatchResult.Failed without discarding other chunks. A non-nil error
// is returned only when ctx is cancelled.
func QueryBatchChunked(
	ctx context.Context,
	query func(context.Context, []string) (*BatchResponse, error),
	purls []string,
	chunkSize int,
) (*BatchResult, error) {
	if chunkSize <= 0 {
		chunkSize = MaxBatchSize
	}
	out := &BatchResult{
		Results: make([]QueryResult, len(purls)),
	}
	valid := make([]indexedPURL, 0, len(purls))
	for i, p := range purls {
		if p == "" {
			continue
		}
		if ok, reason := ValidatePURL(p); !ok {
			out.Skipped = append(out.Skipped, SkippedPURL{PURL: p, Reason: reason})
			continue
		}
		valid = append(valid, indexedPURL{index: i, purl: p})
	}

	for i := 0; i < len(valid); i += chunkSize {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		chunk := valid[i:min(i+chunkSize, len(valid))]
		if err := queryChunkWithSplit(ctx, query, chunk, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func queryChunkWithSplit(
	ctx context.Context,
	query func(context.Context, []string) (*BatchResponse, error),
	chunk []indexedPURL,
	out *BatchResult,
) error {
	if len(chunk) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	batch := make([]string, len(chunk))
	for i, item := range chunk {
		batch[i] = item.purl
	}

	resp, err := query(ctx, batch)
	if err == nil {
		if resp != nil {
			for j, qr := range resp.Results {
				if j >= len(chunk) {
					break
				}
				out.Results[chunk[j].index] = qr
			}
		}
		out.Checked += len(chunk)
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if IsBadRequest(err) {
		if len(chunk) == 1 {
			out.Skipped = append(out.Skipped, SkippedPURL{PURL: chunk[0].purl, Reason: err.Error()})
			return nil
		}
		mid := len(chunk) / 2
		if err := queryChunkWithSplit(ctx, query, chunk[:mid], out); err != nil {
			return err
		}
		return queryChunkWithSplit(ctx, query, chunk[mid:], out)
	}

	log.Printf("  WARNING: OSV query failed for chunk of %d PURLs: %v", len(chunk), err)
	for _, item := range chunk {
		out.Failed = append(out.Failed, item.purl)
	}
	return nil
}
