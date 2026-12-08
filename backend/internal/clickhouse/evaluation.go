package clickhouse

import (
	"fmt"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
)

// notEvaluatedExpr is advisory.NotEvaluatedReason in SQL for the PURL column
// col (#634): empty when an advisory source covers the PURL, else the reason.
// It takes one parameter, the prefixes from evaluablePrefixes, so the list
// itself lives only in internal/advisory. TestNotEvaluatedExprMatchesGo
// checks both against the same PURLs.
func notEvaluatedExpr(col string) string {
	p := fmt.Sprintf("lowerUTF8(trimBoth(%s))", col)
	return fmt.Sprintf(`multiIf(
		%[1]s = '', '%[2]s',
		arrayExists(pre -> startsWith(%[1]s, pre) AND (
			endsWith(pre, '/') OR length(%[1]s) = length(pre)
			OR position('/@?#', substring(%[1]s, length(pre) + 1, 1)) > 0), ?), '',
		startsWith(%[1]s, 'pkg:generic/'), '%[3]s',
		'%[4]s')`, p, advisory.NotEvaluatedNoPURL, advisory.NotEvaluatedGenericPURL, advisory.NotEvaluatedNoEcosystem)
}

// evaluablePrefixes returns the PURL prefixes some advisory source answers
// for: osv.dev's and the configured feeds'. A Client built without NewClient
// (tests) gets osv.dev's.
func (c *Client) evaluablePrefixes() []string {
	if c.evaluable == nil {
		return advisory.EvaluablePrefixes(nil)
	}
	return c.evaluable
}
