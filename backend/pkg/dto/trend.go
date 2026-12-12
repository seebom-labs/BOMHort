package dto

// TrendPoint is one time bucket of GET /api/v1/stats/trend (#518).
//
// The counts describe the state at End: for every project in scope, the
// SBOM that was its latest version at End, with the findings it had then.
type TrendPoint struct {
	// Start and End are the bucket bounds in RFC 3339, UTC. End is exclusive.
	Start string `json:"start"`
	End   string `json:"end"`
	// SBOMsIngested counts the SBOMs in scope ingested inside the bucket.
	SBOMsIngested uint64 `json:"sboms_ingested"`
	// Findings counts open findings by severity. VEX suppressed findings are
	// not in it; they are counted in SuppressedByVEX.
	Findings          SeverityCounts `json:"findings"`
	SuppressedByVEX   uint64         `json:"suppressed_by_vex"`
	LicenseViolations uint64         `json:"license_violations"`
}

// TrendSeries is the response of GET /api/v1/stats/trend.
type TrendSeries struct {
	Granularity string       `json:"granularity"`
	From        string       `json:"from"`
	To          string       `json:"to"`
	Points      []TrendPoint `json:"points"`
}

// ProjectTrendPoint is one version of a project in
// GET /api/v1/projects/{name}/trend.
type ProjectTrendPoint struct {
	SBOMID     string `json:"sbom_id"`
	Version    string `json:"version"`
	IngestedAt string `json:"ingested_at"`
	Packages   uint64 `json:"packages"`
	// Findings counts the open findings of this version by severity.
	Findings        SeverityCounts `json:"findings"`
	SuppressedByVEX uint64         `json:"suppressed_by_vex"`
	// New counts open findings this version has and the previous one did not.
	// Fixed counts open findings the previous version had and this one does
	// not. Both are 0 for the first version.
	New               uint64 `json:"new"`
	Fixed             uint64 `json:"fixed"`
	LicenseViolations uint64 `json:"license_violations"`
}

// ProjectTrend is the response of GET /api/v1/projects/{name}/trend. Points
// are ordered oldest version first.
type ProjectTrend struct {
	Project string              `json:"project"`
	Points  []ProjectTrendPoint `json:"points"`
}
