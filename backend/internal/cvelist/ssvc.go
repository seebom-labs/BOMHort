package cvelist

import "strings"

// SSVCDecision computes the CISA Coordinator SSVC v2.0.3 triage outcome
// (Act, Attend, Track*, Track) from the three technical decision points
// published in CISA's Vulnrichment ADP container.
//
// Because CISA ADP records do not specify an organization's Mission &
// Well-Being Impact (MWI), evaluation uses the CISA Coordinator table's
// Medium MWI baseline. Returns "" when any required decision point is empty
// or outside the CISA SSVC vocabulary.
func SSVCDecision(exploitation, automatable, technicalImpact string) string {
	e := normalizeExploitation(exploitation)
	a := normalizeYesNo(automatable)
	ti := normalizeTechnicalImpact(technicalImpact)
	if e == "" || a == "" || ti == "" {
		return ""
	}

	switch e {
	case "active":
		if a == "yes" && ti == "total" {
			return "Act"
		}
		if a == "yes" || ti == "total" {
			return "Attend"
		}
		return "Track"
	case "poc":
		if ti == "total" {
			return "Track*"
		}
		return "Track"
	case "none":
		return "Track"
	default:
		return ""
	}
}

func normalizeExploitation(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "active", "a":
		return "active"
	case "poc", "public poc", "p":
		return "poc"
	case "none", "n":
		return "none"
	default:
		return ""
	}
}

func normalizeYesNo(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "yes", "y":
		return "yes"
	case "no", "n":
		return "no"
	default:
		return ""
	}
}

func normalizeTechnicalImpact(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "total", "t":
		return "total"
	case "partial", "p":
		return "partial"
	default:
		return ""
	}
}
