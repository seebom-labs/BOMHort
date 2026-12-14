package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

// WebhookPayload is the minimal JSON body delivered to generic webhook targets.
type WebhookPayload struct {
	Event        EventType              `json:"event"`
	Timestamp    string                 `json:"timestamp"`
	Rule         string                 `json:"rule"`
	SBOMID       string                 `json:"sbom_id,omitempty"`
	DocumentName string                 `json:"document_name,omitempty"`
	Project      string                 `json:"project,omitempty"`
	Cluster      string                 `json:"cluster,omitempty"`
	Namespace    string                 `json:"namespace,omitempty"`
	Origin       string                 `json:"origin,omitempty"`
	Finding      *FindingDetail         `json:"finding,omitempty"`
	SBOM         *SBOMSummary           `json:"sbom,omitempty"`
	Policy       *PolicyViolationDetail `json:"policy,omitempty"`
}

// BuildPayload encodes a minimal event payload for the given target type.
func BuildPayload(ruleName string, ev Event, targetType TargetType) ([]byte, error) {
	ts := ev.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	switch targetType {
	case TargetWebhook:
		return json.Marshal(WebhookPayload{
			Event:        ev.Type,
			Timestamp:    ts.Format(time.RFC3339),
			Rule:         ruleName,
			SBOMID:       ev.SBOMID,
			DocumentName: ev.DocumentName,
			Project:      ev.Project,
			Cluster:      ev.Cluster,
			Namespace:    ev.Namespace,
			Origin:       ev.Origin,
			Finding:      ev.Finding,
			SBOM:         ev.SBOM,
			Policy:       ev.Policy,
		})
	case TargetSlack:
		return buildSlackPayload(ruleName, ev)
	case TargetTeams:
		return buildTeamsPayload(ruleName, ev, ts)
	default:
		return nil, fmt.Errorf("unsupported target type %q", targetType)
	}
}

// SignPayload returns the X-BOMHort-Signature header value ("sha256=<hex>").
func SignPayload(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type kvFact struct {
	Label string
	Value string
}

func eventHeadlineAndFacts(ruleName string, ev Event) (string, []kvFact) {
	facts := []kvFact{
		{Label: "Rule", Value: ruleName},
		{Label: "Event", Value: string(ev.Type)},
	}
	if ev.Project != "" {
		facts = append(facts, kvFact{Label: "Project", Value: ev.Project})
	}
	if ev.Cluster != "" {
		facts = append(facts, kvFact{Label: "Cluster", Value: ev.Cluster})
	}
	if ev.Origin != "" {
		facts = append(facts, kvFact{Label: "Origin", Value: ev.Origin})
	}

	switch ev.Type {
	case EventFindingNew, EventFindingKEV:
		if ev.Finding != nil {
			id := ev.Finding.CVEID
			if id == "" {
				id = ev.Finding.VulnID
			}
			sev := ev.Finding.Severity
			if ev.Finding.KEV {
				sev += " (KEV)"
			}
			headline := fmt.Sprintf("[BOMHort] %s finding %s", sev, id)
			if ev.Project != "" {
				headline += " in " + ev.Project
			}
			facts = append(facts,
				kvFact{Label: "Vulnerability", Value: id},
				kvFact{Label: "Severity", Value: sev},
				kvFact{Label: "Package", Value: ev.Finding.PURL},
			)
			if ev.Finding.FixedVersion != "" {
				facts = append(facts, kvFact{Label: "Fixed Version", Value: ev.Finding.FixedVersion})
			}
			if ev.Finding.Summary != "" {
				facts = append(facts, kvFact{Label: "Summary", Value: ev.Finding.Summary})
			}
			return headline, facts
		}
	case EventSBOMIngested:
		name := ev.DocumentName
		if name == "" {
			name = ev.Project
		}
		if name == "" {
			name = ev.SBOMID
		}
		headline := fmt.Sprintf("[BOMHort] SBOM ingested: %s", name)
		if ev.SBOM != nil {
			facts = append(facts,
				kvFact{Label: "Packages", Value: fmt.Sprintf("%d", ev.SBOM.PackageCount)},
				kvFact{Label: "Findings", Value: fmt.Sprintf("%d", ev.SBOM.VulnCount)},
			)
		}
		return headline, facts
	case EventPolicyViolation:
		if ev.Policy != nil {
			headline := fmt.Sprintf("[BOMHort] Policy violation (%s): %s", ev.Policy.Category, ev.Policy.LicenseID)
			if ev.Project != "" {
				headline += " in " + ev.Project
			}
			facts = append(facts,
				kvFact{Label: "License", Value: ev.Policy.LicenseID},
				kvFact{Label: "Category", Value: ev.Policy.Category},
				kvFact{Label: "Non-compliant packages", Value: fmt.Sprintf("%d", ev.Policy.NonCompliantCount)},
			)
			return headline, facts
		}
	}

	return fmt.Sprintf("[BOMHort] %s", ev.Type), facts
}

func escapeSlackMrkdwn(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func buildSlackPayload(ruleName string, ev Event) ([]byte, error) {
	headline, facts := eventHeadlineAndFacts(ruleName, ev)
	fields := make([]map[string]string, 0, len(facts))
	for _, f := range facts {
		fields = append(fields, map[string]string{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*%s:*\n%s", escapeSlackMrkdwn(f.Label), escapeSlackMrkdwn(f.Value)),
		})
	}
	payload := map[string]any{
		"text": headline,
		"blocks": []map[string]any{
			{
				"type": "header",
				"text": map[string]any{
					"type":  "plain_text",
					"text":  truncate(headline, 150),
					"emoji": false,
				},
			},
			{
				"type":   "section",
				"fields": fields,
			},
		},
	}
	return json.Marshal(payload)
}

func buildTeamsPayload(ruleName string, ev Event, ts time.Time) ([]byte, error) {
	headline, facts := eventHeadlineAndFacts(ruleName, ev)
	cardFacts := make([]map[string]string, 0, len(facts)+1)
	for _, f := range facts {
		cardFacts = append(cardFacts, map[string]string{
			"title": f.Label,
			"value": f.Value,
		})
	}
	cardFacts = append(cardFacts, map[string]string{
		"title": "Timestamp",
		"value": ts.Format(time.RFC3339),
	})

	payload := map[string]any{
		"type": "message",
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"contentUrl":  nil,
				"content": map[string]any{
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
					"type":    "AdaptiveCard",
					"version": "1.4",
					"body": []map[string]any{
						{
							"type":   "TextBlock",
							"size":   "Medium",
							"weight": "Bolder",
							"text":   headline,
							"wrap":   true,
						},
						{
							"type":  "FactSet",
							"facts": cardFacts,
						},
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}
