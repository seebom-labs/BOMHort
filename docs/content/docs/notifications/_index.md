---
title: "Notification Rules"
linkTitle: "Notifications"
type: docs
weight: 9
description: >
  Alert Slack, Microsoft Teams, or a generic HMAC-signed webhook when new
  findings, SBOM ingestions, or policy violations match config-driven rules.
---

BOMHort can send alerts to Slack, Microsoft Teams, or any generic HTTP webhook
when matching events occur during SBOM ingestion (`parsing-worker`) or daily
vulnerability refreshes (`cve-refresher`).

Notification rules follow the same config-driven pattern as `license-policy.json`
and `private-vulnerabilities.json`: rules are declared in `notification-rules.json`
and reloaded automatically without restarting pods.

## Design Guarantees

- **Minimal payloads only:** Outbound messages include only event metadata and
  finding/SBOM/policy summaries. BOMHort never sends raw SBOM documents, full
  package inventories, or `osv_json` blobs.
- **Deduplicated per target:** A finding matching multiple overlapping rules or
  affecting multiple SBOMs of the same project produces one delivery per unique
  target.
- **Secrets stay in Secrets:** Inline `secret` fields in `notification-rules.json`
  are rejected at load time. Webhook URLs and HMAC signing keys are resolved from
  environment variables injected from a Kubernetes Secret (`url_env` and
  `secret_env`).
- **HTTPS by default:** Non-`https://` target URLs are rejected unless
  `NOTIFICATION_ALLOW_INSECURE_HTTP=true` is explicitly set (for local testing).
  Embedded URL credentials and HTTP redirects are always rejected.
- **Best-effort delivery:** Notification failures are retried with exponential
  backoff and logged without exposing URLs or secrets, and never block SBOM
  ingestion or CVE refreshes.

## Rule File Format (`notification-rules.json`)

```json
{
  "dry_run": false,
  "rules": [
    {
      "name": "prod-critical-findings",
      "events": ["finding.new", "finding.kev"],
      "filter": {
        "severity": ["CRITICAL", "HIGH"],
        "project": ["payments-*", "checkout"],
        "cluster": ["prod-*"],
        "origin": ["ci", "cluster"]
      },
      "targets": [
        {
          "name": "sec-slack",
          "type": "slack",
          "url_env": "SLACK_SECURITY_WEBHOOK_URL"
        },
        {
          "name": "sec-teams",
          "type": "teams",
          "url_env": "TEAMS_SECURITY_WEBHOOK_URL"
        },
        {
          "name": "soar-webhook",
          "type": "webhook",
          "url_env": "SOAR_WEBHOOK_URL",
          "secret_env": "SOAR_WEBHOOK_SECRET"
        }
      ]
    }
  ]
}
```

### Events

| Event | Trigger | Emitted by |
|-------|---------|------------|
| `finding.new` | New non-`not_affected` vulnerability finding | `parsing-worker`, `cve-refresher` |
| `finding.kev` | New vulnerability finding flagged in CISA KEV | `parsing-worker`, `cve-refresher` (when KEV enrichment is active) |
| `sbom.ingested` | SBOM parsed and stored | `parsing-worker` |
| `policy.violation` | License policy violation (non-compliant packages) | `parsing-worker` |

### Filters

Every configured filter field must match (logical AND); values within a list are
matched with logical OR. All comparisons are case-insensitive.

| Field | Accepted forms | Notes |
|-------|----------------|-------|
| `severity` | string or array (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`) | Applies to `finding.new` / `finding.kev` events |
| `kev` | boolean (`true` / `false`) | Requires finding KEV status to match |
| `project` / `projects` | string or array | Exact match or trailing `*` prefix wildcard (e.g. `payments-*`) |
| `cluster` / `clusters` | string or array | Exact match or trailing `*` prefix wildcard (e.g. `prod-*`) |
| `origin` / `origins` | string or array | Exact match or trailing `*` prefix wildcard (e.g. `ci`, `cluster`, `registry`) |

Rules can be disabled without removing them by setting `"enabled": false`.

### Targets

Each rule lists one or more `targets`:

- **`slack`**: Formats a Slack Block Kit message (with mrkdwn escaping).
- **`teams`**: Formats a Microsoft Teams Adaptive Card v1.4 payload.
- **`webhook`**: Sends the minimal JSON event payload directly. When `secret_env`
  is set, BOMHort adds an HMAC-SHA256 signature header:

  ```text
  X-BOMHort-Event: finding.new
  X-BOMHort-Signature: sha256=<lowercase-hex-hmac-sha256>
  ```

  Verify the signature on the receiving server by computing
  `HMAC-SHA256(secret, raw_request_body)` and comparing in constant time against
  the hex digest after `sha256=`.

Each target requires `url_env` (recommended, pointing to an environment variable
injected from a Secret) or `url` (for non-secret endpoints). `url` and `url_env`
are mutually exclusive.

## Retries and Backoff

Transient delivery failures (network errors, HTTP `408`, `429`, and `5xx`) are
retried up to 3 times with exponential backoff starting at `500ms` (capped at
`10s`). When a server responds with `429 Too Many Requests` and a `Retry-After`
header, the retry delay respects `Retry-After` up to the backoff cap. Permanent
`4xx` client errors (such as `400`, `401`, `403`, `404`) are not retried.

## Dry-Run Mode

Dry-run mode evaluates rules, filters, deduplication, and payload construction
without making outbound HTTP requests, logging every delivery that would be sent.

Enable dry-run mode at any of three levels:

1. **Environment / Helm:** `NOTIFICATION_DRY_RUN=true` (or
   `notificationRules.dryRun: true`) overrides all rules globally.
2. **Config file:** `"dry_run": true` at the top level of `notification-rules.json`.
3. **Single rule:** `"dry_run": true` on an individual rule object.

In dry-run mode, unset `url_env` or `secret_env` variables do not fail rule
parsing so rules can be validated before provisioning webhook secrets.

## Kubernetes (Helm)

1. Create a Kubernetes Secret holding the webhook URLs and HMAC signing keys:

   ```bash
   kubectl create secret generic bomhort-notify-secrets -n bomhort \
     --from-literal=SLACK_SECURITY_WEBHOOK_URL='https://hooks.slack.com/services/...' \
     --from-literal=SOAR_WEBHOOK_URL='https://soar.example.com/hooks/bomhort' \
     --from-literal=SOAR_WEBHOOK_SECRET='replace-with-random-secret'
   ```

2. Enable `notificationRules` in `values.yaml`:

   ```yaml
   notificationRules:
     enabled: true
     dryRun: false
     secretsSecretName: bomhort-notify-secrets
     custom:
       rules:
         - name: prod-critical
           events: ["finding.new"]
           filter:
             severity: ["CRITICAL"]
             cluster: ["prod-*"]
           targets:
             - name: sec-slack
               type: slack
               url_env: SLACK_SECURITY_WEBHOOK_URL
   ```

Rules can also be supplied via `notificationRules.existingConfigMap` or a remote
`notificationRules.source` (`https://` or `s3://bucket/key`, with optional
`notificationRules.sourceTokenSecret`).

### Reload Behavior

`parsing-worker` polls the configured file or remote source every
`NOTIFICATION_RULES_REFRESH_INTERVAL` (default: `60s`, `0` to disable polling).
The chart mounts the ConfigMap as a directory without `subPath` and without pod
checksum annotations, so rule updates reach running workers without restarts.
`cve-refresher` loads the rules once per CronJob execution.

## Docker Compose

1. Edit `./sboms/notification-rules.json` with your rules.
2. Export your webhook environment variables (for example in `.env`) and pass
   them into `parsing-worker` / `cve-refresher`, or test safely with:

   ```bash
   NOTIFICATION_DRY_RUN=true docker compose up -d parsing-worker
   ```
