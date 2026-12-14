{{- /*
Notification rules (#651): where parsing-worker and cve-refresher read
notification-rules.json from. Shared by both workloads and the config ConfigMap
so mounts, volumes, secrets, and NOTIFICATION_* env vars never disagree.

Three mutually exclusive sources:
  custom (default)      rendered into <release>-notification-rules
  existingConfigMap     a ConfigMap managed outside the chart
  source                an https:// URL or s3://bucket/key, fetched by the pods

Webhook URLs and HMAC signing keys live in a Kubernetes Secret referenced via
notificationRules.secretsSecretName (mounted as envFrom secretRef), never in
plaintext ConfigMaps.
*/ -}}

{{- define "bomhort.notificationRules.source" -}}
{{- $nr := .Values.notificationRules | default dict -}}
{{- if $nr.enabled }}{{ $nr.source | default "" | trim }}{{ end -}}
{{- end -}}

{{- /* "true" when a ConfigMap is mounted into the pods. */ -}}
{{- define "bomhort.notificationRules.mounted" -}}
{{- $nr := .Values.notificationRules | default dict -}}
{{- if and $nr.enabled (not (include "bomhort.notificationRules.source" .)) }}true{{ end -}}
{{- end -}}

{{- define "bomhort.notificationRules.file" -}}
{{- $nr := .Values.notificationRules | default dict -}}
{{- $path := $nr.mountPath | default "/data/config/notification-rules/notification-rules.json" -}}
{{- if eq $path "/data/config/notification-rules.json" -}}
{{- $path = "/data/config/notification-rules/notification-rules.json" -}}
{{- end -}}
{{- $path -}}
{{- end -}}

{{- define "bomhort.notificationRules.refreshInterval" -}}
{{- $nr := .Values.notificationRules | default dict -}}
{{- $v := $nr.refreshInterval -}}
{{- if or (kindIs "invalid" $v) (and (kindIs "string" $v) (eq $v "")) }}60s{{ else }}{{ $v | toString }}{{ end -}}
{{- end -}}

{{- define "bomhort.notificationRules.customSet" -}}
{{- $nr := .Values.notificationRules | default dict -}}
{{- if not (or (kindIs "invalid" $nr.custom) (and (kindIs "string" $nr.custom) (eq ($nr.custom | trim) "")) (and (kindIs "map" $nr.custom) (eq (len $nr.custom) 0))) }}true{{ end -}}
{{- end -}}

{{- define "bomhort.notificationRules.validate" -}}
{{- $nr := .Values.notificationRules | default dict -}}
{{- if $nr.enabled -}}
{{- $customSet := include "bomhort.notificationRules.customSet" . -}}
{{- $source := include "bomhort.notificationRules.source" . -}}
{{- if and $nr.existingConfigMap $customSet -}}
{{- fail "notificationRules.existingConfigMap and notificationRules.custom are mutually exclusive: set one of them, not both" -}}
{{- end -}}
{{- if and $source (or $nr.existingConfigMap $customSet) -}}
{{- fail "notificationRules.source is mutually exclusive with notificationRules.custom and notificationRules.existingConfigMap: set one of them" -}}
{{- end -}}
{{- if $customSet -}}
{{- $decoded := $nr.custom -}}
{{- if kindIs "string" $nr.custom -}}
{{- $decoded = mustFromJson $nr.custom -}}
{{- end -}}
{{- if not (and (kindIs "map" $decoded) (hasKey $decoded "rules") (kindIs "slice" $decoded.rules)) -}}
{{- fail "notificationRules.custom must be an object with a rules array" -}}
{{- end -}}
{{- end -}}
{{- if and $source (not (or (hasPrefix "https://" $source) (hasPrefix "s3://" $source))) -}}
{{- fail (printf "notificationRules.source must be an https:// URL or s3://bucket/key (got %q)" $source) -}}
{{- end -}}
{{- $secret := $nr.sourceTokenSecret | default dict -}}
{{- if and $secret.name (not $source) -}}
{{- fail "notificationRules.sourceTokenSecret is only used with notificationRules.source" -}}
{{- end -}}
{{- $interval := include "bomhort.notificationRules.refreshInterval" . -}}
{{- if not (regexMatch "^(0|([0-9]+(\\.[0-9]+)?(ns|us|ms|s|m|h))+)$" $interval) -}}
{{- fail (printf "notificationRules.refreshInterval must be a duration such as 60s or 5m, or 0 to disable reloading (got %q)" $interval) -}}
{{- end -}}
{{- if include "bomhort.notificationRules.mounted" . -}}
{{- $dir := dir (include "bomhort.notificationRules.file" .) -}}
{{- if eq $dir "/" -}}
{{- fail "notificationRules.mountPath must be a file inside a directory of its own, e.g. /data/config/notification-rules/notification-rules.json" -}}
{{- end -}}
{{- $taken := list -}}
{{- if .Values.licensePolicy.enabled }}{{ $taken = append $taken (dir .Values.licensePolicy.mountPath) }}{{ end -}}
{{- if include "bomhort.licenseExceptions.mounted" . }}{{ $taken = append $taken (dir (include "bomhort.licenseExceptions.file" .)) }}{{ end -}}
{{- if include "bomhort.privateVulnerabilities.mounted" . }}{{ $taken = append $taken (dir (include "bomhort.privateVulnerabilities.file" .)) }}{{ end -}}
{{- $pg := .Values.projectGroups | default dict -}}
{{- if $pg.enabled }}{{ $taken = append $taken ($pg.mountDir | default "/data/config/project-groups" | trimSuffix "/") }}{{ end -}}
{{- $taken = append $taken (.Values.sbomSource.mountPath | trimSuffix "/") -}}
{{- range $taken -}}
{{- if or (eq . $dir) (hasPrefix (printf "%s/" $dir) .) -}}
{{- fail (printf "notificationRules.mountPath: its directory %s collides with the mount at %s; give notification rules a directory of its own, e.g. /data/config/notification-rules/notification-rules.json" $dir .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "bomhort.notificationRules.volumeMount" -}}
{{- if include "bomhort.notificationRules.mounted" . }}
- name: notification-rules
  mountPath: {{ dir (include "bomhort.notificationRules.file" .) }}
  readOnly: true
{{- end }}
{{- end -}}

{{- define "bomhort.notificationRules.volume" -}}
{{- if include "bomhort.notificationRules.mounted" . }}
{{- $nr := .Values.notificationRules | default dict }}
- name: notification-rules
  configMap:
    {{- if $nr.existingConfigMap }}
    name: {{ $nr.existingConfigMap }}
    items:
      - key: {{ $nr.existingConfigMapKey | default "notification-rules.json" }}
        path: {{ base (include "bomhort.notificationRules.file" .) }}
    {{- else }}
    name: {{ .Release.Name }}-notification-rules
    {{- if ne (base (include "bomhort.notificationRules.file" .)) "notification-rules.json" }}
    items:
      - key: notification-rules.json
        path: {{ base (include "bomhort.notificationRules.file" .) }}
    {{- end }}
    {{- end }}
{{- end }}
{{- end -}}

{{- define "bomhort.notificationRules.env" -}}
{{- $nr := .Values.notificationRules | default dict }}
{{- $secret := $nr.sourceTokenSecret | default dict }}
{{- if and (include "bomhort.notificationRules.source" .) $secret.name }}
- name: NOTIFICATION_RULES_SOURCE_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $secret.name }}
      key: {{ $secret.key | default "token" }}
{{- end }}
{{- end -}}

{{- define "bomhort.notificationRules.envFrom" -}}
{{- $nr := .Values.notificationRules | default dict }}
{{- if and $nr.enabled $nr.secretsSecretName }}
- secretRef:
    name: {{ $nr.secretsSecretName }}
{{- end }}
{{- end -}}
