{{/*
Helpers for mounting an optional air-gapped CISA KEV mirror volume into the
cve-refresher CronJob (#410). Supports either an existing ConfigMap or an
existing PersistentVolumeClaim (mutually exclusive). When a volume is mounted
and feedUrl is empty, KEV_FEED_URL defaults to file://<mountPath>/<fileName>.
*/}}

{{- define "bomhort.kev.validate" -}}
{{- $kev := .Values.cveRefresher.kev | default dict -}}
{{- $cm := $kev.existingConfigMap | default "" -}}
{{- $pvc := $kev.existingClaim | default "" -}}
{{- if and $cm $pvc -}}
{{- fail "cveRefresher.kev: existingConfigMap and existingClaim are mutually exclusive; set only one" -}}
{{- end -}}
{{- if or $cm $pvc -}}
{{- $mp := $kev.mountPath | default "/data/kev" -}}
{{- if not (hasPrefix "/" $mp) -}}
{{- fail (printf "cveRefresher.kev.mountPath must be an absolute path, got %q" $mp) -}}
{{- end -}}
{{- $fn := $kev.fileName | default "known_exploited_vulnerabilities.json" -}}
{{- if or (eq $fn "") (contains "/" $fn) -}}
{{- fail (printf "cveRefresher.kev.fileName must be a plain file name without '/', got %q" $fn) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "bomhort.kev.feedUrl" -}}
{{- include "bomhort.kev.validate" . -}}
{{- $kev := .Values.cveRefresher.kev | default dict -}}
{{- if $kev.feedUrl -}}
{{- $kev.feedUrl -}}
{{- else if or ($kev.existingConfigMap | default "") ($kev.existingClaim | default "") -}}
{{- $mp := ($kev.mountPath | default "/data/kev") | trimSuffix "/" -}}
{{- $fn := $kev.fileName | default "known_exploited_vulnerabilities.json" -}}
{{- printf "file://%s/%s" $mp $fn -}}
{{- end -}}
{{- end -}}

{{- define "bomhort.kev.volumeMount" -}}
{{- include "bomhort.kev.validate" . -}}
{{- $kev := .Values.cveRefresher.kev | default dict -}}
{{- if or ($kev.existingConfigMap | default "") ($kev.existingClaim | default "") }}
- name: kev-mirror
  mountPath: {{ ($kev.mountPath | default "/data/kev") | quote }}
  readOnly: true
{{- end }}
{{- end -}}

{{- define "bomhort.kev.volume" -}}
{{- include "bomhort.kev.validate" . -}}
{{- $kev := .Values.cveRefresher.kev | default dict -}}
{{- if $kev.existingConfigMap }}
- name: kev-mirror
  configMap:
    name: {{ $kev.existingConfigMap | quote }}
{{- else if $kev.existingClaim }}
- name: kev-mirror
  persistentVolumeClaim:
    claimName: {{ $kev.existingClaim | quote }}
    readOnly: true
{{- end }}
{{- end -}}
