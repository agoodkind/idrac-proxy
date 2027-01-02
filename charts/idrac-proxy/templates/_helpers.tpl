{{- define "idrac-proxy.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "idrac-proxy.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- include "idrac-proxy.name" . -}}
{{- end -}}
{{- end -}}

{{- define "idrac-proxy.labels" -}}
app.kubernetes.io/name: {{ include "idrac-proxy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app: {{ include "idrac-proxy.name" . }}
{{- end -}}

{{- define "idrac-proxy.selectorLabels" -}}
app: {{ include "idrac-proxy.name" . }}
{{- end -}}
