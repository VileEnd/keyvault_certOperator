{{- define "keyvault-certoperator.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "keyvault-certoperator.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "keyvault-certoperator.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "keyvault-certoperator.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "keyvault-certoperator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "keyvault-certoperator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "keyvault-certoperator.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "keyvault-certoperator.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- /*
Charts 0.1.1 to 0.1.3 ask for an image name that did not exist, so every
installation of them that works sets image.tag to one of these. Left in place,
the old program would keep running after an upgrade while Helm and Flux report
success. On the default repository they therefore count as not set.
*/ -}}
{{- define "keyvault-certoperator.imageTag" -}}
{{- $tag := toString (default "" .Values.image.tag) -}}
{{- $old := has $tag (list "v0.1.1" "v0.1.2" "v0.1.3" "latest") -}}
{{- if and $old (eq .Values.image.repository "ghcr.io/vileend/keyvault-certoperator") -}}
{{- $tag = "" -}}
{{- end -}}
{{- default .Chart.AppVersion $tag -}}
{{- end -}}
