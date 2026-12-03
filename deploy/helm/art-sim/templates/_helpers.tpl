{{- define "art-sim.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "art-sim.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "art-sim.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "art-sim.labels" -}}
app.kubernetes.io/name: {{ include "art-sim.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "art-sim.selectorLabels" -}}
app.kubernetes.io/name: {{ include "art-sim.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Job/CronJob pod labels. Deliberately NOT selectorLabels: the Deployment selector, Service, PDB and
HPA select on name+instance, so a job pod carrying both would count toward PDB minAvailable and
skew HPA CPU. Jobs are matched by their own NetworkPolicy via part-of instead.
*/}}
{{- define "art-sim.jobLabels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: {{ include "art-sim.name" . }}
{{- end -}}

{{- define "art-sim.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "art-sim.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Image reference. A digest wins over a tag (immutable, what the release gate attests). There is no
default tag: CI publishes ghcr.io/<owner>/autonomous-red-teaming:<commit sha> only, so a guessed
tag would reference an image that does not exist.
*/}}
{{- define "art-sim.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (required "image.tag (the CI-published commit SHA) or image.digest (sha256:...) is required: the chart has no default image tag" .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* Worker pods: their own name label so they never match the API selector (Service, PDB, HPA). */}}
{{- define "art-sim.workerSelectorLabels" -}}
app.kubernetes.io/name: {{ include "art-sim.name" . }}-worker
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: worker
{{- end -}}

{{/* Console pods: their own name label so they never match the API selector (Service, PDB, HPA). */}}
{{- define "art-sim.consoleSelectorLabels" -}}
app.kubernetes.io/name: {{ include "art-sim.name" . }}-console
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: console
{{- end -}}

{{/* Console image (Dockerfile.console, built by the operator with its own VITE_OIDC_* values). Digest wins over tag. */}}
{{- define "art-sim.consoleImage" -}}
{{- if .Values.console.image.digest -}}
{{- printf "%s@%s" .Values.console.image.repository .Values.console.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.console.image.repository (required "console.image.tag or console.image.digest is required when console.enabled: build Dockerfile.console with your VITE_OIDC_* values and push it (docs/deployment.md)" .Values.console.image.tag) -}}
{{- end -}}
{{- end -}}

{{/*
Non-empty only when secrets are read from the mounted Kubernetes Secret. With aws_secrets_manager /
hashicorp_vault no such Secret exists, and mounting it would leave every pod in ContainerCreating.
*/}}
{{- define "art-sim.mountedSecrets" -}}
{{- if eq (.Values.config.ART_SECRET_PROVIDER | default "mounted") "mounted" -}}true{{- end -}}
{{- end }}
