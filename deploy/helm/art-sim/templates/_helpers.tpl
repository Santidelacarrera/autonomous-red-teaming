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
