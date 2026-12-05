{{- define "testpassword.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "testpassword.fullname" -}}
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

{{- define "testpassword.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "testpassword.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "testpassword.selectorLabels" -}}
app.kubernetes.io/name: {{ include "testpassword.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Labels of one component: api | ingest | data. Call with (dict "root" . "component" "api"). */}}
{{- define "testpassword.componentLabels" -}}
{{ include "testpassword.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "testpassword.componentSelector" -}}
{{ include "testpassword.selectorLabels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* Image reference for one of pwned-api, pwned-api-s3, pwned-downloader. */}}
{{- define "testpassword.image" -}}
{{- $v := .root.Values.image -}}
{{- $tag := $v.tag | default (printf "v%s" .root.Chart.AppVersion) -}}
{{- $repo := .name -}}
{{- if $v.namespace -}}{{- $repo = printf "%s/%s" (trimSuffix "/" $v.namespace) $repo -}}{{- end -}}
{{- if $v.registry -}}{{- $repo = printf "%s/%s" (trimSuffix "/" $v.registry) $repo -}}{{- end -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}

{{- define "testpassword.apiImage" -}}
{{- include "testpassword.image" (dict "root" . "name" (ternary "pwned-api-s3" "pwned-api" (eq .Values.backend "s3"))) -}}
{{- end -}}

{{/* ---- dir backend storage ------------------------------------------- */}}

{{/* True ("true") when the chart itself renders the data PVC. */}}
{{- define "testpassword.ownsDataClaim" -}}
{{- if and (eq .Values.backend "dir") (or (eq .Values.dir.type "pvc") (and (eq .Values.dir.type "nfs") (eq .Values.dir.nfs.mode "pv"))) -}}true{{- end -}}
{{- end -}}

{{- define "testpassword.dataClaimName" -}}
{{- if eq .Values.dir.type "existingClaim" -}}
{{- .Values.dir.existingClaim -}}
{{- else -}}
{{- printf "%s-data" (include "testpassword.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* PVs are cluster-scoped: the namespace in the name keeps releases apart. */}}
{{- define "testpassword.nfsPvName" -}}
{{- printf "%s-%s-data" .Release.Name .Release.Namespace | trunc 253 | trimSuffix "-" -}}
{{- end -}}

{{/*
The data volume (dir backend). Read-only access is set on the volumeMount,
not here: a read-only volume source can make some block storage attach
read-only to the node, which would break ingest on the same node.
*/}}
{{- define "testpassword.dataVolume" -}}
- name: data
{{- if and (eq .Values.dir.type "nfs") (eq .Values.dir.nfs.mode "inline") }}
  nfs:
    server: {{ .Values.dir.nfs.server | quote }}
    path: {{ .Values.dir.nfs.path | quote }}
{{- else }}
  persistentVolumeClaim:
    claimName: {{ include "testpassword.dataClaimName" . }}
{{- end }}
{{- end -}}

{{/* ---- s3 backend ------------------------------------------------------ */}}

{{- define "testpassword.s3SecretName" -}}
{{- .Values.s3.existingSecret | default (printf "%s-s3" (include "testpassword.fullname" .)) -}}
{{- end -}}

{{/* Ingest's credentials: its own Secret or keys if given, else the API's. */}}
{{- define "testpassword.s3IngestSecretName" -}}
{{- if .Values.s3.ingest.existingSecret -}}
{{- .Values.s3.ingest.existingSecret -}}
{{- else if .Values.s3.ingest.accessKey -}}
{{- printf "%s-s3-ingest" (include "testpassword.fullname" .) -}}
{{- else -}}
{{- include "testpassword.s3SecretName" . -}}
{{- end -}}
{{- end -}}

{{/* Proxy variables for ingest, in both cases: .NET, Python and botocore differ in which they read. */}}
{{- define "testpassword.proxyEnv" -}}
{{- $p := .Values.ingest.proxy -}}
{{- if or $p.url $p.existingSecret -}}
{{- range $name := list "HTTPS_PROXY" "https_proxy" "HTTP_PROXY" "http_proxy" }}
- name: {{ $name }}
  {{- if $p.existingSecret }}
  valueFrom:
    secretKeyRef:
      name: {{ $p.existingSecret }}
      key: url
  {{- else }}
  value: {{ $p.url | quote }}
  {{- end }}
{{- end }}
{{- with $p.noProxy }}
- name: NO_PROXY
  value: {{ . | quote }}
- name: no_proxy
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- end }}

{{/* PWNED_S3_* variables. Call with (dict "root" . "secret" <secret name>). */}}
{{- define "testpassword.s3Env" -}}
- name: PWNED_S3_ENDPOINT
  value: {{ .root.Values.s3.endpoint | quote }}
- name: PWNED_S3_BUCKET
  value: {{ .root.Values.s3.bucket | quote }}
- name: PWNED_S3_REGION
  value: {{ .root.Values.s3.region | quote }}
- name: PWNED_S3_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .secret }}
      key: accessKey
- name: PWNED_S3_SECRET_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .secret }}
      key: secretKey
{{- end -}}

{{/* ---- ingest ----------------------------------------------------------- */}}

{{/* Job spec shared by the CronJob and the install Job, so they cannot drift. */}}
{{- define "testpassword.ingestJobSpec" -}}
{{- $v := .Values.ingest -}}
activeDeadlineSeconds: {{ $v.activeDeadlineSeconds }}
backoffLimit: {{ $v.backoffLimit }}
template:
  metadata:
    labels:
      {{- include "testpassword.componentLabels" (dict "root" . "component" "ingest") | nindent 6 }}
    {{- with $v.podAnnotations }}
    annotations:
      {{- toYaml . | nindent 6 }}
    {{- end }}
  spec:
    restartPolicy: Never
    automountServiceAccountToken: false
    enableServiceLinks: false
    {{- with .Values.image.pullSecrets }}
    imagePullSecrets:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    securityContext:
      {{- toYaml $v.podSecurityContext | nindent 6 }}
    containers:
      - name: ingest
        image: {{ include "testpassword.image" (dict "root" . "name" "pwned-downloader") }}
        imagePullPolicy: {{ .Values.image.pullPolicy }}
        command: [/usr/bin/python3, /app/common/manage.py, ingest]
        {{- if not $v.formats -}}
          {{- fail "testpassword: ingest.formats must list sha1 and/or ntlm, e.g. [sha1] or [sha1, ntlm]" -}}
        {{- end -}}
        {{- $args := list -}}
        {{- if eq (len (uniq $v.formats)) 1 }}{{- $args = append $args (first $v.formats) -}}{{- end -}}
        {{- $args = concat $args $v.extraArgs -}}
        {{- with $args }}
        args:
          {{- toYaml . | nindent 10 }}
        {{- end }}
        env:
          - name: PWNED_DATA_DIR
            value: /data
          {{- include "testpassword.proxyEnv" . | nindent 10 }}
          {{- if eq .Values.backend "s3" }}
          {{- include "testpassword.s3Env" (dict "root" . "secret" (include "testpassword.s3IngestSecretName" .)) | nindent 10 }}
          {{- end }}
        securityContext:
          {{- toYaml $v.containerSecurityContext | nindent 10 }}
        {{- with $v.resources }}
        resources:
          {{- toYaml . | nindent 10 }}
        {{- end }}
        volumeMounts:
          - name: data
            mountPath: /data
    volumes:
      {{- if eq .Values.backend "s3" }}
      - name: data
        {{- if eq $v.staging.type "emptyDir" }}
        emptyDir: {}
        {{- else }}
        persistentVolumeClaim:
          claimName: {{ ternary $v.staging.existingClaim (printf "%s-staging" (include "testpassword.fullname" .)) (eq $v.staging.type "existingClaim") }}
        {{- end }}
      {{- else }}
      {{- include "testpassword.dataVolume" . | nindent 6 }}
      {{- end }}
    {{- with $v.nodeSelector }}
    nodeSelector:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    {{- with $v.tolerations }}
    tolerations:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    {{- with $v.affinity }}
    affinity:
      {{- toYaml . | nindent 6 }}
    {{- end }}
{{- end -}}

{{/* Keep annotation for storage the chart creates. */}}
{{- define "testpassword.keepAnnotation" -}}
{{- if . }}
helm.sh/resource-policy: keep
{{- end }}
{{- end -}}
