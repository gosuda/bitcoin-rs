{{- define "bitcoin-rs.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "bitcoin-rs.fullname" -}}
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

{{- define "bitcoin-rs.selectorLabels" -}}
app.kubernetes.io/name: {{ include "bitcoin-rs.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "bitcoin-rs.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "bitcoin-rs.selectorLabels" . }}
app.kubernetes.io/version: {{ default .Chart.AppVersion .Values.image.tag | trunc 63 | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "bitcoin-rs.rpcClientLabel" -}}
bitcoin-rs/rpc-client: {{ include "bitcoin-rs.fullname" . }}
{{- end -}}

{{- define "bitcoin-rs.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "bitcoin-rs.p2pPort" -}}
{{- $defaults := dict "mainnet" 8333 "testnet3" 18333 "testnet4" 48333 "signet" 38333 "regtest" 18444 -}}
{{- $default := get $defaults .Values.network | required "network must be one of mainnet, testnet3, testnet4, signet, regtest" -}}
{{- .Values.ports.p2p | default $default | int -}}
{{- end -}}

{{- define "bitcoin-rs.rpcPort" -}}
{{- $defaults := dict "mainnet" 8332 "testnet3" 18332 "testnet4" 48332 "signet" 38332 "regtest" 18443 -}}
{{- $default := get $defaults .Values.network | required "network must be one of mainnet, testnet3, testnet4, signet, regtest" -}}
{{- .Values.ports.rpc | default $default | int -}}
{{- end -}}

{{- define "bitcoin-rs.rpcEnv" -}}
- name: BITCOIN_RS_RPC_USER
  valueFrom:
    secretKeyRef:
      name: {{ required "rpc.existingSecret is required: create a Secret with the RPC user and password first" .Values.rpc.existingSecret }}
      key: {{ .Values.rpc.userKey }}
- name: BITCOIN_RS_RPC_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ .Values.rpc.existingSecret }}
      key: {{ .Values.rpc.passwordKey }}
{{- end -}}

{{- define "bitcoin-rs.configToml" -}}
{{- range $key, $value := .Values.config }}
{{- if kindIs "float64" $value }}
{{- if eq $value (floor $value) }}
{{ $key }} = {{ int64 $value }}
{{- else }}
{{ $key }} = {{ $value }}
{{- end }}
{{- else if or (kindIs "int" $value) (kindIs "int64" $value) (kindIs "bool" $value) }}
{{ $key }} = {{ $value }}
{{- else if or (kindIs "string" $value) (kindIs "slice" $value) }}
{{ $key }} = {{ $value | toJson }}
{{- else }}
{{- fail (printf "config.%s: put structured values in extraConfigToml" $key) }}
{{- end }}
{{- end }}
{{- with .Values.extraConfigToml }}
{{ . }}
{{- end }}
{{- end -}}
