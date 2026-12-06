{{- define "bitcoin-rs.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
The fullname has at most 52 characters. The Service names add up to nine
characters ("-headless"), and the StatefulSet controller adds an 11-character
revision hash to its name in a pod label, so both stay within 63.
*/}}
{{- define "bitcoin-rs.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 52 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 52 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 52 | trimSuffix "-" -}}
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
{{- else if kindIs "string" $value }}
{{ $key }} = {{ $value | toJson }}
{{- else if kindIs "slice" $value }}
{{- range $value }}
{{- if not (or (kindIs "string" .) (kindIs "float64" .) (kindIs "int" .) (kindIs "int64" .) (kindIs "bool" .)) }}
{{- fail (printf "config.%s: a list holds only strings, numbers, and booleans; put structured values in extraConfigToml" $key) }}
{{- end }}
{{- end }}
{{ $key }} = {{ $value | toJson }}
{{- else }}
{{- fail (printf "config.%s: put structured values in extraConfigToml" $key) }}
{{- end }}
{{- end }}
{{- with .Values.extraConfigToml }}
{{- /* Check the parsed keys. A parse reads quoted and escaped keys as the
       node does, and it skips the content of multi-line strings. */ -}}
{{- $extra := fromToml . }}
{{- if hasKey $extra "Error" }}
{{- fail (printf "extraConfigToml is not valid TOML: %s" (get $extra "Error")) }}
{{- end }}
{{- range $key := include "bitcoin-rs.managedKeys" $ | splitList " " }}
{{- if hasKey $extra $key }}
{{- fail (printf "extraConfigToml: the chart sets %s itself; RPC credentials come only from rpc.existingSecret" $key) }}
{{- end }}
{{- end }}
{{- range $key, $_ := $extra }}
{{- if hasKey $.Values.config $key }}
{{- fail (printf "extraConfigToml: %s is also in config; set it in one place" $key) }}
{{- end }}
{{- end }}
{{ . }}
{{- end }}
{{- end -}}

{{/* Configuration keys that the chart sets from other values, from the Secret, or not at all. */}}
{{- define "bitcoin-rs.managedKeys" -}}
network data_dir p2p_listen rpc_bind metrics_bind public_bind public_allowed_hosts public_allowed_origins rpc_user rpc_password rpc_cookie
{{- end -}}

{{/* Fail when two listeners of the pod use one port. */}}
{{- define "bitcoin-rs.checkPorts" -}}
{{- $ports := dict -}}
{{- $_ := set $ports (include "bitcoin-rs.p2pPort" .) "p2p" -}}
{{- $listeners := list (list "rpc" (include "bitcoin-rs.rpcPort" .)) -}}
{{- if .Values.metrics.enabled }}{{ $listeners = append $listeners (list "metrics.port" (toString .Values.metrics.port)) }}{{ end -}}
{{- if .Values.publicApi.enabled }}{{ $listeners = append $listeners (list "publicApi.port" (toString .Values.publicApi.port)) }}{{ end -}}
{{- range $listeners -}}
{{- $name := index . 0 -}}{{- $port := index . 1 -}}
{{- if hasKey $ports $port -}}
{{- fail (printf "port %s is used by both %s and %s; give each listener its own port" $port (get $ports $port) $name) -}}
{{- end -}}
{{- $_ := set $ports $port $name -}}
{{- end -}}
{{- end -}}
