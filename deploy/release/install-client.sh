#!/usr/bin/env bash
set -euo pipefail

# Standalone Release-hosted thin bootstrapper for server-hub-installer.
# NEVER served from Hub (Route B zero-trust boundary).

REPO="${SERVER_HUB_REPO:-isolitude/server-hub}"
VERSION="${SERVER_HUB_VERSION:-latest}"

if [[ -n "${SERVER_HUB_BASE_URL:-}" ]]; then
  BASE_URL="${SERVER_HUB_BASE_URL%/}"
elif [[ "$VERSION" == "latest" ]]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

detect_arch() {
  local m
  m="$(uname -m)"
  case "$m" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      if command -v dpkg >/dev/null 2>&1; then
        local d
        d="$(dpkg --print-architecture)"
        if [[ "$d" == "amd64" || "$d" == "arm64" ]]; then
          echo "$d"
          return 0
        fi
      fi
      echo "Unsupported architecture: $m" >&2
      exit 1
      ;;
  esac
}

extract_installer_sha256() {
  local manifest_file="$1"
  local arch="$2"

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$manifest_file" "$arch" <<'PY'
import json, sys
manifest_path, arch = sys.argv[1], sys.argv[2]
with open(manifest_path, "r", encoding="utf-8") as f:
    m = json.load(f)
for a in m.get("artifacts", []):
    if a.get("name") == "server-hub-installer" and a.get("os") == "linux" and a.get("arch") == arch:
        print(a.get("sha256", ""))
        sys.exit(0)
sys.exit(1)
PY
    return $?
  fi

  awk -v arch="$arch" '
    /\{/ { name=""; os=""; a=""; sha="" }
    /"name"[[:space:]]*:/ {
      s=$0; sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", s); sub(/".*/, "", s); name=s
    }
    /"os"[[:space:]]*:/ {
      s=$0; sub(/.*"os"[[:space:]]*:[[:space:]]*"/, "", s); sub(/".*/, "", s); os=s
    }
    /"arch"[[:space:]]*:/ {
      s=$0; sub(/.*"arch"[[:space:]]*:[[:space:]]*"/, "", s); sub(/".*/, "", s); a=s
    }
    /"sha256"[[:space:]]*:/ {
      s=$0; sub(/.*"sha256"[[:space:]]*:[[:space:]]*"/, "", s); sub(/".*/, "", s); sha=s
    }
    /\}/ {
      if (name == "server-hub-installer" && os == "linux" && a == arch && sha != "") {
        print sha
        found=1
        exit 0
      }
    }
    END { if (!found) exit 1 }
  ' "$manifest_file"
}

redact_proxy_url() {
  local raw="$1"
  printf '%s' "$raw" | sed -E 's|^([a-zA-Z0-9+.-]+://)[^/@]+@|\1***@|; s|^[^/@]+@|***@|'
}

has_any_proxy_env() {
  [[ -n "${http_proxy:-}${HTTP_PROXY:-}${https_proxy:-}${HTTPS_PROXY:-}${all_proxy:-}${ALL_PROXY:-}" ]]
}

export_proxy_vars() {
  local http_p="${1:-}"
  local https_p="${2:-}"
  local all_p="${3:-}"
  local no_p="${4:-}"
  if [[ -n "$http_p" ]]; then
    export http_proxy="$http_p" HTTP_PROXY="$http_p"
  fi
  if [[ -n "$https_p" ]]; then
    export https_proxy="$https_p" HTTPS_PROXY="$https_p"
  fi
  if [[ -n "$all_p" ]]; then
    export all_proxy="$all_p" ALL_PROXY="$all_p"
  fi
  if [[ -n "$no_p" ]]; then
    export no_proxy="$no_p" NO_PROXY="$no_p"
  fi
}

apply_parsed_proxy_lines() {
  local parsed="$1"
  local source_label="$2"
  local http_p="" https_p="" all_p="" no_p="" line k v
  while IFS= read -r line; do
    [[ "$line" == *=* ]] || continue
    k="${line%%=*}"
    v="${line#*=}"
    case "$k" in
      http_p) http_p="$v" ;;
      https_p) https_p="$v" ;;
      all_p) all_p="$v" ;;
      no_p) no_p="$v" ;;
    esac
  done <<< "$parsed"
  if [[ -z "$http_p$https_p$all_p" ]]; then
    return 1
  fi
  export_proxy_vars "$http_p" "$https_p" "$all_p" "$no_p"
  local primary="${https_p:-${all_p:-$http_p}}"
  echo "检测到系统代理: $(redact_proxy_url "$primary") (来源: ${source_label})"
  return 0
}

parse_etc_environment_proxy() {
  awk '
    function trim(s) {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      return s
    }
    function unquote(s, n, f, l) {
      n = length(s)
      if (n >= 2) {
        f = substr(s, 1, 1)
        l = substr(s, n, 1)
        if ((f == "\"" && l == "\"") || (f == "\047" && l == "\047")) {
          return substr(s, 2, n - 2)
        }
      }
      return s
    }
    {
      line = trim($0)
      if (line == "" || line ~ /^#/) next
      if (line ~ /^export[[:space:]]+/) {
        sub(/^export[[:space:]]+/, "", line)
        line = trim(line)
      }
      eq = index(line, "=")
      if (eq <= 1) next
      k = trim(substr(line, 1, eq - 1))
      v = trim(unquote(trim(substr(line, eq + 1))))
      if (v != "") vals[k] = v
    }
    END {
      http_p  = (vals["HTTP_PROXY"]  != "" ? vals["HTTP_PROXY"]  : vals["http_proxy"])
      https_p = (vals["HTTPS_PROXY"] != "" ? vals["HTTPS_PROXY"] : vals["https_proxy"])
      all_p   = (vals["ALL_PROXY"]   != "" ? vals["ALL_PROXY"]   : vals["all_proxy"])
      no_p    = (vals["NO_PROXY"]    != "" ? vals["NO_PROXY"]    : vals["no_proxy"])
      if (http_p != "" || https_p != "" || all_p != "") {
        printf "http_p=%s\nhttps_p=%s\nall_p=%s\nno_p=%s\n", http_p, https_p, all_p, no_p
      }
    }
  ' /etc/environment </dev/null 2>/dev/null || true
}

parse_gsettings_proxy() {
  awk '
    function trim(s) {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      return s
    }
    function unquote(s, n) {
      s = trim(s)
      n = length(s)
      if (n >= 2 && substr(s, 1, 1) == "\047" && substr(s, n, 1) == "\047") {
        s = substr(s, 2, n - 2)
        gsub(/\\\047/, "\047", s)
        gsub(/\\\\/, "\\", s)
      } else if (n >= 2 && substr(s, 1, 1) == "\"" && substr(s, n, 1) == "\"") {
        s = substr(s, 2, n - 2)
        gsub(/\\"/, "\"", s)
        gsub(/\\\\/, "\\", s)
      }
      return s
    }
    function port_val(raw, n, arr) {
      n = split(trim(raw), arr, /[[:space:]]+/)
      if (n == 0) return 0
      if (arr[n] ~ /^[0-9]+$/) return arr[n] + 0
      return 0
    }
    function enc_cred(s, i, c, out) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "%") out = out "%25"
        else if (c == "@") out = out "%40"
        else if (c == ":") out = out "%3A"
        else if (c == "/") out = out "%2F"
        else if (c == "?") out = out "%3F"
        else if (c == "#") out = out "%23"
        else if (c == " ") out = out "%20"
        else out = out c
      }
      return out
    }
    function build_url(scheme, host, port, user, pass, auth, h) {
      h = trim(host)
      if (h == "") return ""
      if (h ~ /:\/\//) return h
      if (port <= 0) return ""
      if (index(h, ":") > 0 && substr(h, 1, 1) != "[") h = "[" h "]"
      auth = ""
      if (user != "") {
        auth = enc_cred(user) ":" enc_cred(pass) "@"
      }
      return scheme "://" auth h ":" port
    }
    {
      line = trim($0)
      if (line == "") next
      sp1 = index(line, " ")
      if (sp1 == 0) next
      schema = substr(line, 1, sp1 - 1)
      rest = trim(substr(line, sp1 + 1))
      sp2 = index(rest, " ")
      if (sp2 == 0) next
      key = substr(rest, 1, sp2 - 1)
      val = trim(substr(rest, sp2 + 1))
      vals[schema " " key] = val
    }
    END {
      if (unquote(vals["org.gnome.system.proxy mode"]) != "manual") exit 0
      use_same = (tolower(vals["org.gnome.system.proxy use-same-proxy"]) == "true")
      use_auth = (tolower(vals["org.gnome.system.proxy.http use-authentication"]) == "true")
      auth_user = ""
      auth_pass = ""
      if (use_auth) {
        auth_user = unquote(vals["org.gnome.system.proxy.http authentication-user"])
        auth_pass = unquote(vals["org.gnome.system.proxy.http authentication-password"])
      }
      http_host = unquote(vals["org.gnome.system.proxy.http host"])
      http_port = port_val(vals["org.gnome.system.proxy.http port"])
      http_p = build_url("http", http_host, http_port, auth_user, auth_pass)

      https_host = unquote(vals["org.gnome.system.proxy.https host"])
      https_port = port_val(vals["org.gnome.system.proxy.https port"])
      h_user = ""; h_pass = ""
      if (use_auth && https_host == http_host && https_port == http_port) {
        h_user = auth_user; h_pass = auth_pass
      }
      https_p = build_url("http", https_host, https_port, h_user, h_pass)
      if (use_same && https_p == "" && http_p != "") https_p = http_p

      socks_host = unquote(vals["org.gnome.system.proxy.socks host"])
      socks_port = port_val(vals["org.gnome.system.proxy.socks port"])
      all_p = build_url("socks5h", socks_host, socks_port, "", "")

      raw_no = trim(vals["org.gnome.system.proxy ignore-hosts"])
      no_p = ""
      if (raw_no != "" && raw_no != "@as []" && raw_no != "[]") {
        sub(/^\[/, "", raw_no)
        sub(/\]$/, "", raw_no)
        n = split(raw_no, items, ",")
        for (i = 1; i <= n; i++) {
          it = trim(unquote(items[i]))
          if (it != "") {
            no_p = (no_p == "" ? it : no_p "," it)
          }
        }
      }
      if (http_p != "" || https_p != "" || all_p != "") {
        printf "http_p=%s\nhttps_p=%s\nall_p=%s\nno_p=%s\n", http_p, https_p, all_p, no_p
      }
    }
  '
}

parse_kioslaverc_proxy() {
  local cfg_path="$1"
  awk '
    function trim(s) {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      return s
    }
    function norm_kde(raw, default_scheme, s, last_sp, hp, pp) {
      s = trim(raw)
      if (s == "") return ""
      last_sp = 0
      for (i = length(s); i >= 1; i--) {
        if (substr(s, i, 1) == " ") { last_sp = i; break }
      }
      if (last_sp > 0) {
        hp = trim(substr(s, 1, last_sp - 1))
        pp = trim(substr(s, last_sp + 1))
        if (hp != "" && pp ~ /^[0-9]+$/) {
          if (hp !~ /:\/\// && index(hp, ":") > 0 && substr(hp, 1, 1) != "[") {
            hp = "[" hp "]"
          }
          s = hp ":" pp
        }
      }
      if (s !~ /:\/\//) s = default_scheme "://" s
      if (tolower(substr(s, 1, 8)) == "socks://") s = "socks5h://" substr(s, 9)
      return s
    }
    {
      line = trim($0)
      if (line == "" || line ~ /^[#;]/) next
      if (line ~ /^\[.*\]$/) {
        in_sec = (line == "[Proxy Settings]")
        next
      }
      if (!in_sec) next
      eq = index(line, "=")
      if (eq <= 1) next
      k = trim(substr(line, 1, eq - 1))
      v = trim(substr(line, eq + 1))
      vals[k] = v
    }
    END {
      if (vals["ProxyType"] != "1") exit 0
      http_p  = norm_kde(vals["httpProxy"], "http")
      https_p = norm_kde(vals["httpsProxy"], "http")
      all_p   = norm_kde(vals["socksProxy"], "socks5h")
      no_p    = trim(vals["NoProxyFor"])
      if (http_p != "" || https_p != "" || all_p != "") {
        printf "http_p=%s\nhttps_p=%s\nall_p=%s\nno_p=%s\n", http_p, https_p, all_p, no_p
      }
    }
  ' "$cfg_path" </dev/null 2>/dev/null || true
}

CURL_PROXY_ARGS=()

detect_and_apply_proxy() {
  local explicit_proxy=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --proxy=*)
        explicit_proxy="${1#--proxy=}"
        shift
        ;;
      --proxy)
        if [[ $# -ge 2 ]]; then
          explicit_proxy="$2"
          shift 2
        else
          shift
        fi
        ;;
      *)
        shift
        ;;
    esac
  done

  if [[ -n "$explicit_proxy" ]]; then
    local lower_proxy
    lower_proxy="$(printf '%s' "$explicit_proxy" | tr '[:upper:]' '[:lower:]')"
    case "$lower_proxy" in
      direct|none|off)
        CURL_PROXY_ARGS=(--noproxy '*')
        echo "下载代理: 直连 (已显式禁用代理)"
        ;;
      *)
        CURL_PROXY_ARGS=(--proxy "$explicit_proxy")
        echo "下载代理: $(redact_proxy_url "$explicit_proxy") (来源: --proxy)"
        ;;
    esac
    return 0
  fi

  if has_any_proxy_env; then
    return 0
  fi

  local parsed=""
  if [[ -r /etc/environment ]]; then
    parsed="$(parse_etc_environment_proxy)"
    if [[ -n "$parsed" ]] && apply_parsed_proxy_lines "$parsed" "/etc/environment"; then
      return 0
    fi
  fi

  local sudo_user="" sudo_uid="" sudo_home="" target_home="${HOME:-}" sudo_note=""
  if [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    sudo_user="${SUDO_USER}"
    if command -v getent >/dev/null 2>&1; then
      local pw_entry=""
      pw_entry="$(getent passwd "$sudo_user" </dev/null 2>/dev/null || true)"
      if [[ -n "$pw_entry" ]]; then
        IFS=':' read -r _ _ sudo_uid _ _ sudo_home _ <<< "$pw_entry"
        if [[ -n "$sudo_home" ]]; then
          target_home="$sudo_home"
          sudo_note=" (sudo user: ${sudo_user})"
        fi
      fi
    fi
  fi

  if command -v gsettings >/dev/null 2>&1; then
    local gs_out=""
    if [[ -n "$sudo_user" && -n "$sudo_uid" && -n "$sudo_home" ]]; then
      local rt_dir="/run/user/${sudo_uid}"
      local env_args=("PATH=/usr/local/bin:/usr/bin:/bin" "HOME=${sudo_home}" "USER=${sudo_user}" "XDG_RUNTIME_DIR=${rt_dir}")
      if [[ -S "${rt_dir}/bus" ]]; then
        env_args+=("DBUS_SESSION_BUS_ADDRESS=unix:path=${rt_dir}/bus")
      fi
      if command -v runuser >/dev/null 2>&1; then
        gs_out="$(runuser -u "$sudo_user" -- env "${env_args[@]}" gsettings list-recursively org.gnome.system.proxy </dev/null 2>/dev/null || true)"
      elif command -v su >/dev/null 2>&1; then
        gs_out="$(su -s /bin/sh "$sudo_user" -c 'gsettings list-recursively org.gnome.system.proxy' </dev/null 2>/dev/null || true)"
      fi
    else
      gs_out="$(gsettings list-recursively org.gnome.system.proxy </dev/null 2>/dev/null || true)"
    fi
    if [[ -n "$gs_out" ]]; then
      parsed="$(printf '%s\n' "$gs_out" | parse_gsettings_proxy || true)"
      if [[ -n "$parsed" ]] && apply_parsed_proxy_lines "$parsed" "GNOME system proxy${sudo_note}"; then
        return 0
      fi
    fi
  fi

  if [[ -n "$target_home" && -r "${target_home}/.config/kioslaverc" ]]; then
    parsed="$(parse_kioslaverc_proxy "${target_home}/.config/kioslaverc")"
    if [[ -n "$parsed" ]] && apply_parsed_proxy_lines "$parsed" "KDE system proxy${sudo_note}"; then
      return 0
    fi
  fi
}

ARCH="$(detect_arch)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

detect_and_apply_proxy "$@"

echo "正在从独立发布源下载安装器 (${BASE_URL})..."
curl -fsSL ${CURL_PROXY_ARGS[@]+"${CURL_PROXY_ARGS[@]}"} --connect-timeout 30 --retry 2 --retry-delay 2 -o "$TMP/manifest.json" "${BASE_URL}/manifest.json"
curl -fsSL ${CURL_PROXY_ARGS[@]+"${CURL_PROXY_ARGS[@]}"} --connect-timeout 30 --retry 2 --retry-delay 2 -o "$TMP/manifest.json.sig" "${BASE_URL}/manifest.json.sig"
curl -fsSL ${CURL_PROXY_ARGS[@]+"${CURL_PROXY_ARGS[@]}"} --connect-timeout 30 --retry 2 --retry-delay 2 -o "$TMP/release.pub" "${BASE_URL}/release.pub"
curl -fsSL ${CURL_PROXY_ARGS[@]+"${CURL_PROXY_ARGS[@]}"} --connect-timeout 30 --retry 2 --retry-delay 2 -o "$TMP/server-hub-installer" "${BASE_URL}/server-hub-installer_linux_${ARCH}"

if command -v minisign >/dev/null 2>&1; then
  echo "正在使用 minisign 校验 manifest.json.sig..."
  minisign -V -p "$TMP/release.pub" -m "$TMP/manifest.json" -x "$TMP/manifest.json.sig"
else
  echo "提示: 未检测到 minisign，跳过引导阶段清单验签（安装器启动后将使用内置公钥强制验签）。"
fi

EXPECTED_SHA="$(extract_installer_sha256 "$TMP/manifest.json" "$ARCH")"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "错误: manifest.json 中未找到 server-hub-installer (linux/${ARCH}) 的校验和。" >&2
  exit 1
fi

echo "${EXPECTED_SHA}  ${TMP}/server-hub-installer" | sha256sum -c -
chmod 0755 "$TMP/server-hub-installer"

if [[ ! -t 0 && -r /dev/tty ]]; then
  "$TMP/server-hub-installer" --interactive --source "$BASE_URL" "$@" </dev/tty
else
  "$TMP/server-hub-installer" --interactive --source "$BASE_URL" "$@"
fi
