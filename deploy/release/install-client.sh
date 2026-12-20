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

ARCH="$(detect_arch)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "正在从独立发布源下载安装器 (${BASE_URL})..."
curl -fsSL -o "$TMP/manifest.json" "${BASE_URL}/manifest.json"
curl -fsSL -o "$TMP/manifest.json.sig" "${BASE_URL}/manifest.json.sig"
curl -fsSL -o "$TMP/release.pub" "${BASE_URL}/release.pub"
curl -fsSL -o "$TMP/server-hub-installer" "${BASE_URL}/server-hub-installer_linux_${ARCH}"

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
