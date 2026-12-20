#!/usr/bin/env bash
set -euo pipefail

VERSION=""
DIR=""
BASE_URL=""
SECKEY=""
UNENCRYPTED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --dir) DIR="$2"; shift 2 ;;
    --base-url) BASE_URL="$2"; shift 2 ;;
    --seckey) SECKEY="$2"; shift 2 ;;
    --unencrypted) UNENCRYPTED=1; shift ;;
    -h|--help)
      echo "Usage: $0 --version v0.2.0 --dir ./dist --base-url https://github.com/org/repo/releases/download/v0.2.0 --seckey ./release.key [--unencrypted]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$VERSION" || -z "$DIR" || -z "$BASE_URL" || -z "$SECKEY" ]]; then
  echo "Missing required flags: --version, --dir, --base-url, --seckey" >&2
  exit 1
fi

if [[ ! -d "$DIR" ]]; then
  echo "Release directory does not exist: $DIR" >&2
  exit 1
fi

if [[ ! -f "$SECKEY" ]]; then
  echo "Secret key file does not exist: $SECKEY" >&2
  exit 1
fi

MANIFEST_PATH="$DIR/manifest.json"
SIG_PATH="$DIR/manifest.json.sig"

python3 - "$VERSION" "$DIR" "$BASE_URL" "$MANIFEST_PATH" <<'PY'
import datetime, hashlib, json, os, re, sys

version, directory, base_url, out_path = sys.argv[1:]
base_url = base_url.rstrip("/")

artifacts = []
bin_pattern = re.compile(r"^(?P<name>.+)_(?P<os>linux|darwin)_(?P<arch>amd64|arm64)$")
bundle_names = {
    "web-terminal.tar.gz": "web-terminal",
    "systemd-units.tar.gz": "systemd-units",
    "install-client.sh": "install-client.sh",
}
unit_pattern = re.compile(r"^.+\.(service|timer)$")

for entry in sorted(os.listdir(directory)):
    if entry in ("manifest.json", "manifest.json.sig"):
        continue
    full = os.path.join(directory, entry)
    if not os.path.isfile(full):
        continue

    m = bin_pattern.match(entry)
    if m:
        name, os_name, arch_name = m.group("name"), m.group("os"), m.group("arch")
    elif entry in bundle_names:
        name, os_name, arch_name = bundle_names[entry], "any", "any"
    elif unit_pattern.match(entry):
        name, os_name, arch_name = entry, "any", "any"
    else:
        continue

    h = hashlib.sha256()
    with open(full, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    artifacts.append({
        "name": name,
        "os": os_name,
        "arch": arch_name,
        "url": f"{base_url}/{entry}",
        "sha256": h.hexdigest(),
        "size": os.path.getsize(full),
    })

if not artifacts:
    print("ERROR: no matching release artifacts found in", directory, file=sys.stderr)
    sys.exit(1)

manifest = {
    "version": version,
    "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "artifacts": artifacts,
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY

# Note: minisign 2.x auto-detects Ed25519 from -s <seckey>; -E is only for keygen (-G) or default key paths.
MINISIGN_ARGS=(-S -s "$SECKEY" -m "$MANIFEST_PATH" -x "$SIG_PATH" -t "server-hub-release:$VERSION")
if [[ "$UNENCRYPTED" -eq 1 ]]; then
  MINISIGN_ARGS+=(-W)
fi

minisign "${MINISIGN_ARGS[@]}"
echo "Signed manifest written to $MANIFEST_PATH and $SIG_PATH"
