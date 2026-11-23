#!/usr/bin/env bash
# Build dist/sshwatch-setup.sh: ONE self-extracting file to copy to any Debian/Ubuntu VPS.
#   ./build.sh            ->  dist/sshwatch-setup.sh  (+ dist/sshwatch/ unpacked tree)
#   on the VPS:  sudo bash sshwatch-setup.sh [options]      or      curl -fsSL URL | sudo bash -s -- [options]
set -euo pipefail
cd "$(dirname "$0")"
SRV=../server
OUT=dist
rm -rf "$OUT"; mkdir -p "$OUT/sshwatch/files/examples"
F="$OUT/sshwatch/files"

cp install.sh "$OUT/sshwatch/install.sh"
cp "$SRV/app.py" "$SRV/index.html" "$SRV/explore.html" "$F/"
cp "$SRV/sshpot/pot.py" "$F/"
cp "$SRV/data/common-passwords.txt" "$F/"
cp "$SRV/ops/sshwatch-geoip" "$SRV/ops/sshwatch-hardening.conf" "$F/"
cp templates/sshwatch-nft-update templates/sshwatch-fw templates/sshwatch.env.example "$F/"
cp templates/examples/* "$F/examples/"
# split units.txt ("### name" sections) into separate files
awk -v F="$F" '/^### /{f=F "/" $2; next} {print > f}' templates/units.txt
for f in sshwatch.service sshpot.service sshwatch-nft.service sshwatch-nft.timer sshwatch-geoip.service \
         sshwatch-geoip.timer sshwatch-fw.service sshwatch-fw.timer rsyslog-scan.conf logrotate-scan logrotate-sshpot; do
  [ -s "$F/$f" ] || { echo "missing $f" >&2; exit 1; }
done
# LF line endings everywhere (the payload is edited on Windows)
find "$OUT/sshwatch" -type f -exec sed -i 's/\r$//' {} +
chmod 755 "$OUT/sshwatch/install.sh" "$F/sshwatch-geoip" "$F/sshwatch-nft-update" "$F/sshwatch-fw"
PY=python3; $PY -c 1 2>/dev/null || PY=python
$PY -c "import ast,sys; [ast.parse(open(p,encoding='utf-8').read(), feature_version=(3, 8)) for p in sys.argv[1:]]" \
  "$F/app.py" "$F/pot.py"   # must stay valid Python 3.8 (Ubuntu 20.04)
bash -n "$OUT/sshwatch/install.sh"; bash -n "$F/sshwatch-nft-update"; bash -n "$F/sshwatch-fw"; sh -n "$F/sshwatch-geoip"

ver="$(sed -n 's/^SW_VERSION="\(.*\)"/\1/p' install.sh)"
payload="$(tar -C "$OUT" --owner=0 --group=0 -czf - sshwatch | base64 -w 76)"
sum="$(printf '%s\n' "$payload" | sha256sum | cut -c1-64)"
cat > "$OUT/sshwatch-setup.sh" <<EOF
#!/usr/bin/env bash
# SSHWATCH $ver -- self-extracting installer (live attack dashboard + SSH honeypot)
#   sudo bash sshwatch-setup.sh [options]                    install / upgrade
#   curl -fsSL <url>/sshwatch-setup.sh | sudo bash -s -- [options]
#   sudo bash sshwatch-setup.sh --help                       all options
if [ -z "\${BASH_VERSION:-}" ]; then exec bash "\$0" "\$@"; fi
set -euo pipefail
# Everything runs inside main(): bash has parsed the whole function before it starts, so when the
# script itself arrives on stdin (curl | bash) the payload below can still be read from stdin.
main() {
  [ "\$(id -u)" = 0 ] || { echo "run as root: sudo bash sshwatch-setup.sh \$*" >&2; exit 1; }
  for c in base64 tar gzip sha256sum sed; do
    command -v "\$c" >/dev/null || { echo "missing command: \$c (apt-get install coreutils tar gzip sed)" >&2; exit 1; }
  done
  tmp="\$(mktemp -d /tmp/sshwatch-setup.XXXXXX)"   # global on purpose: the EXIT trap removes it
  trap 'rm -rf "\$tmp"' EXIT
  if [ -f "\$0" ] && grep -q '^__PAYLOAD__\$' "\$0" 2>/dev/null; then
    sed '0,/^__PAYLOAD__\$/d' "\$0" > "\$tmp/payload.b64"
  else
    sed '0,/^__PAYLOAD__\$/d' > "\$tmp/payload.b64"      # piped into bash: the rest of stdin
  fi
  echo "$sum  \$tmp/payload.b64" | sha256sum -c --quiet - 2>/dev/null \\
    || { echo "the installer file is incomplete or corrupted: download it again" >&2; exit 1; }
  base64 -d "\$tmp/payload.b64" | tar -C "\$tmp" -xzf -
  bash "\$tmp/sshwatch/install.sh" "\$@"
}
main "\$@"; exit \$?
__PAYLOAD__
EOF
printf '%s\n' "$payload" >> "$OUT/sshwatch-setup.sh"
chmod 755 "$OUT/sshwatch-setup.sh"
echo "built $OUT/sshwatch-setup.sh ($(du -h "$OUT/sshwatch-setup.sh" | cut -f1), payload sha256 ${sum:0:12}…)"
