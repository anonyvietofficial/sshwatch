#!/usr/bin/env bash
# Build dist/sshwatch-setup.sh: ONE self-extracting file to copy to any Debian/Ubuntu VPS.
#   ./build.sh            ->  dist/sshwatch-setup.sh  (+ dist/sshwatch/ unpacked tree)
#   on the VPS:  sudo bash sshwatch-setup.sh [install.sh options]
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
cp templates/sshwatch-nft-update templates/sshwatch.env.example "$F/"
cp templates/examples/* "$F/examples/"
# split units.txt ("### name" sections) into separate files
awk -v F="$F" '/^### /{f=F "/" $2; next} {print > f}' templates/units.txt
for f in sshwatch.service sshpot.service sshwatch-nft.service sshwatch-nft.timer rsyslog-scan.conf \
         logrotate-scan logrotate-sshpot; do [ -s "$F/$f" ] || { echo "missing $f" >&2; exit 1; }; done
# LF line endings everywhere (the payload is edited on Windows)
find "$OUT/sshwatch" -type f -exec sed -i 's/\r$//' {} +
chmod 755 "$OUT/sshwatch/install.sh" "$F/sshwatch-geoip" "$F/sshwatch-nft-update"
PY=python3; $PY -c 1 2>/dev/null || PY=python
$PY -c "import ast,sys; [ast.parse(open(p,encoding='utf-8').read()) for p in sys.argv[1:]]" "$F/app.py" "$F/pot.py"
bash -n "$OUT/sshwatch/install.sh"; bash -n "$F/sshwatch-nft-update"; sh -n "$F/sshwatch-geoip"

ver="$(sed -n 's/^SW_VERSION="\(.*\)"/\1/p' install.sh)"
payload="$(tar -C "$OUT" --owner=0 --group=0 -czf - sshwatch | base64 -w 76)"
sum="$(printf '%s\n' "$payload" | sha256sum | cut -c1-64)"
cat > "$OUT/sshwatch-setup.sh" <<EOF
#!/usr/bin/env bash
# SSHWATCH $ver -- self-extracting installer (live attack dashboard + SSH honeypot)
#   sudo bash sshwatch-setup.sh            install / upgrade (asks before moving SSH off port 22)
#   sudo bash sshwatch-setup.sh --help     all options
set -euo pipefail
[ "\$(id -u)" = 0 ] || { echo "run as root: sudo bash \$0 \$*" >&2; exit 1; }
tmp="\$(mktemp -d /tmp/sshwatch-setup.XXXXXX)"
trap 'rm -rf "\$tmp"' EXIT
sed '1,/^__PAYLOAD__\$/d' "\$0" > "\$tmp/payload.b64"
echo "$sum  \$tmp/payload.b64" | sha256sum -c --quiet - || { echo "payload corrupted (download again)" >&2; exit 1; }
base64 -d "\$tmp/payload.b64" | tar -C "\$tmp" -xzf -
bash "\$tmp/sshwatch/install.sh" "\$@"
exit \$?
__PAYLOAD__
EOF
printf '%s\n' "$payload" >> "$OUT/sshwatch-setup.sh"
chmod 755 "$OUT/sshwatch-setup.sh"
echo "built $OUT/sshwatch-setup.sh ($(du -h "$OUT/sshwatch-setup.sh" | cut -f1), payload sha256 ${sum:0:12}…)"
