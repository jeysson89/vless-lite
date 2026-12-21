#!/bin/bash
# Build the OpenWrt 25 (apk v3) package for Free World lite.
#
# Requires: apk.static (apk-tools >= 3.0 with mkpkg) and unshare.
# Run from Windows with:
#   wsl -e bash /mnt/c/.../packaging/build-apk.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(dirname "$HERE")"
OUT="${1:-$SRC/dist}"
APK_BIN="${APK_BIN:-$HOME/apkbuild/sbin/apk.static}"
SIGN_KEY="${APK_SIGN_KEY:-$HOME/.vless-lite/signing.key}"
SIGN_PUB="$HERE/keys/vless-lite.pem"
NAME="vless-lite"
VER="1.11.3-r1"

[ -x "$APK_BIN" ] || { echo "error: apk.static not found at $APK_BIN" >&2; exit 1; }
command -v unshare >/dev/null || { echo "error: unshare not found" >&2; exit 1; }

BUILD="$HOME/.vless-pkgbuild"
rm -rf "$BUILD"
mkdir -p "$BUILD" "$OUT"
cp "$HERE/post-install" "$BUILD/post-install"
cp "$HERE/pre-deinstall" "$BUILD/pre-deinstall"
cp "$HERE/post-deinstall" "$BUILD/post-deinstall"

cat > "$BUILD/inner.sh" <<'INNER'
set -e
STAGE="$BUILD/stage"
rm -rf "$STAGE"
mkdir -p "$STAGE/usr/bin" \
         "$STAGE/usr/share/vless" \
         "$STAGE/usr/share/luci/menu.d" \
         "$STAGE/usr/share/ucode/luci/controller/admin" \
         "$STAGE/usr/share/ucode/luci/template/vless" \
         "$STAGE/www/luci-static/resources/vless" \
         "$STAGE/etc/init.d" \
         "$STAGE/etc/vless/lists"

install -m 0755 "$SRC/vlessclient_mipsle"                                "$STAGE/usr/bin/vlessclient"
install -m 0755 "$SRC/openwrt/usr/bin/vless-fw"                          "$STAGE/usr/bin/vless-fw"
install -m 0755 "$SRC/openwrt/etc/init.d/vless"                          "$STAGE/etc/init.d/vless"
install -m 0644 "$SRC/openwrt/etc/config/vless"                          "$STAGE/usr/share/vless/vless.config"
install -m 0644 "$SRC/openwrt/usr/share/luci/menu.d/vless.json"          "$STAGE/usr/share/luci/menu.d/vless.json"
install -m 0644 "$SRC/openwrt/usr/share/ucode/luci/controller/admin/vless.uc" "$STAGE/usr/share/ucode/luci/controller/admin/vless.uc"
install -m 0644 "$SRC/openwrt/usr/share/ucode/luci/template/vless/index.ut"  "$STAGE/usr/share/ucode/luci/template/vless/index.ut"
install -m 0644 "$SRC/app.js"                                                "$STAGE/www/luci-static/resources/vless/app.js"

# The tree may be checked out on Windows: normalise text files to LF.
find "$STAGE" -type f ! -name vlessclient -print0 | xargs -0 -r sed -i 's/\r$//'
find "$STAGE" -type d -exec chmod 0755 {} +
chown -R 0:0 "$STAGE"

"$APK_BIN" mkpkg -F "$STAGE" \
  -I name:"$NAME" \
  -I version:"$VER" \
  -I arch:mipsel_24kc \
  -I description:"Free World lite - VLESS/VMess/Shadowsocks transparent proxy with LuCI" \
  -I license:MIT \
  -I origin:"$NAME" \
  -I maintainer:"Free World lite" \
  -I depends:"libc nftables dnsmasq luci-base uclient-fetch" \
  -s post-install:"$BUILD/post-install" \
  -s pre-upgrade:"$BUILD/pre-deinstall" \
  -s post-upgrade:"$BUILD/post-install" \
  -s pre-deinstall:"$BUILD/pre-deinstall" \
  -s post-deinstall:"$BUILD/post-deinstall" \
  -o "$OUT/$NAME-$VER.apk"
INNER

export SRC OUT BUILD NAME VER APK_BIN
# A user namespace is the only way to hand root:root to apk mkpkg without real
# root: apk.static is statically linked, so fakeroot cannot intercept its stats.
unshare -r -- bash "$BUILD/inner.sh"

# apk adbsign needs --allow-untrusted even when signing an unsigned package:
# without it, it reports "UNTRUSTED signature" and leaves the file unchanged.
if [ -f "$SIGN_KEY" ]; then
  echo
  echo "== signing: $SIGN_KEY"
  "$APK_BIN" adbsign --allow-untrusted --sign-key "$SIGN_KEY" "$OUT/$NAME-$VER.apk"
  if [ -f "$SIGN_PUB" ]; then
    "$APK_BIN" verify --keys-dir "$HERE/keys" "$OUT/$NAME-$VER.apk"
    cp "$SIGN_PUB" "$OUT/$NAME.pem"
  else
    echo "warning: public key not found at $SIGN_PUB; skipping verification" >&2
  fi
else
  echo
  echo "warning: signing key not found at $SIGN_KEY; package left unsigned" >&2
  echo "         set APK_SIGN_KEY=/path/to/signing.key to sign" >&2
fi

echo
echo "== package:"
ls -la "$OUT/$NAME-$VER.apk"
echo
echo "== metadata:"
"$APK_BIN" adbdump "$OUT/$NAME-$VER.apk" 2>/dev/null | sed -n '1,60p'
