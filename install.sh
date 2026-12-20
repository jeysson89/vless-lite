#!/bin/sh
# Free World lite installer for OpenWrt (24.x with opkg, 25.x with apk).
#
#   wget -O - https://raw.githubusercontent.com/jeysson89/vless-lite/main/install.sh | sh
#
# Options:
#   --version VER   install a specific release (default: 1.11.0-r1)
#   --file PATH     install a package that is already on the router
#   --uninstall     remove the package (the config is kept)
#   -h, --help      show this help
#
# The installer tries several mirrors because github.com is not reachable from
# every provider; raw.githubusercontent.com and jsDelivr usually are.

set -eu

REPO="jeysson89/vless-lite"
VERSION="1.11.0-r1"
PKG=""
DO_UNINSTALL=0

usage() {
	cat <<EOF
Free World lite installer

Usage: sh install.sh [options]

  --version VER   install a specific release (default: $VERSION)
  --file PATH     install a package file already present on the router
  --uninstall     remove vless-lite (keeps /etc/config/vless)
  -h, --help      show this help
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--version) VERSION="$2"; shift 2 ;;
		--file) PKG="$2"; shift 2 ;;
		--uninstall) DO_UNINSTALL=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) echo "error: unknown option '$1'" >&2; usage >&2; exit 1 ;;
	esac
done

[ "$(id -u)" = "0" ] || { echo "error: run as root" >&2; exit 1; }

if command -v apk >/dev/null 2>&1; then
	PM=apk
elif command -v opkg >/dev/null 2>&1; then
	PM=opkg
else
	echo "error: neither apk nor opkg found; is this OpenWrt?" >&2
	exit 1
fi

if [ "$DO_UNINSTALL" = "1" ]; then
	echo "Removing vless-lite..."
	if [ "$PM" = "apk" ]; then
		apk del vless-lite
	else
		opkg remove vless-lite
	fi
	echo "Removed. Configuration kept in /etc/config/vless."
	exit 0
fi

TAG="v${VERSION%%-*}"

if [ "$PM" = "apk" ]; then
	FILE="vless-lite-$VERSION.apk"
else
	if [ -n "$PKG" ]; then
		PKG_ARCH="mipsel_24kc"
	else
		# Pick the first prebuilt package matching one of the router's
		# architectures (mediatek/filogic reports aarch64_cortex-a53).
		PKG_ARCH=""
		for arch in $(opkg print-architecture 2>/dev/null | awk '{print $2}'); do
			case "$arch" in
				mipsel_24kc|aarch64_cortex-a53)
					PKG_ARCH="$arch"
					break
					;;
			esac
		done
		if [ -z "$PKG_ARCH" ]; then
			echo "error: no package for this router's architectures:" >&2
			opkg print-architecture >&2 || true
			exit 1
		fi
	fi
	FILE="vless-lite_${VERSION}_${PKG_ARCH}.ipk"
fi

# --- architecture sanity check ------------------------------------------------
if [ -z "$PKG" ] && [ "$PM" = "apk" ]; then
	ARCH="$(apk --print-arch 2>/dev/null || echo unknown)"
	case "$ARCH" in
		mipsel|mipsel_24kc) : ;;
		*) echo "warning: package is built for mipsel_24kc, router reports '$ARCH'" >&2 ;;
	esac
fi

TMP="${TMPDIR:-/tmp}/vless-lite-install.$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT INT TERM

download() {
	_url="$1"
	_out="$2"
	if command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -q -O "$_out" "$_url" >/dev/null 2>&1 || return 1
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$_out" "$_url" >/dev/null 2>&1 || return 1
	elif command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 15 -o "$_out" "$_url" >/dev/null 2>&1 || return 1
	else
		return 1
	fi
	[ -s "$_out" ]
}

# --- download the package -----------------------------------------------------
if [ -n "$PKG" ]; then
	[ -f "$PKG" ] || { echo "error: file not found: $PKG" >&2; exit 1; }
	PKGPATH="$PKG"
	echo "Using local package: $PKG"
else
	URLS="
https://raw.githubusercontent.com/$REPO/$TAG/dist/$FILE
https://cdn.jsdelivr.net/gh/$REPO@$TAG/dist/$FILE
https://github.com/$REPO/releases/download/$TAG/$FILE
"
	PKGPATH="$TMP/$FILE"
	ok=0
	for url in $URLS; do
		echo "Downloading $FILE from $url"
		if download "$url" "$PKGPATH"; then
			ok=1
			break
		fi
		rm -f "$PKGPATH"
	done
	[ "$ok" = "1" ] || { echo "error: could not download $FILE from any mirror" >&2; exit 1; }

	# Verify the checksum when the mirror serves SHA256SUMS as well.
	for url in \
		"https://raw.githubusercontent.com/$REPO/$TAG/dist/SHA256SUMS" \
		"https://cdn.jsdelivr.net/gh/$REPO@$TAG/dist/SHA256SUMS" \
		"https://github.com/$REPO/releases/download/$TAG/SHA256SUMS"
	do
		if download "$url" "$TMP/SHA256SUMS"; then
			if command -v sha256sum >/dev/null 2>&1; then
				if ! (cd "$TMP" && grep " $FILE\$" SHA256SUMS | sha256sum -c -); then
					echo "error: checksum mismatch for $FILE" >&2
					exit 1
				fi
			fi
			break
		fi
	done
fi

# --- trust the package signing key --------------------------------------------
# The .apk is signed with the project key. apk only accepts it once the matching
# public key is in /etc/apk/keys; without it the install falls back to
# --allow-untrusted (the SHA256SUMS check above still protects the download).
KEY_OK=0
if [ "$PM" = "apk" ]; then
	for url in \
		"https://raw.githubusercontent.com/$REPO/$TAG/dist/vless-lite.pem" \
		"https://cdn.jsdelivr.net/gh/$REPO@$TAG/dist/vless-lite.pem" \
		"https://github.com/$REPO/releases/download/$TAG/vless-lite.pem"
	do
		if download "$url" "$TMP/vless-lite.pem"; then
			mkdir -p /etc/apk/keys
			cp "$TMP/vless-lite.pem" /etc/apk/keys/vless-lite.pem
			KEY_OK=1
			echo "Installed package signing key: /etc/apk/keys/vless-lite.pem"
			break
		fi
	done
	if [ "$KEY_OK" != "1" ]; then
		echo "warning: could not download the signing key; falling back to --allow-untrusted" >&2
	fi
fi

# --- install ------------------------------------------------------------------
echo "Installing $FILE ..."
if [ "$PM" = "apk" ]; then
	if [ "$KEY_OK" = "1" ]; then
		if apk info -e vless-lite >/dev/null 2>&1; then
			apk add --force-reinstall "$PKGPATH"
		else
			apk add "$PKGPATH"
		fi
	else
		if apk info -e vless-lite >/dev/null 2>&1; then
			apk add --allow-untrusted --force-reinstall "$PKGPATH"
		else
			apk add --allow-untrusted "$PKGPATH"
		fi
	fi
else
	opkg install "$PKGPATH"
fi

# The post-install script enables and starts the daemon; make sure it is up.
/etc/init.d/vless enable >/dev/null 2>&1 || true
sleep 1
/etc/init.d/vless restart >/dev/null 2>&1 || /etc/init.d/vless start >/dev/null 2>&1 || true

LANIP="$(uci -q get network.lan.ipaddr 2>/dev/null || true)"
LANIP="${LANIP%%/*}"
[ -n "$LANIP" ] || LANIP="192.168.1.1"

echo
echo "Free World lite $VERSION installed."
echo "LuCI: http://$LANIP/cgi-bin/luci/admin/services/Free-World"
if pidof vlessclient >/dev/null 2>&1; then
	echo "Daemon: running"
else
	echo "Daemon: not running (check 'logread -e vlessclient')" >&2
fi
echo "Add a tunnel in the LuCI page, then enable routing (mode: off -> split/global)."
