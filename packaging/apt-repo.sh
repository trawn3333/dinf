#!/bin/sh
# Build a signed apt repository from .deb files.
# Private key material comes from the environment and is never written next to the repo.
#
#   APT_GPG_PRIVATE_KEY   armored secret key (required)
#   APT_GPG_PASSPHRASE    optional passphrase for that key
#
# Usage: packaging/apt-repo.sh <directory-of-debs> <output-directory>
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: apt-repo.sh <deb-dir> <output-dir>" >&2
	exit 2
fi

DEBS=$1
OUT=$2

if [ -z "${APT_GPG_PRIVATE_KEY:-}" ]; then
	echo "APT_GPG_PRIVATE_KEY is empty. Add the armored secret key as a repository secret. Do not commit it." >&2
	exit 1
fi

if ! find "$DEBS" -type f -name '*.deb' | grep -q .; then
	echo "no .deb files in $DEBS" >&2
	exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT/pool/main" \
	"$OUT/dists/stable/main/binary-amd64" \
	"$OUT/dists/stable/main/binary-arm64"

find "$DEBS" -type f -name '*.deb' -exec cp {} "$OUT/pool/main/" \;

scan_arch() {
	arch=$1
	pkgdir=$OUT/dists/stable/main/binary-$arch
	: >"$pkgdir/Packages"
	found=0
	for deb in "$OUT"/pool/main/*.deb; do
		[ -f "$deb" ] || continue
		debarch=$(dpkg-deb -f "$deb" Architecture)
		if [ "$debarch" != "$arch" ]; then
			continue
		fi
		found=1
	done
	if [ "$found" -eq 0 ]; then
		gzip -n -c "$pkgdir/Packages" >"$pkgdir/Packages.gz"
		return 0
	fi
	# Filename fields are relative to the repository root.
	(
		cd "$OUT"
		dpkg-scanpackages --arch "$arch" pool/main /dev/null
	) >"$pkgdir/Packages"
	gzip -n -c "$pkgdir/Packages" >"$pkgdir/Packages.gz"
}

scan_arch amd64
scan_arch arm64

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
chmod 700 "$GNUPGHOME"
trap 'rm -rf "$GNUPGHOME"' EXIT

printf '%s\n' "$APT_GPG_PRIVATE_KEY" | gpg --batch --import

KEYID=$(gpg --list-secret-keys --with-colons | awk -F: '/^sec:/ { print $5; exit }')
if [ -z "$KEYID" ]; then
	echo "imported key has no secret key id" >&2
	exit 1
fi

gpg --batch --export "$KEYID" >"$OUT/dinf-archive-keyring.gpg"
gpg --batch --armor --export "$KEYID" >"$OUT/dinf-archive-keyring.asc"

release=$OUT/dists/stable/Release
{
	echo "Origin: dinf"
	echo "Label: dinf"
	echo "Suite: stable"
	echo "Codename: stable"
	echo "Architectures: amd64 arm64"
	echo "Components: main"
	echo "Description: dinf apt repository"
	echo "Date: $(date -u -R)"
	echo "MD5Sum:"
	(
		cd "$OUT/dists/stable"
		for f in main/binary-amd64/Packages main/binary-amd64/Packages.gz \
			main/binary-arm64/Packages main/binary-arm64/Packages.gz; do
			md5=$(md5sum "$f" | awk '{print $1}')
			size=$(wc -c <"$f" | tr -d ' ')
			printf ' %s %s %s\n' "$md5" "$size" "$f"
		done
	)
	echo "SHA256:"
	(
		cd "$OUT/dists/stable"
		for f in main/binary-amd64/Packages main/binary-amd64/Packages.gz \
			main/binary-arm64/Packages main/binary-arm64/Packages.gz; do
			sum=$(sha256sum "$f" | awk '{print $1}')
			size=$(wc -c <"$f" | tr -d ' ')
			printf ' %s %s %s\n' "$sum" "$size" "$f"
		done
	)
	echo "SHA512:"
	(
		cd "$OUT/dists/stable"
		for f in main/binary-amd64/Packages main/binary-amd64/Packages.gz \
			main/binary-arm64/Packages main/binary-arm64/Packages.gz; do
			sum=$(sha512sum "$f" | awk '{print $1}')
			size=$(wc -c <"$f" | tr -d ' ')
			printf ' %s %s %s\n' "$sum" "$size" "$f"
		done
	)
} >"$release"

sign() {
	# $1 is the gpg mode flag set, remaining args are gpg arguments after the key id.
	if [ -n "${APT_GPG_PASSPHRASE:-}" ]; then
		printf '%s' "$APT_GPG_PASSPHRASE" | gpg --batch --yes --pinentry-mode loopback \
			--passphrase-fd 0 -u "$KEYID" "$@"
	else
		gpg --batch --yes --pinentry-mode loopback -u "$KEYID" "$@"
	fi
}

sign --armor --detach-sign --output "$OUT/dists/stable/Release.gpg" "$release"
sign --clearsign --output "$OUT/dists/stable/InRelease" "$release"

cat >"$OUT/index.html" <<'EOF'
<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<title>dinf apt repository</title>
<body>
<h1>dinf apt repository</h1>
<p>Install on Pop!_OS or Ubuntu:</p>
<pre>
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/dinf-archive-keyring.gpg https://trawn3333.github.io/dinf/dinf-archive-keyring.gpg
echo "deb [signed-by=/etc/apt/keyrings/dinf-archive-keyring.gpg] https://trawn3333.github.io/dinf stable main" | sudo tee /etc/apt/sources.list.d/dinf.list
sudo apt update
sudo apt install dinf
</pre>
<p>Source: <a href="https://github.com/trawn3333/dinf">github.com/trawn3333/dinf</a></p>
</body>
</html>
EOF

echo "apt repository written to $OUT (key $KEYID)"
