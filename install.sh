#!/bin/sh
# Run in a regular shell. Set PARRY_VERSION=v0.6.1 to pin a release.
set -eu

die() { printf 'parry install: %s\n' "$*" >&2; exit 1; }

# Ignore curlrc and require HTTPS for the download and all redirects.
fetch() { curl -qfsSL --proto '=https' "$@"; }

main() {
	base=https://github.com/Itinerant18/parry/releases
	[ -n "${HOME:-}" ] || die "HOME is required for a per-user install"
	dest=$HOME/.local/bin
	command -v curl >/dev/null 2>&1 || die "curl is required"

	case $(uname -s) in
		Linux) os=linux ;;
		Darwin) os=darwin ;;
		*) die "unsupported OS $(uname -s); on Windows use install.ps1" ;;
	esac
	case $(uname -m) in
		x86_64|amd64) arch=amd64 ;;
		aarch64|arm64) arch=arm64 ;;
		*) die "unsupported architecture $(uname -m)" ;;
	esac

	tag=${PARRY_VERSION:-}
	if [ -z "$tag" ]; then
		# Resolve once so a new release cannot split the archive and checksum list.
		url=$(fetch -I -o /dev/null -w '%{url_effective}' "$base/latest") ||
			die "cannot resolve the latest release"
		tag=${url##*/}
	fi
	case $tag in
		*[!a-zA-Z0-9.+-]*) die "invalid version (expected e.g. v0.6.1)" ;;
		v[0-9]*) ;;
		*) die "invalid version (expected e.g. v0.6.1)" ;;
	esac
	archive=parry_${tag#v}_${os}_${arch}.tar.gz

	tmp=$(mktemp -d "${TMPDIR:-/tmp}/parry.XXXXXXXXXX")
	stage=''
	trap 'rm -rf "$tmp"; if [ -n "$stage" ]; then rm -rf "$stage"; fi' EXIT
	trap 'exit 1' HUP INT TERM
	echo "Downloading parry $tag for $os/$arch..."
	fetch -o "$tmp/$archive" "$base/download/$tag/$archive" || die "download failed: $archive"
	fetch -o "$tmp/checksums.txt" "$base/download/$tag/checksums.txt" || die "download failed: checksums.txt"

	want=$(awk -v file="$archive" '
		{ sub(/\r$/, "") }
		$2 == file || $2 == "*" file {
			if (++matches > 1 || NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/) exit 1
			print tolower($1)
		}
		END { if (!matches) exit 1 }
	' "$tmp/checksums.txt") || die "missing, invalid or duplicate checksum for $archive"
	if command -v sha256sum >/dev/null 2>&1; then
		got=$(sha256sum < "$tmp/$archive")
	elif command -v shasum >/dev/null 2>&1; then
		got=$(shasum -a 256 < "$tmp/$archive")
	else
		die "sha256sum or shasum is required to verify the download"
	fi
	[ "${got%% *}" = "$want" ] || die "SHA-256 mismatch for $archive. Nothing installed."
	echo "SHA-256 verified."

	tar -xzf "$tmp/$archive" -C "$tmp" parry parryd || die "cannot extract parry and parryd"
	mkdir -p "$dest"
	# Stage both on the destination filesystem before replacing either binary.
	stage=$(mktemp -d "$dest/.parry.XXXXXXXXXX")
	for bin in parry parryd; do
		[ -f "$tmp/$bin" ] && [ ! -L "$tmp/$bin" ] || die "invalid archive entry: $bin"
		[ ! -d "$dest/$bin" ] || die "$dest/$bin is a directory"
		install -m 0755 "$tmp/$bin" "$stage/$bin"
	done
	mv -f "$stage/parry" "$dest/parry"
	mv -f "$stage/parryd" "$dest/parryd"
	echo "Installed parry and parryd to $dest"

	case ":$PATH:" in
		*":$dest:"*|*":$dest/:"*) ;;
		*) echo 'To use parry in this shell, run:'
		   echo 'export PATH="$HOME/.local/bin:$PATH"' ;;
	esac
	"$dest/parry" --version
	echo "Run 'parry init' or type ':setup' inside parry. Choose 0 to stay offline."
}

# Wait for the complete script before installing when piped to sh.
main
