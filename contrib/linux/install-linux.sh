#!/bin/sh
# Per-user "Open in Parry" integration for Linux. No root needed.
#   sh install-linux.sh              app launcher entry + icon
#   sh install-linux.sh --file-manager   also add Nautilus script and Dolphin service menu
#   sh install-linux.sh --uninstall
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
data=${XDG_DATA_HOME:-$HOME/.local/share}
apps=$data/applications
icons=$data/icons/hicolor/scalable/apps
nautilus=$data/nautilus/scripts/Open\ in\ Parry
dolphin=$data/kio/servicemenus/parry-open.desktop

if [ "${1:-}" = "--uninstall" ]; then
	rm -f "$apps/parry.desktop" "$icons/parry.svg" "$nautilus" "$dolphin"
	echo "Removed parry launcher, icon and file-manager entries."
	exit 0
fi

command -v parry >/dev/null 2>&1 || echo "warning: parry is not on PATH; the launcher needs it." >&2
mkdir -p "$apps" "$icons"
cp "$here/parry.desktop" "$apps/parry.desktop"
cp "$here/../windows-terminal/parry.svg" "$icons/parry.svg"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$apps" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q "$data/icons/hicolor" 2>/dev/null || true
echo "Installed $apps/parry.desktop and the parry icon."

if [ "${1:-}" = "--file-manager" ]; then
	# Nautilus runs scripts with the selected folder (or the open folder) in cwd/args.
	mkdir -p "$(dirname "$nautilus")" "$(dirname "$dolphin")"
	cat >"$nautilus" <<'SCRIPT'
#!/bin/sh
dir=${1:-$PWD}
[ -d "$dir" ] || dir=$(dirname -- "$dir")
for t in x-terminal-emulator gnome-terminal konsole xterm; do
	command -v "$t" >/dev/null 2>&1 || continue
	case $t in
	gnome-terminal) exec gnome-terminal -- parry --dir "$dir" ;;
	konsole) exec konsole -e parry --dir "$dir" ;;
	*) exec "$t" -e parry --dir "$dir" ;;
	esac
done
SCRIPT
	chmod +x "$nautilus"
	cat >"$dolphin" <<'MENU'
[Desktop Entry]
Type=Service
ServiceTypes=KonqPopupMenu/Plugin
MimeType=inode/directory;
Actions=openInParry

[Desktop Action openInParry]
Name=Open in Parry
Icon=parry
Exec=konsole -e parry --dir %f
MENU
	echo "Added Nautilus script and Dolphin service menu: right-click a folder, Open in Parry."
fi
