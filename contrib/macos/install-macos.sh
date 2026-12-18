#!/bin/sh
# Per-user Finder Quick Action "Open in Parry" for macOS. No admin needed.
#   sh install-macos.sh
#   sh install-macos.sh --uninstall
# Enable it in System Settings > Privacy & Security > Extensions > Finder if it
# does not show under right-click > Quick Actions.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
wf="$HOME/Library/Services/Open in Parry.workflow"
share="$HOME/Library/Application Support/parry"

if [ "${1:-}" = "--uninstall" ]; then
	rm -rf "$wf" "$share/parry.png"
	echo "Removed Open in Parry Quick Action."
	exit 0
fi

mkdir -p "$wf/Contents" "$share"
cp "$here/../windows-terminal/parry.png" "$share/parry.png"
# The action receives selected folders as arguments and opens one Terminal.app
# window each. The path is passed as an AppleScript argument, never spliced
# into script text, and shell-quoted by AppleScript's quoted form.
cat >"$wf/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>NSServices</key><array><dict>
<key>NSMenuItem</key><dict><key>default</key><string>Open in Parry</string></dict>
<key>NSMessage</key><string>runWorkflowAsService</string>
<key>NSRequiredContext</key><dict><key>NSApplicationIdentifier</key><string>com.apple.finder</string></dict>
<key>NSSendFileTypes</key><array><string>public.folder</string></array>
</dict></array>
</dict></plist>
PLIST
cat >"$wf/Contents/document.wflow" <<'WFLOW'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>AMApplicationBuild</key><string>523</string>
<key>AMDocumentVersion</key><string>2</string>
<key>actions</key><array><dict><key>action</key><dict>
<key>AMAccepts</key><dict><key>Container</key><string>List</string><key>Optional</key><false/><key>Types</key><array><string>com.apple.cocoa.path</string></array></dict>
<key>AMActionVersion</key><string>2.0.3</string>
<key>AMApplication</key><array><string>Automator</string></array>
<key>AMParameterProperties</key><dict><key>COMMAND_STRING</key><dict/><key>inputMethod</key><dict/><key>shell</key><dict/><key>source</key><dict/></dict>
<key>AMProvides</key><dict><key>Container</key><string>List</string><key>Types</key><array><string>com.apple.cocoa.string</string></array></dict>
<key>ActionBundlePath</key><string>/System/Library/Automator/Run Shell Script.action</string>
<key>ActionName</key><string>Run Shell Script</string>
<key>ActionParameters</key><dict>
<key>COMMAND_STRING</key><string>for d in "$@"; do
/usr/bin/osascript - "$d" &lt;&lt;'AS'
on run argv
	tell application "Terminal"
		activate
		do script "exec parry --dir " &amp; quoted form of (item 1 of argv)
	end tell
end run
AS
done</string>
<key>CheckedForUserDefaultShell</key><true/>
<key>inputMethod</key><integer>1</integer>
<key>shell</key><string>/bin/zsh</string>
<key>source</key><string></string>
</dict>
<key>BundleIdentifier</key><string>com.apple.RunShellScript</string>
<key>CFBundleVersion</key><string>2.0.3</string>
<key>CanShowSelectedItemsWhenRun</key><false/>
<key>CanShowWhenRun</key><true/>
<key>Category</key><array><string>AMCategoryUtilities</string></array>
<key>Class Name</key><string>RunShellScriptAction</string>
<key>InputUUID</key><string>5D7B0F52-2E7A-4F58-9A4F-6B1C2E3D4A11</string>
<key>OutputUUID</key><string>8C1E6A90-3B42-4D77-8E65-0F9A7B2C5D22</string>
<key>UUID</key><string>A3F1C2D4-5E6B-4A7C-8D9E-1F2A3B4C5D33</string>
<key>arguments</key><dict/>
<key>isViewVisible</key><true/>
</dict></dict></array>
<key>workflowMetaData</key><dict>
<key>serviceInputTypeIdentifier</key><string>com.apple.Automator.fileSystemObject.folder</string>
<key>serviceApplicationBundleID</key><string>com.apple.finder</string>
<key>serviceProcessesInput</key><integer>0</integer>
<key>workflowTypeIdentifier</key><string>com.apple.Automator.servicesMenu</string>
</dict>
</dict></plist>
WFLOW
echo "Installed $wf. Right-click a folder in Finder: Quick Actions > Open in Parry."
