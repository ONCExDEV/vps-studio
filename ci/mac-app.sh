#!/bin/bash
# Makes "VPS Studio.app" and VPS-Studio-macos.zip from the two programs cargo built.
set -euo pipefail
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
bundle="dist/VPS Studio.app"
app="$bundle/Contents"
rm -rf "$bundle" dist/icon.iconset
mkdir -p "$app/MacOS" "$app/Resources" dist/icon.iconset
lipo -create -output "$app/MacOS/vps-studio" target/{aarch64,x86_64}-apple-darwin/release/vps-studio
for s in 16 32 128 256 512; do
  sips -z $s $s assets/icon-1024.png --out "dist/icon.iconset/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2))
  sips -z $d $d assets/icon-1024.png --out "dist/icon.iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns dist/icon.iconset -o "$app/Resources/vps-studio.icns"
rm -rf dist/icon.iconset
cat > "$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key><string>VPS Studio</string>
	<key>CFBundleDisplayName</key><string>VPS Studio</string>
	<key>CFBundleIdentifier</key><string>io.github.oncexdev.vps-studio</string>
	<key>CFBundleExecutable</key><string>vps-studio</string>
	<key>CFBundleIconFile</key><string>vps-studio</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>$version</string>
	<key>CFBundleVersion</key><string>$version</string>
	<key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
	<key>LSMinimumSystemVersion</key><string>11.0</string>
	<key>NSHighResolutionCapable</key><true/>
	<key>NSHumanReadableCopyright</key><string>Copyright (c) 2026 ONCExDEV. Apache License 2.0.</string>
</dict>
</plist>
PLIST
# Signed without an Apple account: macOS asks once before opening it.
codesign --force --sign - "$bundle"
codesign --verify --strict "$bundle"
(cd dist && ditto -ck --keepParent "VPS Studio.app" VPS-Studio-macos.zip)
ls -l dist
