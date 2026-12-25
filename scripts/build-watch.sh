#!/usr/bin/env bash
# Builds the Messages watch app into a .wp2app, in a copy inside the FMC
# apps workspace, because cmf-wp2-app and the packaging tools live there
# (see watch/messages/README.md, "Building").
#
#   scripts/build-watch.sh ~/src/fmctools-apps
#
# The argument is a checkout of the FMC apps workspace (the one with
# apps/, crates/cmf-look and a Makefile). FMC_APPS says the same thing.
# The package lands at target/watch/messages.wp2app here, and in that
# workspace's target/ as its own build leaves it. Nothing is installed
# on a watch.
set -euo pipefail
cd "$(dirname "$0")/.."

apps="${1:-${FMC_APPS:-}}"
if [[ -z "$apps" || ! -f "$apps/Makefile" || ! -d "$apps/apps" ]]; then
    echo "usage: scripts/build-watch.sh <fmc-apps-workspace>" >&2
    echo "  a checkout of the FMC apps workspace, with apps/ and a Makefile" >&2
    exit 1
fi

dest="$apps/apps/messages"
rm -rf "$dest"
mkdir -p "$dest"
cp -R watch/messages/. "$dest/"
# The shared protocol crate nests inside the app, so the apps workspace
# does not pick it up as a member of its own.
mkdir -p "$dest/caelum-watch"
cp -R crates/caelum-watch/. "$dest/caelum-watch/"

python3 - "$dest" <<'PY'
import pathlib, re, sys

dest = pathlib.Path(sys.argv[1])

# The app's manifest, as that workspace wants it: its own edition,
# licence and version, and cmf-wp2-app from the workspace. The [[bin]]
# and [lints.rust] sections of ours stay.
manifest = dest / "Cargo.toml"
text = manifest.read_text()
text = re.sub(r"(?ms)^\[package\].*?(?=^\[)", """[package]
name = "messages"
edition.workspace = true
license.workspace = true
version.workspace = true

""", text, count=1)
text = re.sub(r"(?ms)^\[dependencies\].*?(?=^\[|\Z)", """[dependencies]
cmf-wp2-app.workspace = true
caelum-watch = { path = "caelum-watch", default-features = false }

""", text, count=1)
# Ours is detached from the Caelum workspace; there it is a member.
text = re.sub(r"(?ms)^\[workspace\]\n\n?", "", text, count=1)
manifest.write_text(text)

# The nested crate's manifest: explicit values where Caelum's workspace
# supplied them, and no rust-version, which that workspace does not set.
manifest = dest / "caelum-watch" / "Cargo.toml"
text = manifest.read_text()
text = re.sub(r"(?m)^version\.workspace = true$", 'version = "0.1.0"', text)
text = re.sub(r"(?m)^edition\.workspace = true$", 'edition = "2024"', text)
text = re.sub(r"(?m)^license\.workspace = true$", 'license = "AGPL-3.0-or-later"', text)
text = re.sub(r"(?m)^rust-version\.workspace = true\n", "", text)
manifest.write_text(text)
PY

make -C "$apps" test APP=messages
make -C "$apps" build APP=messages

mkdir -p target/watch
cp "$apps/target/messages.wp2app" target/watch/messages.wp2app
echo
echo "Watch app: target/watch/messages.wp2app ($(stat -c%s target/watch/messages.wp2app) bytes)"
echo "Install it through FMC Companion, then connect the watch in"
echo "Account settings, under Watch, in Anemo or Vireo."
