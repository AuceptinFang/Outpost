#!/bin/sh
# Exercise the actual piped installer without network access or privileges.
set -eu
fixture=$(mktemp -d)
trap 'rm -r -- "$fixture"' EXIT
export fixture
cat > "$fixture/curl" <<'MOCK'
#!/bin/sh
set -eu
while [ "$1" != -o ]; do shift; done
cp "$fixture/${3##*/}" "$2"
MOCK
cat > "$fixture/sudo" <<'MOCK'
#!/bin/sh
touch "$fixture/elevated"
exit 1
MOCK
printf '#!/bin/sh\necho outpost-client 0.1.0\n' > "$fixture/outpost-client"
cp "$fixture/outpost-client" "$fixture/outpostd"
chmod +x "$fixture/curl" "$fixture/sudo" "$fixture/outpost-client" "$fixture/outpostd"
export PATH="$fixture:$PATH"
case "$(uname -s)" in Darwin) os=macos;; Linux) os=linux;; esac
case "$(uname -m)" in arm64|aarch64) arch=arm64;; *) arch=x86_64;; esac
name="outpost-$os-$arch.tar.gz"
tar -czf "$fixture/$name" -C "$fixture" outpost-client outpostd
(cd "$fixture" && shasum -a 256 "$name" > SHA256SUMS)
sh -s -- --check < web/public/install.sh
echo bad >> "$fixture/$name"
if sh -s -- --check < web/public/install.sh; then exit 1; fi
if sh -s -- http://invalid.example < web/public/install.sh; then exit 1; fi
test ! -e "$fixture/elevated"
