#!/bin/sh
# Exercise the actual piped installer without network access or privileges.
set -eu
fixture=$(mktemp -d)
trap 'rm -r -- "$fixture"' EXIT
export fixture
cat > "$fixture/curl" <<'MOCK'
#!/bin/sh
set -eu
for last; do :; done
echo "$last" >> "$fixture/urls"
case " $* " in
  *" -w "*) printf '%s' "$(cat "$fixture/latest")"; exit ;;
esac
while [ "$1" != -o ]; do shift; done
cp "$fixture/${3##*/}" "$2"
MOCK
releases=https://github.com/AuceptinFang/Outpost/releases
echo "$releases/tag/v0.1.0" > "$fixture/latest"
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
grep -qx "$releases/download/v0.1.0/$name" "$fixture/urls"
for latest in "$releases" "$releases/tag/v0.1.0/../x" "https://example.com/tag/v9.9.9"; do
  echo "$latest" > "$fixture/latest"
  if sh -s -- --check < web/public/install.sh; then exit 1; fi
done
echo "$releases/tag/v0.1.0" > "$fixture/latest"
echo bad >> "$fixture/$name"
if sh -s -- --check < web/public/install.sh; then exit 1; fi
if sh -s -- http://invalid.example < web/public/install.sh; then exit 1; fi
test ! -e "$fixture/elevated"

# Keep the public UDP process separate from the database owner.
unit=packaging/linux/outpost-gateway.service
grep -qx 'DynamicUser=yes' "$unit"
grep -qx 'User=outpost-gateway' "$unit"
grep -qx 'CapabilityBoundingSet=CAP_NET_ADMIN' "$unit"
grep -qx 'AmbientCapabilities=CAP_NET_ADMIN' "$unit"
for service in "$unit" packaging/linux/outpost-server.service; do
  grep -qx 'Group=outpost-ipc' "$service"
  grep -qx 'Environment=OUTPOST_GATEWAY_SOCKET_DIR=/run/outpost' "$service"
  if command -v systemd-analyze >/dev/null; then
    sed 's|^ExecStart=.*|ExecStart=/bin/true|' "$service" > "$fixture/${service##*/}"
  fi
done
if command -v systemd-analyze >/dev/null; then
  systemd-analyze verify "$fixture/outpost-server.service" "$fixture/outpost-gateway.service"
fi

# The server installer verifies its own Linux package the same way.
if [ "$(uname -s)" = Linux ]; then
  pkg="outpost-server-linux-$arch.tar.gz"
  for name in outpost-server outpost-gateway; do
    printf '#!/bin/sh\necho %s 0.1.0\n' "$name" > "$fixture/$name"
    chmod +x "$fixture/$name"
    printf '[Service]\n' > "$fixture/$name.service"
  done
  tar -czf "$fixture/$pkg" -C "$fixture" outpost-server outpost-gateway outpost-server.service outpost-gateway.service
  (cd "$fixture" && shasum -a 256 "$pkg" > SHA256SUMS)
  sh -s -- --check < web/public/install-server.sh
  grep -qx "$releases/download/v0.1.0/$pkg" "$fixture/urls"
  echo bad >> "$fixture/$pkg"
  if sh -s -- --check < web/public/install-server.sh; then exit 1; fi
  if [ "$(id -u)" != 0 ] && sh -s < web/public/install-server.sh; then exit 1; fi
else
  if sh -s -- --check < web/public/install-server.sh; then exit 1; fi
fi
