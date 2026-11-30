#!/bin/sh
# Installs the execution audit wrappers at build time (runs as root in the Dockerfile).
#   install.sh debian   real binaries move to /usr/lib/lab-audit/bin/
#   install.sh alpine   BusyBox applet links are replaced; wrappers call /bin/busybox <applet>
set -eu
flavor="${1:?usage: install.sh debian|alpine}"
here="$(dirname "$0")"
mkdir -p /usr/lib/lab-audit/bin
for cmd in whoami id hostname uname sleep; do
  path="$(command -v "$cmd")"
  case "$flavor" in
    debian)
      real="/usr/lib/lab-audit/bin/$cmd"
      mv "$path" "$real"
      ;;
    alpine)
      real="/bin/busybox $cmd"
      rm -f "$path"
      ;;
    *) echo "unknown flavor $flavor" >&2; exit 2 ;;
  esac
  sed -e "s|@CMD@|$cmd|g" -e "s|@REAL@|$real|g" "$here/audit-wrapper.sh.in" > "$path"
  chmod 0755 "$path"
  echo "audit wrapper installed: $path -> $real"
done
