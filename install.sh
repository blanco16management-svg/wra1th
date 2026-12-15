#!/bin/sh
# Installs Forensic on a Mac: downloads it to ~/.local/share/forensic and adds the command `forensic`.
set -e
repo=blanco16management-svg/forensic
app="$HOME/.local/share/forensic"; bin="$HOME/.local/bin"
[ "$(uname)" = Darwin ] && ! xcode-select -p >/dev/null 2>&1 && { echo "  Forensic needs Apple's command line tools. Type this first:  xcode-select --install"; exit 1; }
py=/usr/bin/python3; [ -x $py ] || py=$(command -v python3) || { echo "  Forensic needs Python 3."; exit 1; }
echo "  Getting Forensic…"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://codeload.github.com/$repo/tar.gz/refs/heads/main" | tar -xz -C "$tmp" --strip-components 1
[ -f "$tmp/forensic.py" ] || { echo "  The download didn't work. Try again."; exit 1; }
touch "$tmp/.installed"
mkdir -p "$(dirname "$app")" "$bin"; rm -rf "$app"; cp -R "$tmp" "$app"; chmod 755 "$app"
printf '#!/bin/sh\nexec "%s" -X utf8 "%s/forensic.py" "$@"\n' "$py" "$app" > "$bin/forensic"; chmod +x "$bin/forensic"
case ":$PATH:" in *":$bin:"*) ;; *)
  rc="$HOME/.zshrc"; grep -qs '# forensic command' "$rc" || printf '\nexport PATH="$HOME/.local/bin:$PATH"  # forensic command\n' >> "$rc";; esac
echo "  Done. From now on, just type:  forensic"
[ "$1" = --quiet ] || { [ -r /dev/tty ] && exec "$bin/forensic" < /dev/tty; }
