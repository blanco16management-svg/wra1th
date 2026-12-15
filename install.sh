#!/bin/sh
# WRAITH for a Mac: downloads it to ~/.local/share/wraith and adds the command `wraith`.
set -e
repo=${WRAITH_REPO:-blanco16management-svg/wraith}; ref=${WRAITH_REF:-main}
app="$HOME/.local/share/wraith"; bin="$HOME/.local/bin"
[ "$(uname)" = Darwin ] && ! xcode-select -p >/dev/null 2>&1 && { echo "  WRAITH needs Apple's command line tools. Type this first:  xcode-select --install"; exit 1; }
py=/usr/bin/python3; [ -x $py ] || py=$(command -v python3) || { echo "  WRAITH needs Python 3."; exit 1; }
printf '\n  \033[1;31m░▒▓\033[0;1mWRAITH\033[0m\n  Downloading…'
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
got=$(curl -fsSL -o "$tmp/app.tgz" -w '%{size_download} %{time_total} %{speed_download}' "https://codeload.github.com/$repo/tar.gz/$ref") || { printf "\n  The download didn't work. Check the internet connection and try again.\n"; exit 1; }
mkdir "$tmp/app"; tar -xzf "$tmp/app.tgz" -C "$tmp/app" --strip-components 1
[ -f "$tmp/app/wraith.py" ] || { printf "\n  The download isn't complete. Try again.\n"; exit 1; }
rm -rf "$tmp/app/tests" "$tmp/app/.github"; touch "$tmp/app/.installed"
files=$(find "$tmp/app" -type f | wc -l | tr -d ' ')
stats=$(echo "$got $files" | LC_ALL=C awk '{printf "%.1f MB in %.1f s  ·  %.1f MB/s  ·  %d files", $1/1048576, $2, $3/1048576, $4}')
mkdir -p "$(dirname "$app")" "$bin"; rm -rf "$app"; cp -R "$tmp/app" "$app"; chmod 755 "$app"
printf '#!/bin/sh\nexec "%s" -X utf8 "%s/wraith.py" "$@"\n' "$py" "$app" > "$bin/wraith"; chmod +x "$bin/wraith"
if grep -qsE 'share/(forensic/forensic|wraith/wraith)\.py' "$bin/forensic"; then rm -f "$bin/forensic"; fi  # the command from before the new name
rm -rf "$HOME/.local/share/forensic"
case ":$PATH:" in *":$bin:"*) ;; *)
  rc="$HOME/.zshrc"; grep -qsE '# (wraith|forensic) command' "$rc" || printf '\nexport PATH="$HOME/.local/bin:$PATH"  # wraith command\n' >> "$rc";; esac
printf '\r\033[K  \033[31m▼\033[0m %s\n  From now on, just type:  \033[1mwraith\033[0m\n' "$stats"
rm -rf "$tmp"; trap - EXIT
[ "$1" = --quiet ] || { [ -r /dev/tty ] && WRAITH_STATS="$stats" exec "$bin/wraith" < /dev/tty; }
