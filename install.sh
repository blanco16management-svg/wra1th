#!/bin/sh
# WRA1TH for a Mac: downloads it to ~/.local/share/wra1th and adds the commands wra1th and w1.
#   curl -fsSL https://blanco16management-svg.github.io/wra1th/mac | sh
set -e
repo=${WRA1TH_REPO:-blanco16management-svg/wra1th}; ref=${WRA1TH_REF:-main}
app="$HOME/.local/share/wra1th"; bin="$HOME/.local/bin"
[ "$(uname)" = Darwin ] && ! xcode-select -p >/dev/null 2>&1 && { echo "  WRA1TH needs Apple's command line tools. Type this first:  xcode-select --install"; exit 1; }
py=/usr/bin/python3; [ -x $py ] || py=$(command -v python3) || { echo "  WRA1TH needs Python 3."; exit 1; }
printf '\n  \033[1;31m░▒▓\033[0;1mWRA1TH\033[0m\n  Downloading…'
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
got=$(curl -fsSL -o "$tmp/app.tgz" -w '%{size_download} %{time_total} %{speed_download}' "https://codeload.github.com/$repo/tar.gz/$ref") || { printf "\n  The download didn't work. Check the internet connection and try again.\n"; exit 1; }
mkdir "$tmp/all"; tar -xzf "$tmp/app.tgz" -C "$tmp/all" --strip-components 1
[ -f "$tmp/all/wra1th/main.py" ] || { printf "\n  The download isn't complete. Try again.\n"; exit 1; }
touch "$tmp/all/wra1th/.installed"
files=$(find "$tmp/all/wra1th" -type f | wc -l | tr -d ' ')
stats=$(echo "$got $files" | LC_ALL=C awk '{printf "%.1f MB in %.1f s  ·  %.1f MB/s  ·  %d files", $1/1048576, $2, $3/1048576, $4}')
mkdir -p "$(dirname "$app")" "$bin"; rm -rf "$app"; cp -R "$tmp/all/wra1th" "$app"; chmod 755 "$app"
for n in wra1th w1; do printf '#!/bin/sh\nexec "%s" -X utf8 "%s/main.py" "$@"\n' "$py" "$app" > "$bin/$n"; chmod +x "$bin/$n"; done
for was in wraith forensic; do  # the same program under its old names
  if grep -qsE 'share/(forensic/forensic|wraith/wraith)\.py' "$bin/$was"; then rm -f "$bin/$was"; fi
  rm -rf "$HOME/.local/share/$was"
done
case ":$PATH:" in *":$bin:"*) ;; *)
  rc="$HOME/.zshrc"; grep -qsE '# (wra1th|wraith|forensic) command' "$rc" || printf '\nexport PATH="$HOME/.local/bin:$PATH"  # wra1th command\n' >> "$rc";; esac
printf '\r\033[K  \033[31m▼\033[0m %s\n  From now on, just type:  \033[1mwra1th\033[0m\n' "$stats"
rm -rf "$tmp"; trap - EXIT
[ "$1" = --quiet ] || { [ -r /dev/tty ] && WRA1TH_STATS="$stats" exec "$bin/wra1th" < /dev/tty; }
