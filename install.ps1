# WRAITH for Windows. Paste this in PowerShell:
#   irm https://raw.githubusercontent.com/blanco16management-svg/wraith/main/install.ps1 | iex
# It asks whether to run once and remove itself, or to stay as the command "wraith". It needs no administrator rights.
# For scripts: $env:WRAITH_MODE = once, install or update (update doesn't start it). $env:WRAITH_REF = another branch or commit.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $repo = 'blanco16management-svg/wraith'
    $ref = if ($env:WRAITH_REF) { $env:WRAITH_REF } else { 'main' }
    if ($env:WRAITH_REPO) { $repo = $env:WRAITH_REPO }
    $python = @{ Url = 'https://www.nuget.org/api/v2/package/python/3.12.10'; Sha = '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8' }
    $home1 = Join-Path $env:LOCALAPPDATA 'wraith'
    $bin = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps'
    $e = [string][char]27
    $talk = -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected
    $oldEncoding = [Console]::OutputEncoding
    try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $got = @{ Bytes = 0L; Seconds = 0.0; Files = 0 }

    # ---- looks ----
    $art = @(
        '###    ###  ########      ###     ###  #########  ###   ###',
        '### __ ###  ###^^^###   _##^##_   ###  ^^^###^^^  ###   ###',
        '### ## ###  ###   ###  _##^ ^##_  ###     ###     ###   ###',
        '##########  ########^  ###___###  ###     ###     #########',
        '####^^####  ###^###^   #########  ###     ###     ###^^^###',
        '####  ####  ###  ###   ###   ###  ###     ###     ###   ###',
        '331    ^3#_ 3331  333  223_  333  3##_    ###     333   3##',
        ' 11 1   131 121  1211  111  1311  221    33^       121  331',
        '        111 11  11  1       11    1      11         11 121')
    $tint = '255;241;242', '255;184;190', '255;103;117', '248;48;71', '235;22;50', '214;16;44', '182;13;37', '143;11;30', '110;10;24'
    $shape = @{ '#' = [char]0x2588; '^' = [char]0x2580; '_' = [char]0x2584; '3' = [char]0x2593; '2' = [char]0x2592; '1' = [char]0x2591; ' ' = ' ' }
    $dice = New-Object Random 7
    $late = foreach ($ln in $art) { , @(foreach ($ch in $ln.ToCharArray()) { $dice.NextDouble() * 5 }) }
    function Frame([int]$n) {
        $sb = New-Object Text.StringBuilder
        for ($y = 0; $y -lt $art.Count; $y++) {
            [void]$sb.Append("    $e[38;2;$($tint[$y])m")
            $ln = $art[$y]
            for ($x = 0; $x -lt $ln.Length; $x++) {
                $age = $n - $y - $late[$y][$x]
                $k = [string]$ln[$x]
                if ($k -eq ' ' -or $age -gt 2) { [void]$sb.Append($shape[$k]) } elseif ($age -gt 1) { [void]$sb.Append([char]0x2592) } elseif ($age -gt 0) { [void]$sb.Append([char]0x2591) } else { [void]$sb.Append(' ') }
            }
            [void]$sb.Append("$e[0m$e[K`r`n")
        }
        $sb.ToString()
    }
    function Say($text) { [Console]::Write($text + "$e[0m`r`n") }
    function Red($text) { "$e[38;2;255;59;78m$text$e[39m" }
    function Dim($text) { "$e[38;2;150;138;143m$text$e[39m" }
    function MB($n) { ($n / 1MB).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
    function Wide { try { [Math]::Max(40, [Console]::WindowWidth) } catch { 80 } }

    function Select-One($rows) {
        $at = 0
        while ($true) {
            for ($i = 0; $i -lt $rows.Count; $i++) {
                $name = $rows[$i].Name.PadRight(14)
                $line = if ($i -eq $at) { "  $e[48;2;61;28;36m $(Red ([char]0x25BA)) $e[1m$name$e[22m $(Dim $rows[$i].Hint) $e[49m" } else { "     $name $(Dim $rows[$i].Hint)" }
                [Console]::Write("$line$e[0m$e[K`r`n")
            }
            [Console]::Write("`r`n  $(Dim 'up/down  select     enter  start     q  quit')$e[K")
            $key = [Console]::ReadKey($true)
            [Console]::Write("`r$e[$($rows.Count + 1)A")
            switch ($key.Key) {
                'UpArrow' { $at = ($at + $rows.Count - 1) % $rows.Count }
                'DownArrow' { $at = ($at + 1) % $rows.Count }
                'Enter' { [Console]::Write("$e[J"); return $rows[$at].Key }
                'Escape' { [Console]::Write("$e[J"); return 'quit' }
                'Q' { [Console]::Write("$e[J"); return 'quit' }
            }
        }
    }

    function Bar($name, $part, $text) {
        if (-not $talk) { return }
        $n = [Math]::Max(10, [Math]::Min(34, (Wide) - 62))
        if ($part -lt 0) {  # nobody said how big it is: smoke that drifts along
            $t = [int][Math]::Floor(([DateTime]::Now.TimeOfDay.TotalMilliseconds) / 60)
            $b = -join (0..($n - 1) | ForEach-Object { $q = ($t - $_) % 12; if ($q -lt 0) { $q += 12 }; if ($q -lt 2) { [char]0x2593 } elseif ($q -lt 4) { [char]0x2592 } elseif ($q -lt 6) { [char]0x2591 } else { ' ' } })
        } else {
            $full = [int][Math]::Floor($part * $n)
            $b = ([string][char]0x2588) * $full
            if ($full -lt $n) { $b += [char](0x2591 + $dice.Next(3)) }
            $b = $b.PadRight($n)
        }
        [Console]::Write("`r  $($name.PadRight(10)) $(Red $b) $(Dim $text)$e[K")
    }

    function Get-Big($name, $url, $file) {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $req = [Net.HttpWebRequest]::Create($url)
        $req.UserAgent = 'wraith-installer'
        $req.Timeout = 30000
        $req.ReadWriteTimeout = 30000
        $res = $req.GetResponse()
        $sum = 0L; $last = 0L
        try {
            $all = $res.ContentLength
            $in = $res.GetResponseStream()
            $out = [IO.File]::Create($file)
            try {
                $buf = New-Object byte[] 131072
                while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
                    $out.Write($buf, 0, $n)
                    $sum += $n
                    if ($watch.ElapsedMilliseconds - $last -gt 60) {
                        $last = $watch.ElapsedMilliseconds
                        $speed = $sum / [Math]::Max(0.001, $watch.Elapsed.TotalSeconds)
                        $of = if ($all -gt 0) { " of $(MB $all)" } else { '' }
                        Bar $name $(if ($all -gt 0) { $sum / $all } else { -1 }) "$(MB $sum)$of MB   $(MB $speed) MB/s"
                    }
                }
            } finally { $out.Dispose() }
        } finally { $res.Close() }
        $got.Bytes += $sum
        $got.Seconds += $watch.Elapsed.TotalSeconds
        $speed = $sum / [Math]::Max(0.001, $watch.Elapsed.TotalSeconds)
        if ($talk) { Bar $name 1 "$(MB $sum) MB   $(MB $speed) MB/s" }
    }

    function Expand-Some($name, $zip, $to, $strip, $keep) {
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
        $root = [IO.Path]::GetFullPath($to).TrimEnd('\') + '\'
        $z = [IO.Compression.ZipFile]::OpenRead($zip)
        $n = 0
        try {
            foreach ($en in $z.Entries) {
                $p = $en.FullName.Replace('/', '\')
                if ($strip) { $p = $p.Substring($p.IndexOf('\') + 1) }
                if (-not $p -or $p.EndsWith('\') -or ($keep -and -not $p.StartsWith($keep))) { continue }
                $path = [IO.Path]::GetFullPath((Join-Path $to $p))
                if (-not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw "The download holds a strange file name." }
                [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
                [IO.Compression.ZipFileExtensions]::ExtractToFile($en, $path, $true)
                $n++
                if ($talk -and $n % 40 -eq 0) { Bar $name ($n / $z.Entries.Count) "unpacking, $n files" }
            }
        } finally { $z.Dispose() }
        $got.Files += $n
        if ($talk) { Bar $name 1 "$n files"; [Console]::Write("`r`n") } else { Say "  $name, $n files" }
    }

    function Find-Python {
        if ($env:WRAITH_OWN_PYTHON) { return $null }
        foreach ($try in @(@('py', '-3'), @('python'))) {
            if (-not (Get-Command $try[0] -CommandType Application -ErrorAction SilentlyContinue)) { continue }
            try {
                $more = @($try | Select-Object -Skip 1)
                $ErrorActionPreference = 'Continue'
                $found = & $try[0] @more -c 'import sys; print(sys.executable if sys.version_info >= (3, 9) else str())' 2>$null | Select-Object -First 1
                if ($found -and (Test-Path -LiteralPath $found)) { return $found }
            } catch { } finally { $ErrorActionPreference = 'Stop' }
        }
        $null
    }

    $work = $null; $fine = $false; $mode = $env:WRAITH_MODE
    try {
        # ---- hello ----
        if ($talk -and $mode -ne 'update') {
            [Console]::Write("`r`n$e[?25l")
            if ((Wide) -ge 66) {
                for ($n = 1; $n -le 18; $n++) {
                    [Console]::Write((Frame $n))
                    if ($n -lt 18) { Start-Sleep -Milliseconds 35; [Console]::Write("$e[$($art.Count)A") }
                }
            } else { Say "  $(Red 'WRAITH')" }
            Say ''
        }
        $here = Test-Path -LiteralPath (Join-Path $home1 'app\wraith.py')
        if (-not $mode) {
            if ($talk) {
                $mode = Select-One @(
                    @{ Key = 'once'; Name = 'RUN ONCE'; Hint = 'removes itself afterwards, only your scan stays' },
                    @{ Key = 'install'; Name = $(if ($here) { 'UPDATE' } else { 'INSTALL' }); Hint = $(if ($here) { 'get the newest version and open it' } else { 'stays here as the command wraith' }) },
                    @{ Key = 'quit'; Name = 'QUIT'; Hint = 'nothing has been downloaded yet' })
            } else { $mode = 'install' }
        }
        if ($mode -eq 'quit') { return }
        $once = $mode -eq 'once'

        # ---- download ----
        if ($once) {
            Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'wraith-*' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            $base = Join-Path $env:TEMP ('wraith-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        } else { $base = $home1 }
        $work = Join-Path $base 'new'
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
        [void][IO.Directory]::CreateDirectory($work)
        $zip = Join-Path $base 'app.zip'
        Get-Big 'WRAITH' "https://codeload.github.com/$repo/zip/$ref" $zip
        Expand-Some 'WRAITH' $zip $work $true ''
        Remove-Item -LiteralPath $zip
        if (-not (Test-Path -LiteralPath (Join-Path $work 'wraith.py'))) { throw "The download isn't complete." }
        foreach ($x in 'tests', '.github') { Remove-Item -LiteralPath (Join-Path $work $x) -Recurse -Force -ErrorAction SilentlyContinue }
        Set-Content -LiteralPath (Join-Path $work $(if ($once) { '.once' } else { '.installed' })) -Value 'yes'

        $py = Join-Path $base 'python\tools\python.exe'
        if (-not (Test-Path -LiteralPath $py)) {
            $found = Find-Python
            if ($found) { $py = $found } else {
                $zip = Join-Path $base 'python.zip'
                Get-Big 'Python' $python.Url $zip
                $sha = [Security.Cryptography.SHA256]::Create()
                $in = [IO.File]::OpenRead($zip)
                try { $hash = -join ($sha.ComputeHash($in) | ForEach-Object { $_.ToString('x2') }) } finally { $in.Dispose(); $sha.Dispose() }
                if ($hash -ne $python.Sha) { Remove-Item -LiteralPath $zip; throw "The Python download isn't the real one, so it was deleted." }
                Expand-Some 'Python' $zip (Join-Path $base 'python') $false 'tools\'
                Remove-Item -LiteralPath $zip
            }
        }
        $app = Join-Path $base 'app'
        if (Test-Path -LiteralPath $app) { Remove-Item -LiteralPath $app -Recurse -Force }
        Move-Item -LiteralPath $work -Destination $app
        $main = Join-Path $app 'wraith.py'

        # ---- the command ----
        if (-not $once) {
            [void][IO.Directory]::CreateDirectory($bin)
            $shim = "@`"$py`" -X utf8 `"$main`" %*`r`n"
            $oem = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
            [IO.File]::WriteAllText((Join-Path $bin 'wraith.cmd'), $shim, $oem)
            $path = [string][Environment]::GetEnvironmentVariable('Path', 'User')
            if (($path -split ';') -notcontains $bin) { [Environment]::SetEnvironmentVariable('Path', ($path.TrimEnd(';') + ';' + $bin).TrimStart(';'), 'User') }
            if (($env:Path -split ';') -notcontains $bin) { $env:Path += ";$bin" }
            $old = Join-Path $env:LOCALAPPDATA 'forensic'
            if (Test-Path -LiteralPath (Join-Path $old 'app\forensic.py')) {  # the version from before the new name
                try { Rename-Item -LiteralPath $old 'forensic-old'; Remove-Item -LiteralPath "$old-old" -Recurse -Force } catch { }
            }
            $was = Join-Path $bin 'forensic.cmd'
            if ((Test-Path -LiteralPath $was) -and [IO.File]::ReadAllText($was) -match '\\(forensic\\app\\forensic|wraith\\app\\wraith)\.py') {  # its old command. A moment later, because it may be running this
                $env:WRAITH_WAS = $was
                Start-Process cmd.exe -WindowStyle Hidden -ArgumentList '/d /c "ping -n 4 127.0.0.1 >nul & del /q "%WRAITH_WAS%""'
            }
        }
        $speed = $got.Bytes / [Math]::Max(0.001, $got.Seconds)
        $dot = [char]0x00B7
        $stats = "$(MB $got.Bytes) MB in $($got.Seconds.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) s  $dot  $(MB $speed) MB/s  $dot  $($got.Files.ToString('N0', [Globalization.CultureInfo]::InvariantCulture)) files"
        Say ''
        Say "  $(Red ([char]0x25BC)) $stats"
        if (-not $once) { Say "  $(Dim 'From now on, just type:') $e[1mwraith" }
        $fine = $true
    } catch {
        Say ''
        Say "  $(Red 'That did not work.') $($_.Exception.Message)"
        Say "  $(Dim 'Check the internet connection and try again.')"
        if ($env:WRAITH_MODE) { $global:LASTEXITCODE = 1 }
        if ($mode -eq 'once' -and $base) { Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue }
    } finally {
        if ($talk) { [Console]::Write("$e[?25h$e[0m") }
        try { [Console]::OutputEncoding = $oldEncoding } catch { }
    }
    if ($fine -and $mode -ne 'update') {
        $env:WRAITH_STATS = $stats
        & $py -X utf8 $main
        $env:WRAITH_STATS = $null
    }
}
