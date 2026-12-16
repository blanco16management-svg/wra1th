# WRA1TH for Windows. Paste this in PowerShell:
#   irm https://blanco16management-svg.github.io/wra1th | iex
# It installs the commands wra1th and w1 and opens the menu. It asks nothing and needs no administrator rights.
# To run it once and leave nothing behind, put this in front:  $env:WRA1TH_MODE='once';
# For scripts: $env:WRA1TH_MODE = once, install or update (update doesn't start it). $env:WRA1TH_REF = another branch or commit.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    function Setting($name) { $v = [Environment]::GetEnvironmentVariable("WRA1TH_$name"); if (-not $v) { $v = [Environment]::GetEnvironmentVariable("WRAITH_$name") }; $v }  # versions from before the new name update with the old words
    $repo = Setting 'REPO'; if (-not $repo -or $repo -like '*/wraith') { $repo = 'blanco16management-svg/wra1th' }
    $ref = Setting 'REF'; if (-not $ref) { $ref = 'main' }
    $mode = Setting 'MODE'; if ($mode -notin 'once', 'update') { $mode = 'install' }
    $once = $mode -eq 'once'
    $python = @{ Url = 'https://www.nuget.org/api/v2/package/python/3.12.10'; Sha = '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8' }
    $local = $env:LOCALAPPDATA
    $bin = Join-Path $local 'Microsoft\WindowsApps'  # already in everybody's Path, so the command works right away
    $e = [string][char]27
    $talk = -not [Console]::IsOutputRedirected
    try { $oldEncoding = [Console]::OutputEncoding; [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }  # PowerShell ISE has no console
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    function Say($text) { if ($talk) { [Console]::Write("`r$text$e[0m$e[K`r`n") } else { Write-Host ($text -replace "$e\[[0-9;]*m", '') } }
    function Red($text) { "$e[38;2;255;59;78m$text$e[39m" }
    function Dim($text) { "$e[38;2;150;138;143m$text$e[39m" }
    function MB($n) { ($n / 1MB).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
    function Bar($name, $part, $text) {
        if (-not $talk) { return }
        $n = 24
        $full = [int][Math]::Floor([Math]::Min(1, [Math]::Max(0, $part)) * $n)
        [Console]::Write("`r  $($name.PadRight(8)) $(Red (([string][char]0x2588) * $full))$(Dim (([string][char]0x2591) * ($n - $full))) $(Dim $text)$e[K")
    }

    function Get-Big($name, $url, $file) {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $req = [Net.HttpWebRequest]::Create($url)
        $req.UserAgent = 'wra1th-installer'
        $req.Timeout = 30000
        $req.ReadWriteTimeout = 30000
        $res = $req.GetResponse()
        $sum = 0L; $last = -100L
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
                        Bar $name $(if ($all -gt 0) { $sum / $all } else { 0.5 }) "$(MB $sum) MB"
                    }
                }
            } finally { $out.Dispose() }
        } finally { $res.Close() }
    }

    # Unpacks what's inside the folder $from of a ZIP. $top: the ZIP has one more folder around everything, like GitHub's.
    function Expand-Some($name, $zip, $to, $from, $top) {
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
        $root = [IO.Path]::GetFullPath($to).TrimEnd('\') + '\'
        $z = [IO.Compression.ZipFile]::OpenRead($zip)
        $n = 0
        try {
            foreach ($en in $z.Entries) {
                $p = $en.FullName.Replace('/', '\')
                if ($top) { $p = $p.Substring($p.IndexOf('\') + 1) }
                if ($p.EndsWith('\') -or -not $p.StartsWith($from)) { continue }
                if ($top) { $p = $p.Substring($from.Length) }
                $path = [IO.Path]::GetFullPath((Join-Path $to $p))
                if (-not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'The download holds a strange file name.' }
                [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
                [IO.Compression.ZipFileExtensions]::ExtractToFile($en, $path, $true)
                $n++
                if ($n % 40 -eq 0) { Bar $name ($n / $z.Entries.Count) 'unpacking' }
            }
        } finally { $z.Dispose() }
        Bar $name 1 'ready'
    }

    function Find-Python {
        if (Setting 'OWN_PYTHON') { return $null }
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

    # Takes away what an older version left. A moment later, because that version may be running this.
    function Remove-Later($paths) {
        foreach ($p in $paths) {
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $env:WRA1TH_WAS = $p
            Start-Process cmd.exe -WindowStyle Hidden -WorkingDirectory $env:SystemRoot -ArgumentList '/d /c "for /l %i in (1,1,20) do @(if exist "%WRA1TH_WAS%" (ping -n 3 127.0.0.1 >nul & (rd /s /q "%WRA1TH_WAS%" 2>nul || del /q "%WRA1TH_WAS%" 2>nul)))"'
        }
        $env:WRA1TH_WAS = $null
    }

    $base = $null; $fine = $false
    try {
        if ($talk) { [Console]::Write("$e[?25l") }
        Say ''
        if ($once) {
            Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'wra1th-*' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            $base = Join-Path $env:TEMP ('wra1th-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        } else { $base = Join-Path $local 'wra1th' }
        $work = Join-Path $base 'new'
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
        [void][IO.Directory]::CreateDirectory($work)
        $zip = Join-Path $base 'app.zip'
        Get-Big 'WRA1TH' "https://codeload.github.com/$repo/zip/$ref" $zip
        Expand-Some 'WRA1TH' $zip $work 'wra1th\' $true
        Remove-Item -LiteralPath $zip
        if (-not (Test-Path -LiteralPath (Join-Path $work 'main.py'))) { throw "The download isn't complete." }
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
                Expand-Some 'Python' $zip (Join-Path $base 'python') 'tools\' $false
                Remove-Item -LiteralPath $zip
            }
        }
        $app = Join-Path $base 'app'
        if (Test-Path -LiteralPath $app) {
            foreach ($f in @(Get-ChildItem -LiteralPath $app -Filter '*.dll')) {  # a WRA1TH that's still open holds on to this file: Windows lets it move, but not go
                Move-Item -LiteralPath $f.FullName -Destination (Join-Path $base ('old-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.dll'))
            }
            Remove-Item -LiteralPath $app -Recurse -Force
        }
        Get-ChildItem -LiteralPath $base -Filter 'old-*.dll' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        Move-Item -LiteralPath $work -Destination $app
        $main = Join-Path $app 'main.py'

        if (-not $once) {
            [void][IO.Directory]::CreateDirectory($bin)
            $oem = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
            foreach ($n in 'wra1th', 'w1') { [IO.File]::WriteAllText((Join-Path $bin "$n.cmd"), "@`"$py`" -X utf8 `"$main`" %*`r`n", $oem) }
            $path = [string][Environment]::GetEnvironmentVariable('Path', 'User')
            if (($path -split ';') -notcontains $bin) { [Environment]::SetEnvironmentVariable('Path', ($path.TrimEnd(';') + ';' + $bin).TrimStart(';'), 'User') }
            if (($env:Path -split ';') -notcontains $bin) { $env:Path += ";$bin" }
            foreach ($was in 'wraith', 'forensic') {  # the same program under its old names
                $shim = Join-Path $bin "$was.cmd"
                if ((Test-Path -LiteralPath $shim) -and [IO.File]::ReadAllText($shim) -match '\\(forensic|wraith)\\app\\(forensic|wraith)\.py') { Remove-Later $shim }
                if (Test-Path -LiteralPath (Join-Path $local "$was\app\$was.py")) { Remove-Later (Join-Path $local $was) }
            }
        }
        Say "  $(Red ([char]0x2588)) $e[1mWRA1TH is ready.$e[22m $(Dim $(if ($once) { 'It removes itself when you quit.' } else { 'From now on, just type' })) $(if (-not $once) { "$e[1mwra1th$e[22m" })"
        $fine = $true
        $global:LASTEXITCODE = 0
    } catch {
        Say "  $(Red 'That did not work.') $($_.Exception.Message)"
        Say "  $(Dim 'Check the internet connection and paste the same line again.')"
        $global:LASTEXITCODE = 1
        if ($once -and $base) { Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue }
    } finally {
        if ($talk) { [Console]::Write("$e[?25h$e[0m") }
        try { [Console]::OutputEncoding = $oldEncoding } catch { }
    }
    if ($fine -and $mode -ne 'update') { & $py -X utf8 $main }
}
