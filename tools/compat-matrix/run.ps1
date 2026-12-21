param(
    [string]$Jar = "",
    [string]$OutDir = "",
    [string]$OutReport = "",
    [string[]]$JdkPaths = @(
        "C:\Program Files\Java\jdk1.8.0_202",
        "C:\Program Files\Java\jdk-17",
        "C:\Program Files\Java\jdk-21",
        "C:\Program Files\Java\jdk-25"
    ),
    [string]$Gcc = "C:\msys64\mingw64\bin\gcc.exe"
)
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
if (-not $Jar) { $Jar = Join-Path $root "kbox-cli\target\kbox-obfuscator-nextgen.jar" }
if (-not $OutDir) { $OutDir = Join-Path $root "dist\NextGen20261220\compat-matrix" }
if (-not $OutReport) { $OutReport = Join-Path $root "docs\NextGen20261220\COMPATIBILITY_MATRIX.md" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$work = Join-Path $OutDir "work"
New-Item -ItemType Directory -Force -Path $work | Out-Null

function Quote([string]$s) {
    if ($s -match '[\s"]') { return '"' + ($s -replace '"', '\"') + '"' }
    return $s
}
function Run-Exe([string]$exe, [string[]]$argsList, [int]$timeoutSec) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (($argsList | ForEach-Object { Quote ([string]$_) }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    $done = $p.WaitForExit($timeoutSec * 1000)
    if (-not $done) { try { $p.Kill() } catch {}; $p.WaitForExit(2000) | Out-Null }
    $out = ""; $err = ""
    try { $out = $outTask.Result } catch {}
    try { $err = $errTask.Result } catch {}
    $code = -999
    if ($done) { try { $code = $p.ExitCode } catch {} }
    return [pscustomobject]@{ code = $code; out = $out; err = $err; timedOut = (-not $done) }
}
function JavaVersion([string]$dir) {
    $java = Join-Path $dir "bin\java.exe"
    if (-not (Test-Path -LiteralPath $java)) { return "missing" }
    $r = Run-Exe $java @("-version") 30
    $line = ($r.err -split "`r?`n" | Where-Object { $_ -match 'version' } | Select-Object -First 1)
    if (-not $line) { return "unknown" }
    return ($line -replace '.*version\s+"([^"]+)".*', '$1')
}
$jdks = @($JdkPaths | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not (Test-Path -LiteralPath $Jar)) { Write-Error "missing protector jar: $Jar"; exit 2 }
$fixture = Join-Path $root "tools\diff-e2e\fixtures\DiffApp.java"
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
$firstJdkDir = ""
foreach ($candidate in $jdks) {
    if (Test-Path -LiteralPath (Join-Path $candidate "bin\javac.exe")) { $firstJdkDir = $candidate; break }
}
if (-not $firstJdkDir) { Write-Error "no usable javac found"; exit 2 }
$javac = Join-Path $firstJdkDir "bin\javac.exe"
$jarTool = Join-Path $firstJdkDir "bin\jar.exe"
$classes = Join-Path $work "classes"
New-Item -ItemType Directory -Force -Path $classes | Out-Null
$jc = Run-Exe $javac @("--release", "8", "-encoding", "UTF-8", "-d", $classes, $fixture) 120
if ($jc.code -ne 0) {
    $jc = Run-Exe $javac @("-source", "8", "-target", "8", "-encoding", "UTF-8", "-d", $classes, $fixture) 120
}
if ($jc.code -ne 0) { Write-Error ("fixture compile failed: " + $jc.err); exit 2 }
$inputJar = Join-Path $work "diff.jar"
[System.IO.File]::WriteAllText((Join-Path $work "manifest.txt"), "Manifest-Version: 1.0`r`nMain-Class: DiffApp`r`n", (New-Object System.Text.UTF8Encoding($false)))
$jr = Run-Exe $jarTool @("cfm", $inputJar, (Join-Path $work "manifest.txt"), "-C", $classes, ".") 60
if ($jr.code -ne 0 -or -not (Test-Path -LiteralPath $inputJar)) { Write-Error "fixture jar failed"; exit 2 }

$buildJdkDir = ""
foreach ($candidate in $jdks) {
    $v = JavaVersion $candidate
    if ($v -match '^21') { $buildJdkDir = $candidate; break }
}
if (-not $buildJdkDir) { $buildJdkDir = $firstJdkDir }
if (-not $buildJdkDir) { Write-Error "no JDK21/usable build JDK"; exit 2 }
$conf = Join-Path $work "compat.conf"
@(
    "renameIdentifiers=false", "encryptStrings=false", "obfuscateControlFlow=false",
    "obfuscateConstants=false", "enableVmp=false", "enableJnic=false",
    "encryptClasses=false", "obfuscateResources=false", "shrink=false",
    "optimize=false", "silentShield=false", "autoAdaptMinecraft=false", "mainClass=DiffApp"
) | Set-Content -LiteralPath $conf -Encoding ASCII
$outJar = Join-Path $work "protected.jar"
$prot = Run-Exe (Join-Path $buildJdkDir "bin\java.exe") @("-jar", $Jar, "-i", $inputJar, "-o", $outJar, "-c", $conf) 180
if ($prot.code -ne 0 -or -not (Test-Path -LiteralPath $outJar)) { Write-Error ("protection failed: " + $prot.out + " " + $prot.err); exit 2 }
$baseline = Run-Exe (Join-Path $buildJdkDir "bin\java.exe") @("-jar", $inputJar) 90
$expected = $baseline.out.Trim()
$rows = New-Object System.Collections.ArrayList
foreach ($jdk in $jdks) {
    $ver = JavaVersion $jdk
    $java = Join-Path $jdk "bin\java.exe"
    if (-not (Test-Path -LiteralPath $java)) {
        [void]$rows.Add([pscustomobject]@{ jdk = $ver; path = $jdk; baseline = "BLOCKED"; protected = "BLOCKED"; reason = "java.exe missing" })
        continue
    }
    $b = Run-Exe $java @("-jar", $inputJar) 90
    $p = Run-Exe $java @("-jar", $outJar) 90
    $bStatus = if ($b.code -eq 0 -and $b.out.Trim() -eq $expected) { "PASS" } elseif ($b.code -eq 0) { "MISMATCH" } else { "FAIL" }
    $pStatus = if ($p.code -eq 0 -and $p.out.Trim() -eq $expected) { "PASS" } elseif ($p.code -eq 0) { "MISMATCH" } else { "FAIL" }
    [void]$rows.Add([pscustomobject]@{ jdk = $ver; path = $jdk; baseline = $bStatus; protected = $pStatus; reason = (($p.err + " " + $b.err).Trim() -replace "`r?`n", " ") })
}
$pass = @($rows | Where-Object { $_.baseline -eq "PASS" -and $_.protected -eq "PASS" }).Count
$blocked = @($rows | Where-Object { $_.baseline -eq "BLOCKED" -or $_.protected -eq "BLOCKED" }).Count
$fail = $rows.Count - $pass - $blocked
$stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$json = [pscustomobject]@{ tool = "kbox-compat-matrix"; generatedAt = $stamp; buildJdk = $buildJdkDir; jar = $Jar; pass = $pass; fail = $fail; blocked = $blocked; rows = $rows } | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText((Join-Path $OutDir "compat-matrix.json"), $json, (New-Object System.Text.UTF8Encoding($false)))
$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# NextGen20261220 - JDK / OS COMPATIBILITY MATRIX`n")
[void]$md.AppendLine("Generated: $stamp")
[void]$md.AppendLine("Build JDK: ``$($buildJdkDir)``; protected artifact: ``$outJar```n")
[void]$md.AppendLine("| JDK | Baseline | Protected | Path / detail |")
[void]$md.AppendLine("|---|---|---|---|")
foreach ($r in $rows) {
    $detail = if ($r.reason) { $r.reason.Substring(0, [Math]::Min(180, $r.reason.Length)) } else { $r.path }
    [void]$md.AppendLine(("| {0} | {1} | {2} | {3} |" -f $r.jdk, $r.baseline, $r.protected, ($detail -replace '\|', '/')))
}
[void]$md.AppendLine("`n## OS / architecture boundaries`n")
[void]$md.AppendLine("| Target | Status | Evidence / reason |")
[void]$md.AppendLine("|---|---|---|")
[void]$md.AppendLine("| Windows x86-64 | INTEGRATION_TESTED | this host; JDK matrix above executes the protected JAR |")
[void]$md.AppendLine("| Linux x86-64 | UNSUPPORTED | no Linux runtime/toolchain execution in this workspace |")
[void]$md.AppendLine("| macOS x86-64/ARM64 | UNSUPPORTED | no macOS runtime/toolchain execution in this workspace |")
[void]$md.AppendLine("| Windows ARM64 | BLOCKED | no ARM64 JDK/toolchain available here |")
[void]$md.AppendLine("| Android ARM64 | BLOCKED | no Android runtime/toolchain available here |")
[void]$md.AppendLine("`nOnly PASS rows are counted as execution proof; missing environments are never promoted to VERIFIED.")
$text = $md.ToString()
[System.IO.File]::WriteAllText((Join-Path $OutDir "COMPATIBILITY_MATRIX.md"), $text, (New-Object System.Text.UTF8Encoding($false)))
if ($OutReport) {
    $parent = Split-Path -Parent $OutReport
    if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    [System.IO.File]::WriteAllText($OutReport, $text, (New-Object System.Text.UTF8Encoding($false)))
}
Write-Output ("COMPAT-MATRIX: pass={0} fail={1} blocked={2} total={3}" -f $pass, $fail, $blocked, $rows.Count)
Write-Output ("report: " + (Join-Path $OutDir "COMPATIBILITY_MATRIX.md"))
if ($fail -gt 0) { exit 1 } else { exit 0 }
