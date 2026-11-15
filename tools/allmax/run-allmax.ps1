# ALLMAX adaptation matrix runner
#
# Runs a set of real fixtures through every protection profile, executes the
# ORIGINAL jar and the PROTECTED jar, and compares stdout byte-for-byte.
# Everything is driven from this file so CI can call it unchanged.
#
#   powershell -ExecutionPolicy Bypass -File tools/allmax/run-allmax.ps1
#
# Exit code: 0 = every executed case passed, 1 = at least one failure,
#            2 = harness/setup error. Blocked cases are reported separately.

param(
    [string]$Jar = "",
    [string]$OutDir = "",
    [string[]]$Profiles = @("p0-rename", "p1-standard", "p2-aggressive", "p3-vmp"),
    [string[]]$Fixtures = @("basic", "reflect", "spi", "serial", "resources", "j17",
                            "except", "concurrency", "dynamic", "inner", "datatypes", "indy"),
    [int]$BuildTimeoutSec = 240,
    [int]$RunTimeoutSec = 90,
    [string]$Java8 = "",
    [string]$Java17 = "C:\Program Files\Java\jdk-17\bin\java.exe",
    [string]$Javac = "javac",
    [string]$JarTool = "jar"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
if (-not $Jar)   { $Jar = Join-Path $root "dist\kbox-obfuscator-nextgen-3.0.6.jar" }
if (-not $OutDir) { $OutDir = Join-Path $root "dist\allmax" }
if (-not $Java8) {
    $c = Get-Command java -ErrorAction SilentlyContinue
    if ($c) { $Java8 = $c.Source }
}

$fixtureMeta = @{
    "basic"     = @{ main = "basic.Main";   release = "8" }
    "reflect"   = @{ main = "refl.Main";    release = "8" }
    "spi"       = @{ main = "spi.Main";     release = "8" }
    "serial"    = @{ main = "ser.Main";     release = "8" }
    "resources" = @{ main = "res.Main";     release = "8" }
    "j17"       = @{ main = "j17.Main";     release = "17" }
    "except"    = @{ main = "exc.Main";     release = "8" }
    "concurrency" = @{ main = "conc.Main";  release = "8" }
    "dynamic"   = @{ main = "dyn.Main";     release = "8" }
    "inner"     = @{ main = "inr.Main";     release = "8" }
    "datatypes" = @{ main = "dtp.Main";     release = "8" }
    "indy"      = @{ main = "indy.Main";    release = "8" }
}

function Quote-Arg([string]$s) {
    if ($s -match '[\s"]') { return '"' + ($s -replace '"', '\"') + '"' }
    return $s
}

function Run-Proc([string]$exe, [string[]]$argList, [int]$timeoutSec) {
    $resolved = $exe
    if (-not (Test-Path $resolved)) {
        $cmd = Get-Command $exe -ErrorAction SilentlyContinue
        if ($cmd) { $resolved = $cmd.Source }
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $resolved
    $psi.Arguments = (($argList | ForEach-Object { Quote-Arg ([string]$_) }) -join " ")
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
    $code = -999
    if ($done) {
        try { $code = $p.ExitCode } catch { $code = -1 }
    } else {
        try { $p.Kill() } catch {}
        $p.WaitForExit(5000) | Out-Null
    }
    $out = ""
    $err = ""
    try { $out = $outTask.Result } catch {}
    try { $err = $errTask.Result } catch {}
    return @{ code = $code; out = $out; err = $err; timeout = (-not $done) }
}

$results = New-Object System.Collections.ArrayList
function Add-Result($fixture, $profile, $status, $detail, $expected, $actual, $logPath) {
    [void]$results.Add([pscustomobject]@{
        fixture = $fixture; profile = $profile; status = $status; detail = $detail
        expected = $expected; actual = $actual; log = $logPath
    })
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$work = Join-Path $OutDir "work"
New-Item -ItemType Directory -Force -Path $work | Out-Null

if (-not (Test-Path $Jar)) {
    Write-Error "obfuscator jar not found: $Jar"
    exit 2
}

foreach ($fx in $Fixtures) {
    if (-not $fixtureMeta.ContainsKey($fx)) {
        Add-Result $fx "-" "BLOCKED" "unknown fixture (no metadata)" "" "" ""
        continue
    }
    $meta = $fixtureMeta[$fx]
    $fxRoot = Join-Path $root "tools\allmax\fixtures\$fx"
    $classes = Join-Path $work "$fx\classes"
    if (Test-Path $classes) { Remove-Item -Recurse -Force $classes }
    New-Item -ItemType Directory -Force -Path $classes | Out-Null

    $sources = Get-ChildItem -Path (Join-Path $fxRoot "src") -Recurse -Filter *.java | ForEach-Object { $_.FullName }
    $javacArgs = @("--release", $meta.release, "-d", $classes) + $sources
    $jc = Run-Proc $Javac $javacArgs 120
    if ($jc.code -ne 0) {
        Add-Result $fx "-" "BLOCKED" ("fixture compile failed exit=" + $jc.code + ": " + $jc.err.Trim()) "" "" ""
        continue
    }
    $resDir = Join-Path $fxRoot "resources"
    if (Test-Path $resDir) { Copy-Item -Recurse -Force (Join-Path $resDir "*") $classes }

    $fixtureJar = Join-Path $work "$fx.jar"
    if (Test-Path $fixtureJar) { Remove-Item -Force $fixtureJar }
    $jarArgs = @("--create", "--file", $fixtureJar, "--main-class", $meta.main, "-C", $classes, ".")
    $jr = Run-Proc $JarTool $jarArgs 120
    if ($jr.code -ne 0) {
        Add-Result $fx "-" "BLOCKED" ("fixture jar failed: " + $jr.err.Trim()) "" "" ""
        continue
    }

    # Baseline from the untouched jar.
    $base8 = Run-Proc $Java8 @("-jar", $fixtureJar) $RunTimeoutSec
    $base17 = Run-Proc $Java17 @("-jar", $fixtureJar) $RunTimeoutSec
    if ($base17.code -ne 0) {
        Add-Result $fx "-" "BLOCKED" ("baseline (java17) exit=" + $base17.code + " " + $base17.err.Trim()) "" "" ""
        continue
    }
    $expected = $base17.out.Trim()

    foreach ($pf in $Profiles) {
        $confSrc = Join-Path $root "tools\allmax\profiles\$pf.conf"
        if (-not (Test-Path $confSrc)) {
            Add-Result $fx $pf "BLOCKED" "profile missing" "" "" ""
            continue
        }
        $conf = Join-Path $work "$fx-$pf.conf"
        $body = [System.IO.File]::ReadAllText($confSrc).TrimEnd() + "`nmainClass=" + $meta.main + "`n"
        [System.IO.File]::WriteAllText($conf, $body, (New-Object System.Text.UTF8Encoding($false)))

        $outJar = Join-Path $work "$fx-$pf.jar"
        $map = Join-Path $work "$fx-$pf.map"
        $log = Join-Path $OutDir "logs\$fx-$pf.log"
        New-Item -ItemType Directory -Force -Path (Split-Path $log -Parent) | Out-Null
        if (Test-Path $outJar) { Remove-Item -Force $outJar }

        $build = Run-Proc $Java17 @("-jar", $Jar, "-i", $fixtureJar, "-o", $outJar,
                                    "-c", $conf, "--mapping", $map, "--verbose") $BuildTimeoutSec
        [System.IO.File]::WriteAllText($log, $build.out + "`n--- stderr ---`n" + $build.err,
            (New-Object System.Text.UTF8Encoding($false)))
        if ($build.timeout) {
            Add-Result $fx $pf "FAIL" "obfuscation TIMEOUT (${BuildTimeoutSec}s)" "" "" $log
            continue
        }
        if ($build.code -ne 0 -or -not (Test-Path $outJar)) {
            Add-Result $fx $pf "FAIL" ("obfuscation exit=" + $build.code) "" "" $log
            continue
        }

        $run8 = Run-Proc $Java8 @("-jar", $outJar) $RunTimeoutSec
        $run17 = Run-Proc $Java17 @("-jar", $outJar) $RunTimeoutSec
        $actual8 = $run8.out.Trim()
        $actual17 = $run17.out.Trim()

        if ($run17.timeout -or $run8.timeout) {
            Add-Result $fx $pf "FAIL" "protected run TIMEOUT" $expected "" $log
        } elseif ($run17.code -ne 0) {
            Add-Result $fx $pf "FAIL" ("java17 exit=" + $run17.code + " : " + ($run17.err.Trim() -replace "`r?`n", " ")) $expected $actual17 $log
        } elseif ($actual17 -ne $expected) {
            Add-Result $fx $pf "FAIL" "java17 stdout mismatch" $expected $actual17 $log
        } elseif ($base8.code -eq 0 -and $run8.code -ne 0) {
            Add-Result $fx $pf "FAIL" ("java8 exit=" + $run8.code + " : " + ($run8.err.Trim() -replace "`r?`n", " ")) $expected $actual8 $log
        } elseif ($base8.code -eq 0 -and $actual8 -ne $expected) {
            Add-Result $fx $pf "FAIL" "java8 stdout mismatch" $expected $actual8 $log
        } else {
            Add-Result $fx $pf "PASS" "java17+java8 match baseline" "" "" $log
        }
    }
}

# ---------------- reports ----------------
$stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$pass = @($results | Where-Object { $_.status -eq "PASS" }).Count
$fail = @($results | Where-Object { $_.status -eq "FAIL" }).Count
$blocked = @($results | Where-Object { $_.status -eq "BLOCKED" }).Count

$json = [pscustomobject]@{
    tool = "kbox-allmax"; generatedAt = $stamp; jar = $Jar
    totals = [pscustomobject]@{ pass = $pass; fail = $fail; blocked = $blocked; total = $results.Count }
    rows = $results
} | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText((Join-Path $OutDir "allmax-matrix.json"), $json,
    (New-Object System.Text.UTF8Encoding($false)))

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# ALLMAX adaptation matrix (measured)`n")
[void]$md.AppendLine("Generated: $stamp | obfuscator: ``$Jar```n")
[void]$md.AppendLine("| pass | fail | blocked | total |")
[void]$md.AppendLine("|---|---|---|---|")
[void]$md.AppendLine("| $pass | $fail | $blocked | $($results.Count) |`n")
[void]$md.AppendLine("| fixture | profile | result | detail |")
[void]$md.AppendLine("|---|---|---|---|")
foreach ($r in $results) {
    $d = ($r.detail -replace "`r?`n", " ")
    if ($d.Length -gt 160) { $d = $d.Substring(0, 160) + "..." }
    [void]$md.AppendLine("| ``$($r.fixture)`` | ``$($r.profile)`` | $($r.status) | $d |")
}
[void]$md.AppendLine("`n> PASS means: for this fixture+profile, the protected jar runs on Java 8 and")
[void]$md.AppendLine("> Java 17 and prints exactly the same stdout as the unprotected baseline.")
[void]$md.AppendLine("> BLOCKED means the case was not executed (missing environment); it is never counted as pass.")
[System.IO.File]::WriteAllText((Join-Path $OutDir "allmax-matrix.md"), $md.ToString(),
    (New-Object System.Text.UTF8Encoding($false)))

Write-Output "ALLMAX: pass=$pass fail=$fail blocked=$blocked total=$($results.Count)"
Write-Output "report: $(Join-Path $OutDir 'allmax-matrix.md')"
if ($fail -gt 0) { exit 1 } else { exit 0 }
