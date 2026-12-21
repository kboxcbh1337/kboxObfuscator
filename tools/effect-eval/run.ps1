param(
    [string]$Jar = "",
    [string]$OutDir = "",
    [string]$Jdk = "C:\Program Files\Java\jdk-21",
    [string]$Gcc = "C:\msys64\mingw64\bin\gcc.exe"
)
$ErrorActionPreference = "Continue"
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
if (-not $Jar) { $Jar = Join-Path $root "kbox-cli\target\kbox-obfuscator-nextgen.jar" }
if (-not $OutDir) { $OutDir = Join-Path $root "dist\NextGen20261220\effect-eval" }
$java = Join-Path $Jdk "bin\java.exe"
$javac = Join-Path $Jdk "bin\javac.exe"
$jarTool = Join-Path $Jdk "bin\jar.exe"
foreach ($path in @($Jar, $java, $javac, $jarTool)) {
    if (-not (Test-Path -LiteralPath $path)) { Write-Error "missing: $path"; exit 2 }
}
$fxMeta = @{
    "basic" = @{ main = "basic.Main"; release = "8" }
    "reflect" = @{ main = "refl.Main"; release = "8" }
    "spi" = @{ main = "spi.Main"; release = "8" }
    "serial" = @{ main = "ser.Main"; release = "8" }
    "resources" = @{ main = "res.Main"; release = "8" }
    "j17" = @{ main = "j17.Main"; release = "17" }
    "except" = @{ main = "exc.Main"; release = "8" }
    "concurrency" = @{ main = "conc.Main"; release = "8" }
    "dynamic" = @{ main = "dyn.Main"; release = "8" }
    "inner" = @{ main = "inr.Main"; release = "8" }
    "datatypes" = @{ main = "dtp.Main"; release = "8" }
    "indy" = @{ main = "indy.Main"; release = "8" }
}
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
$rows = New-Object System.Collections.ArrayList
function Add-Row($fixture, $profile, $status, $detail, $expected, $actual, $buildMs, $sizeBytes) {
    [void]$rows.Add([pscustomobject]@{
        fixture = $fixture; profile = $profile; status = $status; detail = $detail
        expected = $expected; actual = $actual; buildMs = $buildMs; sizeBytes = $sizeBytes
    })
}$fixtures = $fxMeta.Keys | Sort-Object
foreach ($fx in $fixtures) {
    $meta = $fxMeta[$fx]
    $srcRoot = Join-Path $root "tools\allmax\fixtures\$fx\src"
    $classes = Join-Path $work "$fx\classes"
    if (Test-Path -LiteralPath $classes) { Remove-Item -LiteralPath $classes -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $classes | Out-Null
    $sources = Get-ChildItem -LiteralPath $srcRoot -Recurse -Filter '*.java' | ForEach-Object { $_.FullName }
    $jc = Run-Exe $javac (@('--release', $meta.release, '-encoding', 'UTF-8', '-d', $classes) + $sources) 120
    if ($jc.code -ne 0) { Add-Row $fx "-" "BLOCKED" ("fixture compile failed: " + $jc.err.Trim()) "" "" 0 0; continue }
    $inputJar = Join-Path $work "$fx\input.jar"
    $jr = Run-Exe $jarTool @('--create', '--file', $inputJar, '--main-class', $meta.main, '-C', $classes, '.') 60
    if ($jr.code -ne 0) { Add-Row $fx "-" "BLOCKED" ("jar failed: " + $jr.err.Trim()) "" "" 0 0; continue }
    $base = Run-Exe $java @('-jar', $inputJar) 90
    if ($base.code -ne 0 -or $base.timedOut) { Add-Row $fx "-" "BLOCKED" ("baseline run failed exit=" + $base.code) "" "" 0 0; continue }
    $expected = $base.out.Trim()
    $pumpArgs = @('--no-vmp','--no-jnic','--no-pump')
    foreach ($k in @(
        'pumpTechnology.enabled=true','pumpTechnology.compatibility.strictMode=true',
        'pumpTechnology.semantic.spt=true','pumpTechnology.semantic.dft=true',
        'pumpTechnology.semantic.tsc=true','pumpTechnology.object.osc=true',
        'pumpTechnology.structure.crc=true','pumpTechnology.structure.eoc=true',
        'pumpTechnology.structure.cgo=true','pumpTechnology.metadata.msc=true',
        'pumpTechnology.evolution.mse=true','pumpTechnology.evolution.pgm=true',
        'pumpTechnology.evolution.bdi=true','pumpTechnology.evolution.sare=true','pumpTechnology.verification.sce=true',
        'pumpTechnology.assessment.sra=true','pumpTechnology.compatibilityEngine.acf=true'
    )) { $pumpArgs += ('--set=' + $k) }
    $allArgs = @('--vmp','--vmp-isa','3','--vmp-full','--jnic','--jnic-isa','4','--pump')
    foreach ($k in @(
        'pumpTechnology.semantic.spt=true','pumpTechnology.semantic.dft=true',
        'pumpTechnology.semantic.tsc=true','pumpTechnology.object.osc=true',
        'pumpTechnology.structure.crc=true','pumpTechnology.structure.eoc=true',
        'pumpTechnology.structure.cgo=true','pumpTechnology.metadata.msc=true',
        'pumpTechnology.evolution.mse=true','pumpTechnology.evolution.pgm=true',
        'pumpTechnology.evolution.bdi=true','pumpTechnology.evolution.sare=true','pumpTechnology.verification.sce=true',
        'pumpTechnology.assessment.sra=true','pumpTechnology.compatibilityEngine.acf=true'
    )) { $allArgs += ('--set=' + $k) }
    $allArgs += ('--set=cc=' + $Gcc)
    $profiles = @(
        @{ name = "pump14"; args = $pumpArgs },
        @{ name = "vmp-v3"; args = @('--vmp','--vmp-isa','3','--vmp-full','--no-jnic','--no-pump') },
        @{ name = "jnic-v4"; args = @('--no-vmp','--no-pump','--jnic','--jnic-isa','4','--jnic-full',('--set=cc=' + $Gcc)) },
        @{ name = "cli-all"; args = $allArgs }
    )
    foreach ($prof in $profiles) {
        $profileDir = Join-Path $work "$fx-$($prof.name)"
        New-Item -ItemType Directory -Force -Path $profileDir | Out-Null
        $outJar = Join-Path $profileDir "$fx-$($prof.name).jar"
        if (Test-Path -LiteralPath $outJar) { Remove-Item -LiteralPath $outJar -Force }
        $argsList = @('-jar', $Jar, '-i', $inputJar, '-o', $outJar) + $prof.args
        $started = Get-Date
        $build = Run-Exe $java $argsList 240
        $buildMs = [int][Math]::Max(0, ((Get-Date) - $started).TotalMilliseconds)
        if ($build.timedOut -or $build.code -ne 0 -or -not (Test-Path -LiteralPath $outJar)) {
            $detail = (($build.out + "`n" + $build.err).Trim() -replace "`r?`n", " ")
            if ($detail.Length -gt 500) { $detail = $detail.Substring(0, 500) }
            Add-Row $fx $prof.name "FAIL" ("protect exit=" + $build.code + " " + $detail) $expected "" $buildMs 0
            continue
        }
        $size = (Get-Item -LiteralPath $outJar).Length
        $run = Run-Exe $java @('-jar', $outJar) 120
        $actual = $run.out.Trim()
        if ($run.timedOut -or $run.code -ne 0) {
            $detail = ("run exit=" + $run.code + " " + (($run.err -replace "`r?`n", " "))).Trim()
            if ($detail.Length -gt 500) { $detail = $detail.Substring(0, 500) }
            Add-Row $fx $prof.name "FAIL" $detail $expected $actual $buildMs $size
        } elseif ($actual -ne $expected) {
            Add-Row $fx $prof.name "FAIL" "stdout mismatch" $expected $actual $buildMs $size
        } else {
            Add-Row $fx $prof.name "PASS" "identical stdout" "" "" $buildMs $size
        }
    }
}
$stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$report = [pscustomobject]@{ tool = "kbox-effect-eval"; generatedAt = $stamp; jar = $Jar; rows = $rows } | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText((Join-Path $OutDir "effect-report.json"), $report, (New-Object System.Text.UTF8Encoding($false)))
$pass = @($rows | Where-Object { $_.status -eq 'PASS' }).Count
$fail = @($rows | Where-Object { $_.status -eq 'FAIL' }).Count
$blocked = @($rows | Where-Object { $_.status -eq 'BLOCKED' }).Count
$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# KBox NextGen20261220 Effect Evaluation`n")
[void]$md.AppendLine("Generated: $stamp`n")
[void]$md.AppendLine("| profile | pass | fail | blocked |")
[void]$md.AppendLine("|---|---:|---:|---:|")
foreach ($pro in @('pump14','vmp-v3','jnic-v4','cli-all')) {
    $pr = @($rows | Where-Object { $_.profile -eq $pro })
    [void]$md.AppendLine(("| {0} | {1} | {2} | {3} |" -f $pro, @($pr | Where-Object {$_.status -eq 'PASS'}).Count, @($pr | Where-Object {$_.status -eq 'FAIL'}).Count, @($pr | Where-Object {$_.status -eq 'BLOCKED'}).Count))
}
[void]$md.AppendLine("`n## Failures and boundaries`n")
[void]$md.AppendLine("| fixture | profile | status | detail |")
[void]$md.AppendLine("|---|---|---|---|")
foreach ($r in $rows | Where-Object { $_.status -ne 'PASS' }) {
    $d = ($r.detail -replace "`r?`n", " ")
    if ($d.Length -gt 280) { $d = $d.Substring(0, 280) + "..." }
    [void]$md.AppendLine(("| {0} | {1} | {2} | {3} |" -f $r.fixture, $r.profile, $r.status, $d))
}
[System.IO.File]::WriteAllText((Join-Path $OutDir "effect-report.md"), $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))
Write-Output ("EFFECT-EVAL: pass={0} fail={1} blocked={2} total={3}" -f $pass, $fail, $blocked, $rows.Count)
Write-Output ("report: " + (Join-Path $OutDir "effect-report.md"))
if ($fail -gt 0) { exit 1 } else { exit 0 }
