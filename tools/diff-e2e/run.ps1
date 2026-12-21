param([string]$Jar = "", [string]$OutDir = "", [string]$Jdk = "C:\Program Files\Java\jdk-21", [string]$ProfileList = "vmp-only,combo,jnic-v4,pump")
$ErrorActionPreference = "Continue"
$PSNativeCommandUseErrorActionPreference = $false
# Native stderr from java is not a PowerShell error (PS 7.3+; ignored on 5.1).
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
if (-not $Jar) { $Jar = Join-Path $root "kbox-cli\target\kbox-obfuscator-nextgen.jar" }
if (-not $OutDir) { $OutDir = Join-Path $root "dist\NextGen20261220\diff-e2e" }
$java = Join-Path $Jdk "bin\java.exe"
$javac = Join-Path $Jdk "bin\javac.exe"
$jarTool = Join-Path $Jdk "bin\jar.exe"
foreach ($exe in @($java, $javac, $jarTool, $Jar)) { if (-not (Test-Path $exe)) { Write-Error "missing: $exe"; exit 2 } }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$work = Join-Path $OutDir "work"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Join-Path $work "classes") | Out-Null
$fixture = Join-Path $root "tools\diff-e2e\fixtures\DiffApp.java"
& $javac --release 8 -nowarn -d (Join-Path $work "classes") $fixture
if ($LASTEXITCODE -ne 0) { Write-Error "fixture compile failed"; exit 2 }
& $jarTool --create --file (Join-Path $work "diff.jar") --main-class DiffApp -C (Join-Path $work "classes") .
if ($LASTEXITCODE -ne 0) { Write-Error "fixture jar failed"; exit 2 }
$expected = (& $java -jar (Join-Path $work "diff.jar")) -join "`n"
Write-Output "ORIGINAL: $expected"
$rows = New-Object System.Collections.ArrayList
$Profiles = @($ProfileList -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($name in $Profiles) {
    $confSrc = Join-Path $root "tools\diff-e2e\profiles\$name.conf"
    if (-not (Test-Path $confSrc)) { Write-Error "profile missing: $confSrc"; exit 2 }
    $conf = Join-Path $work "$name.conf"
    Copy-Item -LiteralPath $confSrc -Destination $conf -Force
    $outJar = Join-Path $work "$name.jar"
    $protectOut = & $java -jar $Jar -i (Join-Path $work "diff.jar") -o $outJar -c $conf 2>&1 | Out-String
    $rc = $LASTEXITCODE
    $actual = ""
    $ok = $false
    if ($rc -eq 0 -and (Test-Path $outJar)) {
        $actual = (& $java -jar $outJar 2>&1 | Out-String).Trim()
        $ok = ($actual -eq $expected)
    } else {
        $actual = "protect exit=$rc"
    }
    [void]$rows.Add([pscustomobject]@{ profile = $name; pass = $ok; output = $actual })
    Write-Output ("{0,-10} {1}  {2}" -f $name, ($(if ($ok) { "PASS" } else { "FAIL" })), $actual)
}
$pass = @($rows | Where-Object { $_.pass }).Count
$fail = $rows.Count - $pass
$report = [pscustomobject]@{ tool = "kbox-diff-e2e"; generatedAt = (Get-Date -Format "yyyy-MM-dd HH:mm:ss"); jar = $Jar; expected = $expected; pass = $pass; fail = $fail; rows = $rows } | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText((Join-Path $OutDir "diff-report.json"), $report, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "DIFF-E2E: pass=$pass fail=$fail report=$(Join-Path $OutDir 'diff-report.json')"
if ($fail -gt 0) { exit 1 } else { exit 0 }
