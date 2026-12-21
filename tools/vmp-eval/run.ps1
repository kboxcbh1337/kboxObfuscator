param(
    [string]$ProtectorJar = (Join-Path $PSScriptRoot '..\..\dist\kbox-obfuscator-nextgen-3.0.6.jar'),
    [string]$Java = (Join-Path $env:JAVA_HOME 'bin\java.exe'),
    [string]$Javac = (Join-Path $env:JAVA_HOME 'bin\javac.exe'),
    [string]$JarTool = (Join-Path $env:JAVA_HOME 'bin\jar.exe'),
    [int]$VmpIsa = 1,
    [int]$Forks = 5,
    [int]$WarmupCalls = 1500,
    [int]$Iterations = 2000,
    [int]$Samples = 7,
    [int]$LoopCount = 128,
    [string]$OutputCsv = (Join-Path $PSScriptRoot '..\..\docs\reports\vmp-benchmark-NextGen20261115.csv')
)
$ErrorActionPreference = 'Stop'

foreach ($path in @($ProtectorJar, $Java, $Javac, $JarTool)) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Required file was not found: $path" }
}
if ($Forks -lt 3 -or $Samples -lt 3 -or $Iterations -lt 100 -or $LoopCount -lt 16) {
    throw 'Use at least 3 forks, 3 samples, 100 iterations, and a 16-step kernel.'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$scratch = Join-Path $env:TEMP ("kbox-vmp-eval-" + [guid]::NewGuid().ToString('N'))
$classes = Join-Path $scratch 'classes'
$plainJar = Join-Path $scratch 'vmp-eval-plain.jar'
$protectedJar = Join-Path $scratch 'vmp-eval-vmp.jar'
$protectionLog = Join-Path $scratch 'protection.log'
New-Item -ItemType Directory -Force -Path $classes | Out-Null

$sourceFiles = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -Filter '*.java' |
    ForEach-Object { $_.FullName })
& $Javac -encoding UTF-8 --release 8 -d $classes $sourceFiles
if ($LASTEXITCODE -ne 0) { throw 'Benchmark fixture compilation failed.' }
& $JarTool --create --file $plainJar --main-class bench.Benchmark -C $classes .
if ($LASTEXITCODE -ne 0) { throw 'Benchmark fixture packaging failed.' }

$config = Join-Path $scratch 'vmp-only.conf'
@(
    'enableVmp = true',
    'vmpCoverage = full',
    ('vmpIsa = ' + $VmpIsa),
    'vmpMethod = bench.Kernel#compute#(I)I',
    'renameIdentifiers = false',
    'encryptStrings = false',
    'obfuscateControlFlow = false',
    'obfuscateConstants = false',
    'mbaConstants = 0',
    'mbaRewrite = 0',
    'obfuscateResources = false',
    'enableJnic = false',
    'enableVmpNative = false',
    'encryptClasses = false',
    'antiDebug = false',
    'integrityCheck = false',
    'vmpSelfCheck = false',
    'nativeAntiHook = false',
    'nativeShell = 0',
    'nativeSrox = false',
    'shieldNativeOutput = false',
    'silentShield = false',
    'modernStackAdapt = false',
    'autoKeepRules = false',
    'autoAdaptMinecraft = false',
    'cc = kbox-vmp-benchmark-no-native-compiler'
) | Set-Content -LiteralPath $config -Encoding ASCII

function Invoke-ProtectedJvm([string]$exe, [string[]]$arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (($arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEnd()
    $err = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    return @{ code = $p.ExitCode; out = $out; err = $err }
}

Push-Location $scratch
try {
    $protect = Invoke-ProtectedJvm $Java @('-jar', $ProtectorJar, '--input', $plainJar, '--output', $protectedJar, '--config', $config)
    [System.IO.File]::WriteAllText($protectionLog, $protect.out + "`n--- stderr ---`n" + $protect.err, (New-Object System.Text.UTF8Encoding($false)))
    if ($protect.code -ne 0 -or -not (Test-Path -LiteralPath $protectedJar)) {
        Get-Content -Tail 80 -LiteralPath $protectionLog
        throw 'The VMP-only protection run failed.'
    }
    $coverageFile = Join-Path $scratch 'kbox-work\vmp-coverage.txt'
    if (-not (Test-Path -LiteralPath $coverageFile)) { throw 'The VMP coverage report was not produced.' }
    $coverage = Get-Content -Raw -LiteralPath $coverageFile
    if ($coverage -notmatch 'injected\s*:\s*1' -or $coverage -notmatch 'bench/Kernel#compute#\(I\)I') {
        throw 'The requested benchmark method was not confirmed as virtualized.'
    }
} finally {
    Pop-Location
}

function Invoke-Benchmark([string]$classpath, [string]$variant, [int]$fork) {
    $text = & $Java -cp $classpath bench.Benchmark $WarmupCalls $Iterations $Samples $LoopCount
    if ($LASTEXITCODE -ne 0) { throw "$variant benchmark fork $fork failed." }
    $line = @($text | Where-Object { $_ -match '^BENCH,' } | Select-Object -Last 1)
    if ($line.Count -ne 1) { throw "Could not parse $variant benchmark fork $fork output." }
    $parts = $line[0].Split(',')
    $values = @($parts[3].Split(';') | ForEach-Object { [long]$_ })
    if ($values.Count -ne $Samples) { throw "Unexpected sample count for $variant fork $fork." }
    return [pscustomobject]@{
        Variant = $variant
        Fork = $fork
        MedianNsPerCall = [long]$parts[1]
        Checksum = [long]$parts[2]
        SamplesNsPerCall = $values
    }
}

$rows = [System.Collections.Generic.List[object]]::new()
$sampleRows = [System.Collections.Generic.List[object]]::new()
for ($fork = 1; $fork -le $Forks; $fork++) {
    $order = if (($fork % 2) -eq 1) { @('original', 'vmp') } else { @('vmp', 'original') }
    foreach ($variant in $order) {
        $classpath = if ($variant -eq 'original') { $plainJar } else { $protectedJar }
        $result = Invoke-Benchmark $classpath $variant $fork
        $rows.Add($result)
        for ($i = 0; $i -lt $result.SamplesNsPerCall.Count; $i++) {
            $sampleRows.Add([pscustomobject]@{
                variant = $variant
                fork = $fork
                sample = $i + 1
                ns_per_call = $result.SamplesNsPerCall[$i]
                checksum = $result.Checksum
            })
        }
    }
}

$originalChecksums = @($rows | Where-Object Variant -eq 'original' | Select-Object -ExpandProperty Checksum -Unique)
$vmpChecksums = @($rows | Where-Object Variant -eq 'vmp' | Select-Object -ExpandProperty Checksum -Unique)
if ($originalChecksums.Count -ne 1 -or $vmpChecksums.Count -ne 1 -or $originalChecksums[0] -ne $vmpChecksums[0]) {
    throw 'Original and VMP runs produced different aggregate checksums.'
}

function Get-Median([long[]]$values) {
    $sorted = @($values | Sort-Object)
    return [double]$sorted[[int][math]::Floor($sorted.Count / 2)]
}
function Get-Percentile([long[]]$values, [double]$percentile) {
    $sorted = @($values | Sort-Object)
    $index = [int][math]::Floor($percentile * ($sorted.Count - 1))
    return [double]$sorted[$index]
}
$originalValues = [long[]]@($sampleRows | Where-Object variant -eq 'original' | Select-Object -ExpandProperty ns_per_call)
$vmpValues = [long[]]@($sampleRows | Where-Object variant -eq 'vmp' | Select-Object -ExpandProperty ns_per_call)
$originalMedian = Get-Median $originalValues
$vmpMedian = Get-Median $vmpValues
$ratio = $vmpMedian / $originalMedian
$parent = Split-Path -Parent $OutputCsv
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$sampleRows | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8

Write-Host ("Kernel: {0} iterations per call; {1} warm-up calls x 5 rounds; {2} samples; {3} forks." -f $LoopCount, $WarmupCalls, $Samples, $Forks)
Write-Host ("Original median: {0:N0} ns/call" -f $originalMedian)
Write-Host ("Original p10-p90: {0:N0}-{1:N0} ns/call" -f (Get-Percentile $originalValues 0.10), (Get-Percentile $originalValues 0.90))
Write-Host ("VMP median:      {0:N0} ns/call" -f $vmpMedian)
Write-Host ("VMP p10-p90:     {0:N0}-{1:N0} ns/call" -f (Get-Percentile $vmpValues 0.10), (Get-Percentile $vmpValues 0.90))
Write-Host ("Slowdown ratio:  {0:N2}x ({1:N1}% overhead)" -f $ratio, (($ratio - 1) * 100))
Write-Host ("Raw samples:     {0}" -f (Resolve-Path $OutputCsv).Path)
$cpu = Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1
$os = Get-CimInstance -ClassName Win32_OperatingSystem
Write-Host ("CPU:             {0}" -f $cpu.Name)
Write-Host ("OS:              {0} build {1}" -f $os.Caption, $os.BuildNumber)
$javaVersion = Invoke-ProtectedJvm $Java @('-version'); Write-Host ("Java:            {0}" -f (($javaVersion.err -split "`n" | Where-Object { $_ -match 'version' } | Select-Object -First 1)))
