# The real measurement, on the user's PC with Docker Desktop:
#   1. run the lab (a throwaway Samba AD domain controller, attacked, in a container) to produce lab-runs/run1;
#   2. download the public Windows datasets at their pinned commits (bench/datasets.json) and unpack them;
#   3. run adhunt over the lab run and the datasets and write docs/results.
# The lab touches nothing but its own container; the datasets are downloaded, not redistributed.
# Usage: .\tools\run_real.ps1 [-Out docs/results]
param(
    [string]$Out = "docs/results",
    [string]$Datasets = "datasets",
    [string]$LabRuns = "lab-runs"
)
$ErrorActionPreference = "Continue"

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Set-Location $root
$list = Get-Content -Raw -Encoding UTF8 (Join-Path $root "bench\datasets.json") | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path $Out, $Datasets, $LabRuns | Out-Null

Write-Host "== images =="
docker build -t adhunt .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build (adhunt) failed"; exit 1 }
docker build -t adhunt-lab -f lab/Dockerfile .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build (lab) failed"; exit 1 }

Write-Host "== lab run (provision a throwaway DC, attack it, collect the audit log) =="
if (Test-Path "$LabRuns\run1") { Remove-Item -Recurse -Force "$LabRuns\run1" }
docker run --rm -e RUN=run1 -v "${root}\${LabRuns}:/out" adhunt-lab 2>&1 | Out-Host
if (-not (Test-Path "$LabRuns\run1\labels.json")) { Write-Host "the lab run did not complete"; exit 1 }

Write-Host "== datasets at their pinned commits (only the files the measurement uses) =="
# A sparse checkout of just the labelled files, not the whole repository: EVTX-ATTACK-SAMPLES is ~100 MB of binary
# .evtx, and fetching all of it is slow and prone to a reset. These are the files bench/datasets.json points at.
foreach ($d in $list.datasets) {
    $dir = Join-Path $Datasets $d.name
    $head = ""
    if (Test-Path (Join-Path $dir ".git")) { $head = (git -C $dir rev-parse HEAD 2>$null | Out-String).Trim() }
    if ($head -ne $d.commit) {
        if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
        git init -q $dir
        git -C $dir remote add origin $d.url
        git -C $dir sparse-checkout set --no-cone @($d.paths)
        $ok = $false
        foreach ($try in 1..3) {
            git -C $dir fetch -q --depth 1 origin $d.commit 2>&1 | Out-Host
            if ($LASTEXITCODE -eq 0) { $ok = $true; break }
            Write-Host "fetch of $($d.name) failed (attempt $try), retrying..."
            Start-Sleep -Seconds 3
        }
        if (-not $ok) { Write-Host "could not fetch $($d.name)"; exit 1 }
        git -C $dir -c advice.detachedHead=false checkout -q FETCH_HEAD 2>&1 | Out-Host
    }
    $head = (git -C $dir rev-parse HEAD 2>$null | Out-String).Trim()
    if ($head -ne $d.commit) { Write-Host "could not check out $($d.name) at $($d.commit)"; exit 1 }
    Write-Host "$($d.name) $head"
}

Write-Host "== measure =="
$abs = (Resolve-Path -LiteralPath $Datasets).Path
$outAbs = (Resolve-Path -LiteralPath $Out).Path
$labAbs = (Resolve-Path -LiteralPath $LabRuns).Path
docker run --rm -v "${abs}:/datasets:ro" -v "${labAbs}:/lab-runs:ro" -v "${root}\bench:/bench:ro" -v "${outAbs}:/out" adhunt `
    measure --list /bench/datasets.json --datasets /datasets --lab /lab-runs --trap /bench/trap --out /out 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host "measure failed"; exit 1 }

$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
[IO.File]::WriteAllText((Join-Path $outAbs "machine.txt"), "$cpu, $ram GB RAM, $((Get-CimInstance Win32_OperatingSystem).Caption), Docker $((docker version --format '{{.Server.Version}}' 2>$null))`n")

$zip = "results.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $Out "*") -DestinationPath $zip
Write-Host "done: $Out (and $zip)"
