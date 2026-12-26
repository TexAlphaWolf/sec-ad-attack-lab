# End to end for the adhunt image, from PowerShell: the trap set hunted, exit codes, the rule list.
# Needs Docker Desktop. Usage: .\tools\docker_e2e.ps1 [-Image adhunt]
param([string]$Image = "adhunt")
$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$bench = Join-Path $root "bench"
$secure = @("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none")

function Invoke-Docker([string[]]$DockerArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker @DockerArgs 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    [pscustomobject]@{ Code = $code; Out = $out }
}
function Tool([int[]]$Allowed, [string[]]$ToolArgs) {
    $r = Invoke-Docker (@("run", "--rm") + $secure + @("-v", "${bench}:/bench:ro", $Image) + $ToolArgs)
    if ($Allowed -notcontains $r.Code) { throw "adhunt $ToolArgs exited $($r.Code): $($r.Out)" }
    $r.Out
}
function Assert-Contains($text, $needle) { if ($text -notmatch [regex]::Escape($needle)) { throw "expected '$needle' in: $text" } }

if ((Invoke-Docker @("run", "--rm", $Image, "--version")).Out.Trim() -ne "adhunt 1.0.0") { throw "bad version" }
$rules = @((Tool @(0) @("rules")).Trim() -split "`r?`n")
if ($rules.Count -ne 9) { throw "expected 9 rules, got $($rules.Count)" }
Assert-Contains (Tool @(1) @("hunt", "/bench/trap/windows/adh020-pos.json")) "ADH020 DCSync"
Tool @(0) @("hunt", "/bench/trap/windows/adh020-neg-dc.json") | Out-Null
Tool @(0) @("hunt", "/bench/trap", "--fail-on", "none") | Out-Null
Tool @(2) @("hunt", "/bench/missing") | Out-Null
Write-Host "docker e2e ok"
exit 0  # the last native docker call above returns 2 by design (bad-path test); make success explicit
