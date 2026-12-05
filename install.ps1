# Install the wp-security-audit skill for one or more AI coding agents (Windows PowerShell).
#
#   .\install.ps1                          # all agents below
#   .\install.ps1 -Agents claude,codex     # only some
#   .\install.ps1 -Project C:\path\to\repo # per-project: .claude\skills, .agents\skills, .github\skills
#
# Agents read skills from different folders; check your tool's docs if it isn't picked up.
param(
    [string[]]$Agents = @('claude', 'codex', 'agents', 'gemini', 'copilot'),
    [string]$Project
)
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'wp-security-audit'
$name = 'wp-security-audit'

function Copy-Skill([string]$dir) {
    New-Item -ItemType Directory -Force $dir | Out-Null
    $dest = Join-Path $dir $name
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    Copy-Item -Recurse $src $dest
    Write-Output "installed -> $dest"
}

if ($Project) {
    foreach ($d in '.claude\skills', '.agents\skills', '.github\skills') { Copy-Skill (Join-Path $Project $d) }
    return
}

$codexHome = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
$map = @{
    claude  = Join-Path $HOME '.claude\skills'
    codex   = Join-Path $codexHome 'skills'
    agents  = Join-Path $HOME '.agents\skills'
    gemini  = Join-Path $HOME '.gemini\skills'
    copilot = Join-Path $HOME '.copilot\skills'
}
foreach ($a in $Agents) {
    if ($map.ContainsKey($a)) { Copy-Skill $map[$a] } else { Write-Output "unknown agent: $a (use claude, codex, agents, gemini, copilot)" }
}
Write-Output 'Done. Restart your agent so it picks up the skill.'
