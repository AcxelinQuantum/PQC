param([switch]$Uninstall)
$ErrorActionPreference = "Stop"
$prefix = if ($env:ACXELIN_PREFIX) { $env:ACXELIN_PREFIX } else { Join-Path $env:LOCALAPPDATA "Acxelin" }
$prefix = [IO.Path]::GetFullPath($prefix)
$environment = Join-Path $prefix "verify"
$bin = if ($env:ACXELIN_BIN) { $env:ACXELIN_BIN } else { Join-Path $prefix "bin" }
$wrapper = Join-Path $bin "acxelin-qverify.cmd"
if ($Uninstall) {
    if (Test-Path -LiteralPath $environment) {
        $target = Get-Item -LiteralPath $environment -Force
        if ($target.FullName -ne $environment -or ($target.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected QVerify install path."
        }
        Remove-Item -LiteralPath $target.FullName -Recurse -Force
    }
    Remove-Item -LiteralPath $wrapper -Force -ErrorAction SilentlyContinue
    Write-Output "Removed QVerify. Its inventory and reports are preserved."
    exit 0
}
$python = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }
$initial = @(if ($python -eq "py") { "-3" })
New-Item -ItemType Directory -Force -Path $bin | Out-Null
& $python @initial -c "import sys; sys.exit(sys.version_info < (3, 11))"
if ($LASTEXITCODE -ne 0) { throw "QVerify requires Python 3.11 or newer." }
& $python @initial -m venv $environment
if ($LASTEXITCODE -ne 0) { throw "Could not create the QVerify environment." }
$runner = Join-Path $environment "Scripts/python.exe"
if (Test-Path -LiteralPath (Join-Path $PSScriptRoot "pyproject.toml")) {
    & $runner -m pip install (Join-Path $PSScriptRoot "../../core") "${PSScriptRoot}[mcp]"
} else {
    & $runner -m pip install --no-index --find-links $PSScriptRoot "acxelin-qverify[mcp]"
}
if ($LASTEXITCODE -ne 0) { throw "Could not install QVerify." }
$exe = Join-Path $environment "Scripts/acxelin-qverify.exe"
Set-Content -LiteralPath $wrapper -Value @("@echo off", "`"$exe`" %*") -Encoding Oem
Write-Output "Installed $wrapper. Add its directory to PATH if needed."
& $exe doctor
exit 0
