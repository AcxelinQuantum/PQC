# Install Acxelin for this user on Windows: double-click install.cmd (or run install.cmd in a terminal; remove: install.cmd -Uninstall).
# Works offline from a release wheelhouse (the .whl files next to this script) or from a checkout of the repository.
param([switch]$Uninstall)
$ErrorActionPreference = "Stop"
$Product = "vpn"
$cmd = "acxelin-qipvpn"
$title = "Acxelin QIPVPN"
$menuItems = @(, @("QIPVPN Console", "console"))  # Start Menu entries: name, arguments
$app = @("desktop", "--launcher")  # the arguments that make the product add its desktop app to the Start Menu
$old = @("acxelin-$Product", "acxelin-qvpn")  # earlier command names, still installed
$oldMenuItems = @("QVPN Console")  # Start Menu entries of earlier releases
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = if ($env:ACXELIN_PREFIX) { $env:ACXELIN_PREFIX } else { Join-Path $env:LOCALAPPDATA "Acxelin" }
$home_ = Join-Path $root $Product
$bin = if ($env:ACXELIN_BIN) { $env:ACXELIN_BIN } else { Join-Path $root "bin" }
$menu = if ($env:ACXELIN_MENU) { $env:ACXELIN_MENU } else { Join-Path ([Environment]::GetFolderPath("Programs")) "Acxelin" }

function Remove-Install([switch]$Aside) {
  # Only this product's own processes: those running from its install folder or holding its files open (a console, the app).
  if (-not (Test-Path $home_)) { return }
  $inside = (Resolve-Path $home_).Path.TrimEnd("\") + "\"
  $running = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
    try { ($_.Path -and $_.Path.StartsWith($inside, "OrdinalIgnoreCase")) -or ($_.ProcessName -like "python*" -and
          @($_.Modules | Where-Object { $_.FileName.StartsWith($inside, "OrdinalIgnoreCase") }).Count) } catch { $false }
  })
  if ($running) {
    Write-Output "Closing $title ($($running.Count) running) to replace it"
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
  }
  try {
    if ($Aside) {  # kept until the new copy works: a failed or interrupted install puts it back
      if (Test-Path "$home_.old") { Remove-Item -Recurse -Force "$home_.old" }
      Move-Item $home_ "$home_.old"
    } else { Remove-Item -Recurse -Force $home_ }
  } catch {
    Write-Output "$title is still running or open somewhere. Close it (its console, app or a terminal using it) and run this again."
    exit 1
  }
}

if ($Uninstall) {
  $exe = Join-Path $home_ "Scripts\$cmd.exe"
  if ($app -and (Test-Path $exe)) {  # the desktop app's Start Menu entry and its login entry go with it
    $ErrorActionPreference = "Continue"
    & $exe desktop --remove-launcher 2>$null | Out-Null
    & $exe desktop --start-at-login off 2>$null | Out-Null
    $ErrorActionPreference = "Stop"
  }
  Remove-Install
  Remove-Item -Recurse -Force "$home_.old" -ErrorAction SilentlyContinue
  foreach ($c in @($cmd) + $old) { Remove-Item -Force (Join-Path $bin "$c.cmd"), (Join-Path $bin "$c.exe") -ErrorAction SilentlyContinue }
  foreach ($m in $menuItems) { Remove-Item -Force (Join-Path $menu "$($m[0]).lnk") -ErrorAction SilentlyContinue }
  if ((Test-Path $menu) -and -not (Get-ChildItem $menu)) { Remove-Item $menu }
  if ((Test-Path $bin) -and -not (Get-ChildItem $bin)) {
    Remove-Item $bin
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $kept = @(($userPath -split ";") | Where-Object { $_ -and $_.TrimEnd("\") -ne $bin.TrimEnd("\") })
    if ($kept.Count -ne @(($userPath -split ";") | Where-Object { $_ }).Count) { [Environment]::SetEnvironmentVariable("Path", ($kept -join ";"), "User") }
  }
  Write-Output "Removed $cmd. Your certificates, consoles and settings stay where you put them."
  exit 0
}

# The newest Python the release folder has compiled wheels for (3.11 to 3.14).
$py = $null
$ErrorActionPreference = "Continue"  # a missing version answers on stderr, which must not stop the search
if (Get-Command py -ErrorAction SilentlyContinue) {
  foreach ($v in "3.14", "3.13", "3.12", "3.11") {
    & py "-$v" -c "import sys" 2>$null
    if ($LASTEXITCODE -eq 0) { $py = @("py", "-$v"); break }
  }
}
if (-not $py -and (Get-Command python -ErrorAction SilentlyContinue)) {
  & python -c "import sys; sys.exit(not (3, 11) <= sys.version_info[:2] <= (3, 14))" 2>$null
  if ($LASTEXITCODE -eq 0) { $py = @("python") }
}
$ErrorActionPreference = "Stop"
if (-not $py) {
  Write-Output "$title needs Python 3.11 to 3.14. Install it with this command, then run this installer again:  winget install Python.Python.3.13"
  exit 1
}

$wheels = Get-ChildItem -Path $here -Filter *.whl -ErrorAction SilentlyContinue
if (-not $wheels -and -not ((Test-Path (Join-Path $here "pyproject.toml")) -and (Test-Path (Join-Path $here "..\..\core")))) {
  Write-Output "Run this script from a release wheelhouse folder or from products\$Product in a checkout."; exit 1
}

Write-Output "Installing $cmd into $home_"
Remove-Install -Aside
New-Item -ItemType Directory -Force -Path $bin | Out-Null
$installed = 1
try {
$ErrorActionPreference = "Continue"
& $py[0] @($py | Select-Object -Skip 1) -m venv $home_
$made = $LASTEXITCODE
$ErrorActionPreference = "Stop"
$python = Join-Path $home_ "Scripts\python.exe"
if ($made -ne 0 -or -not (Test-Path $python)) { Write-Output "Python could not create $home_. Repair or reinstall Python (winget install Python.Python.3.13), then run this again."; exit 1 }
$extra = if (Test-Path (Join-Path $here "extras")) { (Get-Content (Join-Path $here "extras") -Raw).Trim() } else { "" }
$quiet = @("-q", "--disable-pip-version-check")
$ErrorActionPreference = "Continue"  # pip's message on stderr must not stop the script before the fallback runs
if ($wheels) {
  Write-Output "  from the wheels next to it (offline); this takes one to three minutes"
  & $python -m pip install @quiet --no-index --find-links $here "$cmd$extra" 2>$null
  if ($LASTEXITCODE -ne 0) {
    if ($extra) { Write-Output "  optional extras ($extra) were not installed; continuing with $cmd" }
    & $python -m pip install @quiet --no-index --find-links $here $cmd  # without them where they have no wheel
  }
} else {
  Write-Output "  from this checkout; this takes one to three minutes"
  & $python -m pip install @quiet (Join-Path $here "..\..\core") "$here$extra" 2>$null
  if ($LASTEXITCODE -ne 0) {
    if ($extra) { Write-Output "  optional extras ($extra) were not installed; continuing with $cmd" }
    & $python -m pip install @quiet (Join-Path $here "..\..\core") $here
  }
}
$installed = $LASTEXITCODE
$ErrorActionPreference = "Stop"
} finally {
  if ($installed -ne 0) {
    Remove-Item -Recurse -Force $home_ -ErrorAction SilentlyContinue
    if (Test-Path "$home_.old") { Move-Item "$home_.old" $home_; Write-Output "The $title installed before is unchanged." }
  }
}
if ($installed -ne 0) { Write-Output "$cmd could not be installed (the reason is above). Run this installer again; if it repeats, send that message to info@acxelinquantum.com."; exit 1 }
if (Test-Path "$home_.old") { Remove-Item -Recurse -Force "$home_.old" }

# OpenSSL 3.5+ for post-quantum TLS: the copy in the release folder goes next to the product, where it is found with no setting.
if (Test-Path (Join-Path $here "openssl\libssl-*-x64.dll")) {
  Copy-Item -Recurse (Join-Path $here "openssl") (Join-Path $home_ "openssl")
}

# The command wrappers. %LOCALAPPDATA% is expanded when they run, so a user name outside the console's code page still works.
$exeDir = Join-Path $home_ "Scripts"
if ($env:LOCALAPPDATA -and $exeDir.StartsWith("$env:LOCALAPPDATA\", "OrdinalIgnoreCase")) { $exeDir = "%LOCALAPPDATA%" + $exeDir.Substring($env:LOCALAPPDATA.Length) }
# cmd reads the wrapper in the console's code page, which may not be the one it was written in: other letters go by the short path
if ($exeDir -match "[^\x00-\x7F]") { $exeDir = (New-Object -ComObject Scripting.FileSystemObject).GetFolder((Join-Path $home_ "Scripts")).ShortPath }
$wrapper = @("@echo off")
if ($env:ACXELIN_OPENSSL) { $wrapper += "if not defined ACXELIN_OPENSSL set `"ACXELIN_OPENSSL=$env:ACXELIN_OPENSSL`"" }
foreach ($c in @($cmd) + $old) {
  if (Test-Path (Join-Path $home_ "Scripts\$c.exe")) {
    Set-Content -Path (Join-Path $bin "$c.cmd") -Value ($wrapper + "`"$exeDir\$c.exe`" %*") -Encoding Oem
    # The launcher itself too, for programs that start a command without a shell (MCP clients): it finds its Python by full path.
    if (-not $env:ACXELIN_OPENSSL) { Copy-Item -Force (Join-Path $home_ "Scripts\$c.exe") (Join-Path $bin "$c.exe") }
    else { Remove-Item -Force (Join-Path $bin "$c.exe") -ErrorAction SilentlyContinue }
  }
}

# Start Menu entries
if ($menuItems.Count) {
  New-Item -ItemType Directory -Force -Path $menu | Out-Null
  foreach ($m in $oldMenuItems) { Remove-Item -Force (Join-Path $menu "$m.lnk") -ErrorAction SilentlyContinue }
  $shell = New-Object -ComObject WScript.Shell
  foreach ($m in $menuItems) {
    $link = $shell.CreateShortcut((Join-Path $menu "$($m[0]).lnk"))
    $link.TargetPath = Join-Path $home_ "Scripts\$cmd.exe"
    $link.Arguments = $m[1]
    $link.WorkingDirectory = $env:USERPROFILE
    $link.Description = $title
    $link.Save()
  }
}
if ($app) {
  $ErrorActionPreference = "Continue"
  & (Join-Path $home_ "Scripts\$cmd.exe") @app 2>$null | Out-Null
  $ErrorActionPreference = "Stop"
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not (($userPath -split ";") -contains $bin)) {
  [Environment]::SetEnvironmentVariable("Path", (@(($userPath -split ";") | Where-Object { $_ }) + $bin) -join ";", "User")
  Write-Output "Added $bin to your PATH; open a new terminal to use $cmd from anywhere."
}
$env:Path = "$env:Path;$bin"
Write-Output ""
& $python -c "import sys; from acxelin_core import openssl; sys.exit(int(openssl.available() is not None))"
if ($LASTEXITCODE -ne 0) {
  Write-Output "Post-quantum TLS needs OpenSSL 3.5 or newer. Install it with this command; $cmd finds it on its next start:  winget install ShiningLight.OpenSSL.Light"
  Write-Output ""
}
& (Join-Path $bin "$cmd.cmd") doctor
Write-Output ""
& (Join-Path $bin "$cmd.cmd") | Select-String -Pattern "Start here" -Context 0,10 | ForEach-Object { $_.Line; $_.Context.PostContext }
