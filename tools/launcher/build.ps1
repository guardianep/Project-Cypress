# Builds "CTF Agent.exe" in the repo root with the C# compiler that ships with Windows (no downloads).
# Run from anywhere:  powershell -File tools\launcher\build.ps1
$repo = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$csc = Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework64\v4*\csc.exe" | Select-Object -First 1 -ExpandProperty FullName
if (-not $csc) { throw "csc.exe not found. Install the .NET Framework developer pack or use run_gui.bat." }
$out = Join-Path $repo "CTF Agent.exe"
& $csc /nologo /target:winexe /out:$out /reference:System.Windows.Forms.dll (Join-Path $PSScriptRoot "CtfAgentLauncher.cs")
if ($LASTEXITCODE -ne 0) { throw "build failed" }
Write-Host "built $out"
