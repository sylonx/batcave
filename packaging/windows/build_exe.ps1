# Batcave Windows derlemesi (PyInstaller, tek klasör) ve isteğe bağlı kurulum programı.
#   powershell -ExecutionPolicy Bypass -File packaging\windows\build_exe.ps1
# Gereken: Python 3.12+ (python.org), isteğe bağlı Inno Setup 6 (ISCC.exe) kurulum programı için.
$ErrorActionPreference = "Stop"
$Root = Resolve-Path "$PSScriptRoot\..\.."
Set-Location $Root
$Version = (Select-String -Path "src\batcave\__init__.py" -Pattern '__version__ = "(.+)"').Matches[0].Groups[1].Value
$Parts = $Version.Split(".")

New-Item -ItemType Directory -Force -Path build | Out-Null
python -m venv build\venv-pkg
& build\venv-pkg\Scripts\python.exe -m pip install --quiet --upgrade pip
& build\venv-pkg\Scripts\python.exe -m pip install --quiet . "pyinstaller>=6.10" "pillow>=10"

# Simge (.ico) ve sürüm bilgisi
& build\venv-pkg\Scripts\python.exe -c "from PIL import Image; Image.open('src/batcave/gui/resources/branding/batcave-icon.png').save('build/batcave.ico', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"
(Get-Content packaging\windows\version_info.txt.in -Encoding UTF8) `
    -replace "@VERSION@", $Version -replace "@V1@", $Parts[0] -replace "@V2@", $Parts[1] -replace "@V3@", $Parts[2] |
    Set-Content build\version_info.txt -Encoding UTF8

& build\venv-pkg\Scripts\pyinstaller.exe --noconfirm --clean --distpath build\dist --workpath build\pyi packaging\pyinstaller\batcave.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller başarısız" }

# Hızlı kontrol: paketlenmiş CLI çalışıyor mu (yalnızca okuma)
& build\dist\batcave\batcave-cli.exe --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw "batcave-cli.exe çalışmadı" }
# İngilizce çeviri kataloğu pakette mi
$env:BATCAVE_LANG = "en"
$CliHelp = & build\dist\batcave\batcave-cli.exe --help | Out-String
Remove-Item Env:BATCAVE_LANG
if ($CliHelp -notmatch "Batcave backend tool") { throw "İngilizce katalog pakette yok" }

$Iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source
if (-not $Iscc) {
    $Candidate = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    if (Test-Path $Candidate) { $Iscc = $Candidate }
}
if ($Iscc) {
    & $Iscc /DAppVersion=$Version packaging\windows\batcave.iss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup başarısız" }
    Write-Host "Kurulum programı: build\Batcave-Setup-$Version.exe"
} else {
    Write-Warning "Inno Setup bulunamadı; yalnızca build\dist\batcave klasörü üretildi."
    Write-Warning "Yönetici işlemleri için Batcave 'Program Files' altına kurulmalıdır."
}
