# -*- mode: python ; coding: utf-8 -*-
# Batcave PyInstaller tanımı (Windows ve Linux için ortak).
#   pyinstaller --noconfirm --clean packaging/pyinstaller/batcave.spec
# Çıktı: dist/batcave/ (tek klasör). Tek dosya (onefile) KULLANILMAZ: yetkili yardımcı süreç
# aynı exe ile çalışır ve onefile, kodu kullanıcının yazabildiği geçici klasöre açar.
import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve().parents[1]
IS_WIN = sys.platform == "win32"
ICON = str(ROOT / "build" / "batcave.ico") if IS_WIN else None
VERSION_FILE = str(ROOT / "build" / "version_info.txt") if IS_WIN else None

hidden = [m for m in collect_submodules("batcave") if not m.endswith(".gallery")]
if IS_WIN:
    hidden += ["win32com.client", "pythoncom", "pywintypes"]
datas = collect_data_files("batcave")
# Kullanılmayan büyük Qt modülleri pakete girmesin.
excludes = ["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets",
            "PySide6.Qt3DCore", "PySide6.QtQuick3D", "PySide6.QtMultimedia",
            "PySide6.QtPdf", "PySide6.QtCharts", "PySide6.QtDataVisualization",
            "pyqtgraph.opengl", "OpenGL", "scapy", "pytest", "matplotlib", "IPython"]


# Yalnızca derleme sırasında kullanılan kütüphane klasörü (ör. CI'da PySide6'yı içe aktarmak için);
# buradaki dosyalar pakete KONMAZ, hedef sistemde paket bağımlılıkları sağlar.
BUILD_ONLY_LIBDIR = os.environ.get("BATCAVE_BUILD_ONLY_LIBDIR", "")


UNUSED_QT = ("Qt6Quick", "Qt6Qml", "Qt6Pdf", "Qt6VirtualKeyboard", "qtvirtualkeyboard",
             "qpdf", "Qt6EglFs", "qeglfs", "qlinuxfb", "qvnc", "qminimalegl")


def analysis(script):
    a = Analysis([str(Path(SPECPATH) / script)], pathex=[str(ROOT / "src")],
                 datas=datas, hiddenimports=hidden, excludes=excludes, noarchive=False)
    if BUILD_ONLY_LIBDIR:
        a.binaries = [b for b in a.binaries if not b[1].startswith(BUILD_ONLY_LIBDIR)]
    # Qt eklentilerinin sürüklediği, Batcave'in kullanmadığı QML/PDF/sanal klavye parçaları.
    a.binaries = [b for b in a.binaries if not any(x in b[0] for x in UNUSED_QT)]
    return a


gui = analysis("batcave_gui.py")
cli = analysis("batcave_cli.py")

gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True,
              name="Batcave" if IS_WIN else "batcave", console=not IS_WIN,
              icon=ICON, version=VERSION_FILE, uac_admin=False, upx=False)
cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True,
              name="batcave-cli", console=True, icon=ICON, version=VERSION_FILE,
              uac_admin=False, upx=False)

COLLECT(gui_exe, gui.binaries, gui.datas, cli_exe, cli.binaries, cli.datas,
        name="batcave", upx=False)
