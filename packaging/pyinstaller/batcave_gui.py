"""PyInstaller giriş noktası: arayüz (ve --batcave-helper ile yetkili yardımcı süreç)."""

import sys

from batcave.app import main

if __name__ == "__main__":
    sys.exit(main())
