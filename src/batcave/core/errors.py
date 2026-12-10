"""Uygulama genelindeki hata siniflari.

Hatalar sessizce yutulmaz; her katman anlamli bir alt sinif firlatir.
"""


class BatcaveError(Exception):
    """Tüm Batcave hatalarinin temel sinifi."""


class UnsupportedPlatformError(BatcaveError):
    """Calisilan işletim sistemi desteklenmiyor."""


class FeatureNotSupportedError(BatcaveError):
    """Özellik bu platformda/backend'de gercekten desteklenmiyor."""


class FeatureNotImplementedError(BatcaveError):
    """Özellik planlandi ama henüz ilgili asamada yazilmadi."""


class PrivilegeError(BatcaveError):
    """Yetki yükseltme reddedildi, başarısız oldu veya izin verilmeyen işlem istendi."""


class ValidationError(BatcaveError):
    """Kullanıcı veya istek verisi geçersiz."""


class RuleNotFoundError(ValidationError):
    """İstenen Batcave kuralı firewall'da bulunamadı (dışarıdan silinmiş olabilir)."""
