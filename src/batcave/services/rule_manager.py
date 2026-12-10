"""Kural yönetimi: GUI/CLI ile backend arasındaki katman (ürün Phase 3).

* Batcave kurallarının tanımı ``RuleStore``'da da tutulur (oluşturma zamanı, süre sonu).
* nftables "devre dışı kural" kavramını bilmez: orada devre dışı bırakılan kural
  firewall'dan GERÇEKTEN kaldırılır, tanımı Batcave'de saklanır ve etkinleştirilince
  aynı kimlikle geri eklenir. Windows'ta altyapının kendi "Enabled" alanı kullanılır.
* Sistem kurallarına (Batcave'e ait olmayan) hiçbir yazma yapılmaz.
"""

from __future__ import annotations

import copy
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime

from batcave.backends.base import FirewallBackend
from batcave.core.errors import RuleNotFoundError, ValidationError
from batcave.core.validation import new_rule_id
from batcave.i18n import tr
from batcave.models.firewall import FirewallRule, WriteResult
from batcave.services.rule_history import RuleHistory, RuleSnapshot
from batcave.services.rule_store import RuleStore, StoredRule, utc_now

log = logging.getLogger(__name__)

#: ``FirewallRule.extra`` anahtarları (yalnızca görüntüleme; backend'e gönderilmez)
EXTRA_STORED = "batcave_stored"      # devre dışı; yalnızca Batcave'de saklanıyor
EXTRA_MISSING = "batcave_missing"    # Batcave'de etkin ama firewall'da bulunamadı
EXTRA_CREATED = "batcave_created_at"

def current_boot_time() -> float | None:
    """Sistemin açılış zamanı (psutil); okunamazsa None."""
    try:
        import psutil

        return float(psutil.boot_time())
    except Exception:  # noqa: BLE001 - yalnızca geçici kural ayrımı için; None = bilinmiyor
        log.warning("Sistem açılış zamanı okunamadı", exc_info=True)
        return None


def _clean(rule: FirewallRule, rule_id: str) -> FirewallRule:
    out = copy.deepcopy(rule)
    out.id, out.managed = rule_id, True
    out.extra = {}
    return out


def _definition(rule: FirewallRule) -> dict[str, object]:
    data = rule.to_dict()
    data.pop("extra", None)
    data["managed"] = True
    return data


@dataclass(slots=True)
class RestorePlan:
    """Geçmişteki bir duruma dönüş: neyin ekleneceği, silineceği, değişeceği."""

    snapshot: RuleSnapshot
    records: list[StoredRule]
    add: list[FirewallRule] = field(default_factory=list)
    remove: list[FirewallRule] = field(default_factory=list)
    change: list[FirewallRule] = field(default_factory=list)
    #: Önceki açılışa ait geçici kurallar: yeniden başlatmada silinmişlerdi, geri getirilmez.
    skipped: list[FirewallRule] = field(default_factory=list)
    boot_hook: bool = False

    @property
    def empty(self) -> bool:
        return not (self.add or self.remove or self.change)


class RuleManager:
    def __init__(self, backend: FirewallBackend, store: RuleStore | None = None,
                 clock: Callable[[], datetime] = utc_now,
                 boot_time: Callable[[], float | None] = current_boot_time,
                 history: RuleHistory | None = None) -> None:
        self._backend = backend
        self.store = store or RuleStore.in_memory()
        self.history = history or RuleHistory(self.store.db)
        self._clock = clock
        self._boot_time = boot_time

    @contextmanager
    def _tracked(self, operation: str) -> Iterator[None]:
        """Değişiklikten önce kuralların anlık görüntüsünü alır. İşlem başarısız olursa
        görüntü silinir (hiçbir şey değişmedi); başarılıysa yardımcı sürecin aldığı tam
        sistem yedeğinin yolu görüntüye yazılır."""
        snap_id = self.history.record(operation, self.store.all(), now=self._clock())
        self._backend.last_backup = ""
        try:
            yield
        except BaseException:
            self.history.discard(snap_id)
            raise
        if self._backend.last_backup:
            self.history.set_system_backup(snap_id, self._backend.last_backup)

    def _save(self, rule: FirewallRule) -> StoredRule:
        return self.store.save(rule, boot_time=self._boot_time(), now=self._clock())

    @property
    def native_disable(self) -> bool:
        return self._backend.native_disable

    # ---- okuma ------------------------------------------------------------------------
    def list_rules(self, managed_only: bool = False) -> list[FirewallRule]:
        rules = self.merge(self._backend.list_rules())
        return [r for r in rules if r.managed] if managed_only else rules

    def merge(self, system_rules: list[FirewallRule]) -> list[FirewallRule]:
        """Firewall'daki kuralları Batcave kaydıyla birleştirir.

        * Kayıtta olmayan Batcave kuralı (ör. CLI ile eklenmiş) kayda alınır.
        * Yalnızca kayıtta olan devre dışı kural listeye eklenir (``EXTRA_STORED``).
        * Kayıtta etkin görünüp firewall'da olmayan kural işaretlenir (``EXTRA_MISSING``);
          sessizce yok sayılmaz.
        * Geçici kural yeniden başlatmadan sonra firewall'da yoksa bu beklenen durumdur:
          kayıttan da silinir.
        """
        stored = {s.id: s for s in self.store.all()}
        boot = self._boot_time()
        out: list[FirewallRule] = []
        seen: set[str] = set()
        for rule in system_rules:
            if rule.managed and rule.id:
                seen.add(rule.id)
                s = stored.get(rule.id)
                if s is None or (self.native_disable and s.rule.enabled != rule.enabled):
                    # Kayıtta yok ya da Windows arayüzünden açılıp kapatılmış: sistem esastır.
                    adopted = _clean(rule, rule.id)
                    if s is not None:
                        adopted.description = adopted.description or s.rule.description
                    s = self._save(adopted)
                if not rule.description:
                    rule.description = s.rule.description  # nftables açıklama tutmaz
                self._annotate(rule, s)
            out.append(rule)
        for rule_id, s in stored.items():
            if rule_id in seen:
                continue
            rule = copy.deepcopy(s.rule)
            if rule.temporary and boot is not None and \
                    s.boot_time is not None and abs(boot - s.boot_time) > 1:
                self.store.delete(rule_id)
                log.info("Geçici kural yeniden başlatmayla silinmiş: %s (%s)", rule.name, rule_id)
                continue
            if rule.enabled:
                rule.extra[EXTRA_MISSING] = "1"
            else:
                rule.extra[EXTRA_STORED] = "1"
            self._annotate(rule, s)
            out.append(rule)
        return out

    def view(self, rule_id: str) -> FirewallRule | None:
        """Kuralın kayıttaki hali, firewall okunmadan (yazma sonrası listeyi yenilemek için;
        Linux'ta ikinci bir parola istemi açmamak için)."""
        s = self.store.get(rule_id)
        if s is None:
            return None
        rule = copy.deepcopy(s.rule)
        if not rule.enabled and not self.native_disable:
            rule.extra[EXTRA_STORED] = "1"
        self._annotate(rule, s)
        return rule

    @staticmethod
    def _annotate(rule: FirewallRule, s: StoredRule) -> None:
        rule.extra[EXTRA_CREATED] = s.created_at.isoformat(timespec="seconds")

    def _active_in_firewall(self, rule_id: str, s: StoredRule | None) -> bool:
        if self.native_disable or s is None:
            return True
        return s.rule.enabled

    # ---- açılış servisi / görevi ----------------------------------------------------------
    def boot_hook_installed(self) -> bool | None:
        return self._backend.boot_hook_installed()

    def uninstall_boot_hook(self) -> bool:
        removed = self._backend.uninstall_boot_hook()
        log.warning("Açılış servisi/görevi kaldırıldı: %s", removed)
        return removed

    def boot_hook_required(self, rule: FirewallRule) -> bool:
        """Bu kural uygulanırken açılış servisi/görevi kurulmalı mı? (onay metni için)"""
        return self._backend.needs_boot_hook(rule) and \
            self._backend.boot_hook_installed() is not True

    # ---- yazma ------------------------------------------------------------------------
    def add(self, rule: FirewallRule) -> WriteResult:
        with self._tracked(tr("Kural eklendi: {name}", name=rule.name)):
            return self._add(rule)

    def _add(self, rule: FirewallRule) -> WriteResult:
        if not rule.enabled and not self.native_disable:
            # Firewall'a hiç yazılmaz; yetki istemi açılmaz.
            checked = self._backend.check(rule)
            result = WriteResult(new_rule_id())
        else:
            checked = rule
            result = self._backend.add_rule(rule, boot_hook=self.boot_hook_required(rule))
        self._save(_clean(checked, result.id))
        log.info("Kural eklendi: %s (%s)", rule.name, result.id)
        return result

    def update(self, rule_id: str, rule: FirewallRule, operation: str = "") -> WriteResult:
        with self._tracked(operation or tr("Kural güncellendi: {name}", name=rule.name)):
            return self._update(rule_id, rule)

    def _update(self, rule_id: str, rule: FirewallRule) -> WriteResult:
        s = self.store.get(rule_id)
        active = self._active_in_firewall(rule_id, s)
        hook = self.boot_hook_required(rule)
        result = WriteResult(rule_id)
        if self.native_disable or (rule.enabled and active):
            result = self._backend.update_rule(rule_id, rule, boot_hook=hook)
        elif rule.enabled:
            result = self._backend.add_rule(rule, reuse_id=rule_id, boot_hook=hook)
        elif active:
            self._backend.check(rule)
            self._backend.remove_rule(rule_id)
        else:
            self._backend.check(rule)
        self._save(_clean(rule, rule_id))
        log.info("Kural güncellendi: %s", rule_id)
        return result

    def set_enabled(self, rule_id: str, enabled: bool) -> WriteResult:
        s = self.store.get(rule_id)
        if s is None:
            raise RuleNotFoundError(tr("Batcave kuralı bulunamadı: {rule_id}", rule_id=rule_id))
        rule = copy.deepcopy(s.rule)
        rule.enabled = enabled
        verb = tr("etkinleştirildi") if enabled else tr("devre dışı bırakıldı")
        return self.update(rule_id, rule, operation=tr("Kural {verb}: {name}", verb=verb,
                                                       name=rule.name))

    def remove(self, rule_id: str) -> None:
        s = self.store.get(rule_id)
        with self._tracked(tr("Kural silindi: {v0}", v0=s.rule.name if s else rule_id)):
            self._remove(rule_id, s)

    def _remove(self, rule_id: str, s: StoredRule | None) -> None:
        if not self._active_in_firewall(rule_id, s):
            self.store.delete(rule_id)
            log.info("Saklanan devre dışı kural silindi: %s", rule_id)
            return
        try:
            self._backend.remove_rule(rule_id)
        except RuleNotFoundError:
            if s is None:
                raise
            # Firewall'dan zaten silinmiş (dışarıdan); kaydı da kaldır ve bunu bildir.
            log.warning("Kural firewall'da yoktu, yalnızca kayıt silindi: %s", rule_id)
        self.store.delete(rule_id)
        log.info("Kural kaldırıldı: %s", rule_id)

    def apply_batch(self, add: list[FirewallRule], remove: list[str]) -> list[str]:
        """Kalıcı ve etkin kuralları ekler, eski Batcave kurallarını siler (tek işlem).

        Geçici veya devre dışı kural bu yoldan eklenmez (açılış servisi/görevi gerektirebilir).
        """
        for rule in add:
            if rule.temporary or not rule.enabled:
                raise ValidationError(tr("Toplu işlemde yalnızca kalıcı ve etkin kural eklenir."))
        stored = {rid: self.store.get(rid) for rid in remove}
        in_fw = [rid for rid in remove if self._active_in_firewall(rid, stored[rid])]
        with self._tracked(tr("Toplu değişiklik: {v0} ekleme, {v1} silme", v0=len(add),
                              v1=len(remove))):
            ids = self._apply_batch(add, remove, in_fw)
        return ids

    def _apply_batch(self, add: list[FirewallRule], remove: list[str],
                     in_fw: list[str]) -> list[str]:
        ids = self._backend.apply_batch(add, in_fw) if (add or in_fw) else []
        for rule, rid in zip(add, ids, strict=True):
            self._save(_clean(self._backend.check(rule), rid))
        for rid in remove:
            self.store.delete(rid)
        log.info("Toplu kural işlemi: %d eklendi, %d silindi", len(ids), len(remove))
        return ids

    def restore(self, rule_id: str) -> WriteResult:
        """Kayıtta etkin olup firewall'da bulunamayan kuralı aynı kimlikle yeniden ekler."""
        s = self.store.get(rule_id)
        if s is None:
            raise RuleNotFoundError(tr("Batcave kuralı bulunamadı: {rule_id}", rule_id=rule_id))
        if not s.rule.enabled:
            raise ValidationError(tr("Devre dışı kural geri yüklenmez; önce etkinleştirin."))
        with self._tracked(tr("Kural yeniden uygulandı: {name}", name=s.rule.name)):
            result = self._backend.add_rule(copy.deepcopy(s.rule), reuse_id=rule_id,
                                            boot_hook=self.boot_hook_required(s.rule))
        log.info("Kural yeniden uygulandı: %s", rule_id)
        return result

    def remove_all_managed(self) -> object:
        with self._tracked(tr("Tüm Batcave kuralları kaldırıldı")):
            result = self._backend.remove_all_managed()
            self.store.clear()
        log.warning("Tüm Batcave kuralları kaldırıldı: %s", result)
        return result

    # ---- geçmiş / geri yükleme ------------------------------------------------------------
    def plan_restore(self, snapshot_id: int) -> RestorePlan:
        """Bir anlık görüntüye dönüşün etkisini hesaplar (hiçbir şey değiştirmez)."""
        snap = self.history.get(snapshot_id)
        if snap is None:
            raise RuleNotFoundError(tr("Geçmiş kaydı bulunamadı: {snapshot_id}",
                                       snapshot_id=snapshot_id))
        boot = self._boot_time()
        plan = RestorePlan(snap, [])
        for rec in snap.records:
            stale = rec.rule.temporary and boot is not None and rec.boot_time is not None \
                and abs(boot - rec.boot_time) > 1
            if stale:
                plan.skipped.append(rec.rule)
            else:
                plan.records.append(rec)
        current = {s.id: s.rule for s in self.store.all()}
        target = {r.id: r.rule for r in plan.records}
        plan.add = [r for rid, r in target.items() if rid not in current]
        plan.remove = [r for rid, r in current.items() if rid not in target]
        plan.change = [r for rid, r in target.items()
                       if rid in current and _definition(r) != _definition(current[rid])]
        plan.boot_hook = self._backend.boot_hook_installed() is not True and any(
            self._backend.needs_boot_hook(r) for r in self._active_targets(plan))
        return plan

    def _active_targets(self, plan: RestorePlan) -> list[FirewallRule]:
        return [copy.deepcopy(s.rule) for s in plan.records
                if self.native_disable or s.rule.enabled]

    def apply_restore(self, plan: RestorePlan) -> WriteResult:
        """Batcave kurallarını anlık görüntüdeki haline getirir (tek yetkili işlem).

        Önce mevcut durumun görüntüsü alınır; böylece geri yükleme de geri alınabilir."""
        if plan.empty:
            raise ValidationError(tr("Bu kayıt mevcut kurallarla aynı; değişiklik yok."))
        when = plan.snapshot.time.astimezone().strftime("%d.%m.%Y %H:%M")
        with self._tracked(tr("Geçmişten geri yüklendi: {when} öncesi", when=when)):
            result = self._backend.replace_managed(self._active_targets(plan),
                                                   boot_hook=plan.boot_hook)
            self.store.replace_all(plan.records)
        log.warning("Batcave kuralları geçmişten geri yüklendi (#%d): +%d -%d ~%d",
                    plan.snapshot.id, len(plan.add), len(plan.remove), len(plan.change))
        return result
