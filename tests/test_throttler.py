"""
FlowCap — TokenBucket, PolicyEngine, Sayaçlar ve Kota Testleri (tests/test_throttler.py)
========================================================================================
Sahte saat (`FakeClock`) kullanarak zaman bağımlı tüm hız sınırlama ve kota
senaryolarını deterministik ve milisaniyeler içinde doğrular.
"""

from __future__ import annotations

import sys
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import MODE_MOBILE_QUOTA, STATE_AUTO, STATE_MUTE, STATE_THROTTLE, STATE_VIP  # noqa: E402
from core.throttler import (  # noqa: E402
    ActionType,
    DIR_DOWN,
    DIR_UP,
    PolicyEngine,
    QuotaTracker,
    SessionCounters,
    TokenBucket,
)


class FakeClock:
    """Testler için elle ilerletilebilen sahte monotonic saat."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_token_bucket_rate_accuracy_over_10_seconds() -> None:
    clock = FakeClock()
    # 10 KB/s = 10240 B/s
    bucket = TokenBucket(rate_bytes_per_s=10 * 1024, clock=clock)

    passed_bytes = 0
    pkt_size = 1024  # 1 KB paketler

    # 10 saniye boyunca her 20 ms'de bir 1 KB paket göndermeyi dene (50 KB/s giriş)
    for _ in range(500):
        wait = bucket.consume(pkt_size, max_wait_s=0.5)
        if wait is not None:
            passed_bytes += pkt_size
        clock.advance(0.02)

    # Başlangıçtaki 1 s burst (~10 KB) + 10 s * 10 KB/s = ~110 KB civarında olmalı
    assert 95 * 1024 <= passed_bytes <= 125 * 1024


def test_token_bucket_tcp_control_never_delays() -> None:
    clock = FakeClock()
    bucket = TokenBucket(rate_bytes_per_s=5 * 1024, capacity=5 * 1024, clock=clock)
    # Kovayı tamamen boşalt
    assert bucket.consume(5 * 1024) == 0.0
    # Şimdi normal 1000 B paket gecikmeli olmalı
    wait = bucket.consume(1000, max_wait_s=2.0)
    assert wait is not None and wait > 0.0

    # PolicyEngine üzerinden payload'suz TCP kontrol paketi hemen PASS olmalı
    policy = PolicyEngine(throttle_rate_kbps=5, clock=clock)
    # İlk büyük paketlerle kovayı boşalt
    for _ in range(6):
        policy.decide("app.exe", DIR_DOWN, 1400)
    ctrl_dec = policy.decide("app.exe", DIR_DOWN, 52, is_tcp_control=True)
    assert ctrl_dec.action == ActionType.PASS


def test_policy_per_direction_buckets_are_independent() -> None:
    """Kullanıcı kararı #3: indirme ve yükleme kovaları birbirinden bağımsızdır."""
    clock = FakeClock()
    policy = PolicyEngine(throttle_rate_kbps=10, clock=clock)

    # İndirme kovasını tamamen tüket (10 KB kapasite -> 15 KB dene)
    for _ in range(10):
        policy.decide("curl.exe", DIR_DOWN, 1024)
    down_dec = policy.decide("curl.exe", DIR_DOWN, 1024)
    assert down_dec.action == ActionType.DELAY

    # Yükleme kovası hâlâ dolu olduğu için hemen PASS olmalı
    up_dec = policy.decide("curl.exe", DIR_UP, 1024)
    assert up_dec.action == ActionType.PASS


def test_policy_priority_and_only_target_mode() -> None:
    clock = FakeClock()
    policy = PolicyEngine(throttle_rate_kbps=10, clock=clock)

    # Varsayılan: throttle
    assert policy.effective_state("app.exe") == STATE_THROTTLE
    # Kalıcı kural: mute
    policy.set_rule("app.exe", STATE_MUTE)
    assert policy.effective_state("app.exe") == STATE_MUTE
    assert policy.decide("app.exe", DIR_DOWN, 500).action == ActionType.DROP
    # Timer üst katmanı: vip (önceki mute kuralını ezmeden)
    policy.set_timer_override("app.exe", STATE_VIP)
    assert policy.effective_state("app.exe") == STATE_VIP
    assert policy.decide("app.exe", DIR_DOWN, 500).action == ActionType.PASS
    # Timer bitince önceki duruma (mute) geri dönmeli
    policy.clear_timer_override("app.exe")
    assert policy.effective_state("app.exe") == STATE_MUTE

    # only_target_exe testi
    scoped = PolicyEngine(throttle_rate_kbps=10, only_target_exe="curl.exe", clock=clock)
    scoped.set_rule("curl.exe", STATE_MUTE)
    assert scoped.effective_state("curl.exe") == STATE_MUTE
    assert scoped.effective_state("chrome.exe") == STATE_VIP


def test_mute_warning_threshold() -> None:
    policy = PolicyEngine(mute_warning_threshold=8)
    for i in range(8):
        policy.set_rule(f"app{i}.exe", STATE_MUTE)
    assert policy.muted_count() == 8
    assert policy.is_mute_warning_active() is False

    # 9. susturulan uygulama uyarıyı tetiklemeli
    policy.set_rule("app8.exe", STATE_MUTE)
    assert policy.muted_count() == 9
    assert policy.is_mute_warning_active() is True


def test_session_counters_rates_and_external_bytes() -> None:
    clock = FakeClock()
    counters = SessionCounters(clock=clock)

    counters.record_allowed("curl.exe", DIR_DOWN, 20_000)
    counters.record_allowed("curl.exe", DIR_UP, 5_000)
    counters.record_blocked("curl.exe", 10_000)
    counters.add_external_allowed_bytes(50_000)

    totals = counters.totals()
    assert totals["allowed_bytes"] == 75_000
    assert totals["blocked_bytes"] == 10_000

    # İlk örnekleme tabanı kurar; 2 saniye ilerletip 20 KB daha ekleyelim
    clock.advance(1.0)
    counters.sample_rates()
    counters.record_allowed("curl.exe", DIR_DOWN, 20_480)
    clock.advance(2.0)
    rates = counters.sample_rates()
    assert abs(rates["curl.exe"]["down_bps"] - 10_240.0) < 1.0


def test_quota_tracker_fires_once_per_threshold() -> None:
    qt = QuotaTracker(enabled=True, limit_mb=100, warn_percents=[80, 100])
    mb = 1024 * 1024

    assert qt.check(50 * mb) == []
    assert qt.check(80 * mb) == [80]
    # Aynı eşik tekrar tetiklenmemeli
    assert qt.check(85 * mb) == []
    assert qt.check(100 * mb) == [100]
    assert qt.check(120 * mb) == []

    st = qt.status(120 * mb)
    assert st["exceeded"] is True
    assert st["percent"] == 100.0


def test_mobile_strict_mute_and_session_counter_reset() -> None:
    """Strict Mobile Cap non-VIP Auto uygulamaları susturmalı; VIP açık kalmalı."""
    clock = FakeClock()
    policy = PolicyEngine(
        default_state=STATE_AUTO,
        protection_mode=MODE_MOBILE_QUOTA,
        clock=clock,
    )
    policy.set_rule("spotify.exe", STATE_VIP)

    # Normal Mobile Cap: Auto uygulama Auto·10K ile kısıtlanır
    assert policy.effective_action_label("onedrive.exe") == "Auto·10K"
    policy.set_mobile_strict_mute(True)
    assert policy.effective_action_label("onedrive.exe") == "Auto·Mute"
    assert policy.decide("onedrive.exe", DIR_UP, 500, is_tcp=True).action == ActionType.REJECT
    assert policy.decide("onedrive.exe", DIR_DOWN, 500, is_tcp=True).action == ActionType.DROP
    # VIP uygulama strict modda bile kesilmez
    assert policy.decide("spotify.exe", DIR_DOWN, 1400, is_tcp=True).action == ActionType.PASS

    # SessionCounters.reset() + record_delayed()
    counters = SessionCounters(clock=clock)
    counters.record_allowed("zen.exe", DIR_DOWN, 5000)
    counters.record_blocked("onedrive.exe", 1200)
    counters.record_delayed("steam.exe", 3400)
    tot = counters.totals()
    assert tot["allowed_bytes"] == 5000
    assert tot["blocked_bytes"] == 1200
    assert tot["delayed_bytes"] == 3400

    counters.reset()
    tot2 = counters.totals()
    assert tot2 == {"allowed_bytes": 0, "blocked_bytes": 0, "delayed_bytes": 0}


def test_policy_lock_free_fast_path_and_invalidation() -> None:
    """Sıcak yol önbelleği VIP/sakin Wi-Fi için hızlı PASS dönmeli ve kısıtta anında geçersizleşmeli."""
    from config import MODE_PING_SHIELD

    clock = FakeClock()
    policy = PolicyEngine(default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)

    # 1. Sakin Wi-Fi'da fast_calm_open=True -> kilit almadan PASS
    assert policy._fast_cache[2] is True
    assert policy.decide("zen.exe", DIR_DOWN, 1400, normalized=True).action == ActionType.PASS

    # 2. Alan adı force_throttle=True fast path'i baypas edip kovaya girmeli
    policy.decide("zen.exe", DIR_DOWN, 15_000, force_throttle=True, normalized=True)
    d_thr = policy.decide("zen.exe", DIR_DOWN, 15_000, force_throttle=True, normalized=True)
    assert d_thr.action in (ActionType.DELAY, ActionType.DROP)

    # 3. Manuel Mute eklendiğinde fast_restricted'a girmeli ve anında REJECT dönmeli
    policy.set_rule("telemetry.exe", STATE_MUTE)
    assert "telemetry.exe" in policy._fast_cache[1]
    assert policy.decide("telemetry.exe", DIR_UP, 500, is_tcp=True, normalized=True).action == ActionType.REJECT

    # 4. Upload brake aktifleşince fast_calm_open kapanmalı
    policy.set_upload_brake("backup.exe", 32 * 1024.0)
    assert policy._fast_cache[2] is False
    policy.clear_upload_brake("backup.exe")
    assert policy._fast_cache[2] is True

