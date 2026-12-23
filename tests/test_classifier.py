"""
FlowCap — Faz B Sıfır Ayarlı Trafik Sınıflandırıcı Testleri (tests/test_classifier.py)
======================================================================================
Sahte saat (`FakeClock`) kullanarak:
1. Oyun / sesli görüşme (küçük çift yönlü UDP) -> `realtime` ("Oyun/Toplantı"),
2. Görüntülü toplantı (çift yönlü simetrik UDP) vs. tek yönlü QUIC video indirme -> `realtime` vs `bulk`,
3. TCP indirmelerinde karşı yöndeki küçük ACK paketlerine rağmen `bulk` ("Yığın") tespiti,
4. Histerezis (kısa sayfa yüklemesinde yanılmama, büyük patlamada anında geçiş) ve 10 sn tutma süresi,
5. 250 ms halka tampon ile suçlu adayı sıralaması (`burst_attribution_candidates`),
6. `PolicyEngine` ile hibrit Otomatik VIP + Manuel kullanıcı önceliğini doğrular.
"""

from __future__ import annotations

import sys
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import MODE_MOBILE_QUOTA, MODE_PING_SHIELD, STATE_AUTO, STATE_MUTE, STATE_VIP  # noqa: E402
from core.classifier import (  # noqa: E402
    CLASS_BULK,
    CLASS_NORMAL,
    CLASS_REALTIME,
    TrafficClassifier,
)
from core.throttler import ActionType, DIR_DOWN, DIR_UP, PolicyEngine  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_realtime_voice_and_game_classification_with_hysteresis_and_hold() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0, realtime_hold_s=6.0)

    def _feed_voice_window() -> None:
        # 2 saniye boyunca 35 PPS indirme + 30 PPS yükleme, 140 B UDP paketleri
        for _ in range(70):
            cls.record("discord.exe", DIR_DOWN, 140, is_udp=True)
        for _ in range(60):
            cls.record("discord.exe", DIR_UP, 130, is_udp=True)
        clock.advance(2.0)
        cls.evaluate_window()

    # 1. pencere: histerezis nedeniyle henüz aday (Normal kalmalı)
    _feed_voice_window()
    assert cls.get_class("discord.exe") == CLASS_NORMAL

    # 2. ardışık pencere: artık Gerçek Zamanlı (Game/Call) onaylanmalı!
    _feed_voice_window()
    assert cls.get_class("discord.exe") == CLASS_REALTIME
    assert cls.snapshot()["discord.exe"]["label"] == "Game/Call"

    # Kısa sessizlik (4 sn < 6 sn hold): etiket titrememeli, korunmalı
    clock.advance(2.0)
    cls.evaluate_window()
    clock.advance(2.0)
    cls.evaluate_window()
    assert cls.get_class("discord.exe") == CLASS_REALTIME

    # Hold süresi (6 sn) tamamen dolduktan sonra Normal'e dönmeli
    clock.advance(3.0)
    cls.evaluate_window()
    assert cls.get_class("discord.exe") == CLASS_NORMAL


def test_video_meeting_vs_quic_video_download() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)

    for _ in range(2):
        # Zoom/Meet: çift yönlü kamera + ses UDP akışı (down 950B x 80, up 750B x 50)
        for _ in range(80):
            cls.record("zoom.exe", DIR_DOWN, 950, is_udp=True)
        for _ in range(50):
            cls.record("zoom.exe", DIR_UP, 750, is_udp=True)

        # Tarayıcıda QUIC (UDP) 4K YouTube indirmesi: aşağı yoğun 1350B, yukarı sadece küçük ACK (65B)
        for _ in range(700):
            cls.record("zen.exe", DIR_DOWN, 1350, is_udp=True)
        for _ in range(140):
            cls.record("zen.exe", DIR_UP, 65, is_udp=True)

        clock.advance(2.0)
        cls.evaluate_window()

    assert cls.get_class("zoom.exe") == CLASS_REALTIME
    assert cls.get_class("zen.exe") == CLASS_BULK


def test_tcp_bulk_download_hysteresis_and_heavy_burst_fast_track() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0, bulk_hold_s=10.0)

    # A) Orta hızlı indirme (~350 KB/s < 600 KB/s): kısa web sayfası yüklemesiyle
    #    karışmaması için 1. pencerede Normal kalır, 2. pencerede Yığın olur.
    for win_idx in range(2):
        # 2 sn'de 500 x 1440 B = ~351 KB/s indirme + 250 x 54 B TCP ACK yükleme
        for _ in range(500):
            cls.record("browser.exe", DIR_DOWN, 1440, is_udp=False)
        for _ in range(250):
            cls.record("browser.exe", DIR_UP, 54, is_udp=False)
        clock.advance(2.0)
        cls.evaluate_window()
        if win_idx == 0:
            assert cls.get_class("browser.exe") == CLASS_NORMAL
        else:
            assert cls.get_class("browser.exe") == CLASS_BULK

    # B) Çok sert indirme patlaması (~2 MB/s >= 600 KB/s): tek pencerede anında Yığın!
    for _ in range(3000):
        cls.record("steam.exe", DIR_DOWN, 1460, is_udp=False)
    clock.advance(2.0)
    cls.evaluate_window()
    assert cls.get_class("steam.exe") == CLASS_BULK

    # 8 sn trafik kesilse bile (< 10 sn bulk_hold_s) Yığın etiketi yapışkan kalmalı
    clock.advance(8.0)
    cls.evaluate_window()
    assert cls.get_class("steam.exe") == CLASS_BULK

    # 10 sn geçtikten sonra Normal'e düşmeli
    clock.advance(3.0)
    cls.evaluate_window()
    assert cls.get_class("steam.exe") == CLASS_NORMAL


def test_ring_buffer_burst_attribution_picks_sharpest_spike() -> None:
    clock = FakeClock(start=200.0)
    cls = TrafficClassifier(clock=clock)

    # 8 x 250 ms dilim boyunca:
    # - steady.exe her 250 ms'de sabit 50 KB harcar (artış deltası ~ 0)
    # - culprit.exe ilk 1.5 sn sessizdir, son 500 ms'de (son 2 dilim) aniden 400 KB/dilim patlama yapar!
    for step in range(8):
        cls.record("steady.exe", DIR_DOWN, 50 * 1024, is_udp=False)
        if step >= 6:
            cls.record("culprit.exe", DIR_DOWN, 400 * 1024, is_udp=False)
        if step < 7:
            clock.advance(0.25)

    candidates = cls.burst_attribution_candidates()
    assert len(candidates) >= 2
    top_exe, recent_bps, prev_bps, delta_bps = candidates[0]
    assert top_exe == "culprit.exe"
    assert prev_bps == 0.0
    assert delta_bps > 1_000_000.0


def test_policy_engine_hybrid_auto_vip_and_manual_override_priority() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)

    # discord.exe -> Gerçek Zamanlı (Otomatik VIP), steam.exe -> Yığın (Bulk)
    for _ in range(2):
        for _ in range(70):
            cls.record("discord.exe", DIR_DOWN, 120, is_udp=True)
            cls.record("discord.exe", DIR_UP, 120, is_udp=True)
        for _ in range(2000):
            cls.record("steam.exe", DIR_DOWN, 1450, is_udp=False)
        clock.advance(2.0)
        cls.evaluate_window()

    assert cls.get_class("discord.exe") == CLASS_REALTIME
    assert cls.get_class("steam.exe") == CLASS_BULK

    # 1. Mobil Kota Koruması modunda:
    #    - discord.exe (Otomatik Gerçek Zamanlı) -> hiçbir kova sınırı olmadan hep PASS!
    #    - steam.exe (Yığın) ve notepad.exe (Normal) -> 10 KB/s kovasına girer!
    policy = PolicyEngine(
        classifier=cls,
        default_state=STATE_AUTO,
        protection_mode=MODE_MOBILE_QUOTA,
        throttle_rate_kbps=10,
        clock=clock,
    )
    for _ in range(50):
        assert policy.decide("discord.exe", DIR_DOWN, 1400).action == ActionType.PASS

    for _ in range(10):
        policy.decide("steam.exe", DIR_DOWN, 1400)
    assert policy.decide("steam.exe", DIR_DOWN, 1400).action in (ActionType.DELAY, ActionType.DROP)

    # 2. Manuel kullanıcı seçimi her zaman Otomatik kararın önündedir!
    #    - Kullanıcı discord.exe'yi manuel MUTE yaparsa Otomatik VIP ezilir -> REJECT/DROP
    #    - Kullanıcı steam.exe'yi manuel VIP yaparsa kısıtlama kalkar -> PASS
    policy.set_rule("discord.exe", STATE_MUTE)
    policy.set_rule("steam.exe", STATE_VIP)
    assert policy.decide("discord.exe", DIR_UP, 200, is_tcp=True).action == ActionType.REJECT
    assert policy.decide("steam.exe", DIR_DOWN, 1400).action == ActionType.PASS

    # 3. Wi-Fi Ping Kalkanı modunda AIMD paylaşılan Yığın kovası testi
    policy.set_rule("steam.exe", STATE_AUTO)
    policy.set_protection_mode(MODE_PING_SHIELD)
    # Hat sakinken (bulk_limit_bps = None) Yığın uygulama tam hız PASS geçer
    for _ in range(30):
        assert policy.decide("steam.exe", DIR_DOWN, 1400).action == ActionType.PASS

    # Tıkanıklık anında AIMD 20 KB/s limit koyduğunda Yığın frenlenir, Normal etkilenmez!
    policy.set_bulk_limit_bps(20 * 1024)
    for _ in range(25):
        policy.decide("steam.exe", DIR_DOWN, 1400)
    assert policy.decide("steam.exe", DIR_DOWN, 1400).action in (ActionType.DELAY, ActionType.DROP)
    assert policy.decide("normal_app.exe", DIR_DOWN, 1400).action == ActionType.PASS


def test_bulk_schmitt_trigger_prevents_ping_pong_when_braked_to_100kbps() -> None:
    """
    PingShield bir Yığın indirmesini (`svchost:dosvc`) 100 KB/s tabanına frenlediğinde:
    1. Hız 200 KB/s giriş eşiğinin altına (90 KB/s) düşse bile Schmitt-trigger
       kalış eşiği (>= 60 KB/s) sayesinde uygulama `CLASS_BULK` etiketinde kalır
       ve 15 sn'de bir `Normal` <-> `Bulk` ping-pong döngüsüne girmez!
    2. İndirme tamamen bittiğinde (< 60 KB/s) tutma süresi sonunda temizce
       `CLASS_NORMAL` etiketine döner.
    """
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0, bulk_hold_s=6.0)

    # 1. Giriş: svchost:dosvc 400 KB/s indirme başlatır -> 2 pencerede CLASS_BULK
    for _ in range(2):
        for _ in range(600):  # 600 * 1400 B / 2s ≈ 410 KB/s
            cls.record("svchost:dosvc", DIR_DOWN, 1400, is_udp=False)
        clock.advance(2.0)
        cls.evaluate_window()
    assert cls.get_class("svchost:dosvc") == CLASS_BULK

    # 2. PingShield 100 KB/s'ye frenledi -> 20 sn boyunca 90 KB/s akıyor
    #    Eski kodda 6 sn sonra CLASS_NORMAL'a düşüp frenden kaçıyordu; artık KALMALI!
    for _ in range(10):
        for _ in range(135):  # 135 * 1400 B / 2s ≈ 92 KB/s (>= 60 KB/s kalış eşiği)
            cls.record("svchost:dosvc", DIR_DOWN, 1400, is_udp=False)
        clock.advance(2.0)
        cls.evaluate_window()
        assert cls.get_class("svchost:dosvc") == CLASS_BULK

    # 3. İndirme bitti (0 KB/s) -> hold_s (6s) dolunca CLASS_NORMAL'a döner
    for _ in range(4):
        clock.advance(2.0)
        cls.evaluate_window()
    assert cls.get_class("svchost:dosvc") == CLASS_NORMAL
