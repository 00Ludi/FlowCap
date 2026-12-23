"""
FlowCap — Alan Adı Kategori, Rol ve Güvenlik Rehberi (core/domain_info.py)
==========================================================================
Tek Sorumluluk Prensibi (SRP) gereği `Rules -> Discovered Domains` tablosunda
görünen `microsoft.com`, `googleapis.com`, `googlevideo.com` gibi alan adlarını
son kullanıcının tek bakışta anlayabileceği kategori, kısa açıklama ve
engelleme güvenliği ipuçlarına çevirir.

Tasarım ilkeleri:
- Önce gözlenen tam alt alan adlarını (`hosts`, ör. `officecdn.microsoft.com`,
  `mobile.events.data.microsoft.com`, `oauth2.googleapis.com`) inceler; böylece
  aynı kök alan adının (`microsoft.com` / `googleapis.com`) telemetri mi,
  güncelleme mi yoksa giriş servisi mi olduğu doğru ayırt edilir.
- Sıfır ağ çağrısı, saf bellek-içi O(1)/O(k) eşleme.
- Kullanıcıya gösterilen metinler İngilizce, kod içi açıklamalar Türkçedir.
"""

from __future__ import annotations

# Alt alan adı anahtar sözcükleri (en spesifik -> en genel sırayla kontrol edilir)
_SUBDOMAIN_RULES: tuple[tuple[tuple[str, ...], str, str, str, str], ...] = (
    (
        (
            "events.data.microsoft.com",
            "vortex.data.microsoft.com",
            "telemetry.",
            "watson.telemetry.",
            "diag.",
            "metrics.",
            "analytics.",
            "crashlytics.",
            "app-measurement.com",
            "sentry.io",
            "exp-tas.com",
            "mobile.events.",
        ),
        "Telemetry",
        "amber",
        "Diagnostics, usage telemetry & crash reports",
        "Usually safe to limit or block.",
    ),
    (
        (
            "officecdn.microsoft.com",
            "windowsupdate.com",
            "update.microsoft.com",
            "delivery.mp.microsoft.com",
            "dl.delivery.mp.microsoft.com",
            "edgedl.me.gvt1.com",
            "download.windowsupdate.com",
            "update.googleapis.com",
        ),
        "Updates",
        "amber",
        "Background software & OS update CDN",
        "Safe to limit on mobile data; prefer 'This App' scope.",
    ),
    (
        (
            "login.microsoftonline.com",
            "login.live.com",
            "oauth2.googleapis.com",
            "accounts.google.com",
            "auth.",
            "sso.",
            "identity.",
        ),
        "Auth / Login",
        "emerald",
        "Account sign-in & OAuth authentication",
        "Avoid blocking — required for logging into apps & websites.",
    ),
    (
        (
            "safebrowsing.googleapis.com",
            "ocsp.",
            "crl.",
            "ctldl.windowsupdate.com",
        ),
        "Security",
        "emerald",
        "Browser safe-browsing & certificate checks",
        "Avoid blocking — protects against phishing and verifies HTTPS.",
    ),
    (
        (
            "googlesyndication.com",
            "googleadservices.com",
            "doubleclick.net",
            "adservice.",
            "ads.",
            "adnxs.com",
            "taboola.com",
            "outbrain.com",
        ),
        "Ads / Track",
        "rose",
        "Advertising & cross-site tracking servers",
        "Safe to block.",
    ),
)

# Kök alan adı (eTLD+1) sözlüğü: (category, tone, summary, advice)
_ROOT_DOMAIN_MAP: dict[str, tuple[str, str, str, str]] = {
    "microsoft.com": (
        "Cloud / OS",
        "sky",
        "Microsoft cloud services, Office & Windows endpoints",
        "Broad domain — prefer 'This App' scope instead of blocking for All Apps.",
    ),
    "microsoftonline.com": (
        "Auth / Login",
        "emerald",
        "Microsoft account & Office 365 authentication",
        "Avoid blocking — required for Microsoft sign-in.",
    ),
    "live.com": (
        "Cloud Sync",
        "sky",
        "Microsoft account, Outlook & OneDrive services",
        "Prefer 'This App' scope if limiting OneDrive sync.",
    ),
    "office.com": (
        "Office / Cloud",
        "sky",
        "Microsoft 365 / Office online configuration & services",
        "Safe to limit for Office Updater on mobile data.",
    ),
    "office.net": (
        "Office / CDN",
        "sky",
        "Microsoft Office CDN & web assets",
        "Safe to limit on mobile data.",
    ),
    "googleapis.com": (
        "Cloud / API",
        "sky",
        "Google Cloud, AI & developer backend APIs",
        "Used by browsers, IDE & AI tools — blocking for All Apps may break apps.",
    ),
    "googleusercontent.com": (
        "CDN / Assets",
        "muted",
        "Google user media, avatars & downloaded assets",
        "Shared content CDN — prefer 'This App' scope before limiting.",
    ),
    "gstatic.com": (
        "CDN / Assets",
        "muted",
        "Google static scripts, fonts & web assets",
        "Avoid blocking globally — breaks Google & YouTube pages.",
    ),
    "google.com": (
        "Web / Search",
        "sky",
        "Google Search, workspace & core web services",
        "Avoid blocking globally unless intentional.",
    ),
    "googlevideo.com": (
        "Video / Media",
        "sky",
        "YouTube video & audio streaming CDN",
        "Limit only if you want to cap YouTube video bandwidth.",
    ),
    "youtube.com": (
        "Video / Media",
        "sky",
        "YouTube web interface & playback API",
        "Limit only if you want to restrict YouTube.",
    ),
    "ytimg.com": (
        "CDN / Assets",
        "muted",
        "YouTube thumbnails & static images",
        "Low bandwidth image CDN.",
    ),
    "github.com": (
        "Dev / Code",
        "sky",
        "GitHub code hosting, Git & developer APIs",
        "Avoid blocking while coding.",
    ),
    "githubusercontent.com": (
        "Dev / CDN",
        "sky",
        "GitHub raw files, releases & extension assets",
        "Used by package managers and IDEs.",
    ),
    "vscode-cdn.net": (
        "Dev / Updates",
        "amber",
        "VS Code / IDE extension & update CDN",
        "Safe to limit on mobile data when not installing extensions.",
    ),
    "spotify.com": (
        "Audio / Media",
        "sky",
        "Spotify music streaming & API",
        "Limit only if you want to cap Spotify.",
    ),
    "scdn.co": (
        "Audio / CDN",
        "sky",
        "Spotify audio tracks & cover art CDN",
        "Limit only if you want to cap Spotify audio.",
    ),
    "twitch.tv": (
        "Video / Media",
        "sky",
        "Twitch live video platform",
        "Limit only if you want to cap livestreams.",
    ),
    "ttvnw.net": (
        "Video / Media",
        "sky",
        "Twitch video stream delivery servers",
        "High bandwidth live video CDN.",
    ),
    "discord.com": (
        "Voice / Chat",
        "emerald",
        "Discord chat, voice & web API",
        "Avoid blocking during voice calls.",
    ),
    "discordapp.com": (
        "Voice / CDN",
        "emerald",
        "Discord media attachments & voice assets",
        "Avoid blocking during calls.",
    ),
    "riotgames.com": (
        "Gaming",
        "emerald",
        "Riot Games / Valorant services & patcher",
        "Avoid blocking while playing Valorant.",
    ),
    "epicgames.com": (
        "Gaming",
        "sky",
        "Epic Games Store, launcher & Fortnite services",
        "Safe to limit for Epic Games Launcher when not downloading games.",
    ),
    "steampowered.com": (
        "Gaming",
        "sky",
        "Steam store, friends & client API",
        "Safe to limit on mobile data when not gaming.",
    ),
    "steamcontent.com": (
        "Game CDN",
        "amber",
        "Steam game downloads & patch servers",
        "High bandwidth download CDN — safe to limit on mobile data.",
    ),
    "xboxlive.com": (
        "Gaming / OS",
        "amber",
        "Windows Xbox Game Bar & gaming telemetry",
        "Safe to limit or block if you don't use Xbox apps.",
    ),
    "xboxservices.com": (
        "Gaming / OS",
        "amber",
        "Windows Xbox background services",
        "Safe to limit or block if you don't use Xbox apps.",
    ),
    "skype.com": (
        "Comms / OS",
        "amber",
        "Microsoft Skype / Teams background endpoints",
        "Safe to block if you don't use Skype.",
    ),
    "onedrive.com": (
        "Cloud Sync",
        "amber",
        "Microsoft OneDrive background file sync",
        "Safe to limit or block on mobile data.",
    ),
    "sharepoint.com": (
        "Cloud Sync",
        "amber",
        "OneDrive / SharePoint cloud storage sync",
        "Safe to limit on mobile data.",
    ),
    "dropbox.com": (
        "Cloud Sync",
        "amber",
        "Dropbox cloud file sync",
        "Safe to limit on mobile data.",
    ),
    "nvidia.com": (
        "Driver / App",
        "amber",
        "NVIDIA driver updates, overlay & telemetry",
        "Safe to limit on mobile data.",
    ),
    "cloudflare.com": (
        "CDN / Edge",
        "muted",
        "Cloudflare edge network used by many websites",
        "Shared CDN — avoid blocking for All Apps.",
    ),
    "amazonaws.com": (
        "Cloud / CDN",
        "muted",
        "Amazon AWS cloud hosting used by many apps",
        "Shared cloud infrastructure — prefer 'This App' scope.",
    ),
    "akamaized.net": (
        "CDN / Edge",
        "muted",
        "Akamai content delivery network",
        "Shared media & download CDN — prefer 'This App' scope.",
    ),
    "fastly.net": (
        "CDN / Edge",
        "muted",
        "Fastly content delivery network",
        "Shared web & asset CDN — prefer 'This App' scope.",
    ),
}


def describe_domain(
    domain: str,
    hosts: list[str] | tuple[str, ...] | None = None,
) -> dict[str, str]:
    """
    Verilen alan adı (ve varsa alt alan adları) için insan-dostu kategori,
    kısa rol özeti ve engelleme güvenliği rehberi döndürür.

    Dönüş:
        `{"category": str, "tone": str, "summary": str, "advice": str}`
    """
    dom = (domain or "").strip().lower().rstrip(".")
    all_hosts = [h.strip().lower().rstrip(".") for h in (hosts or ()) if h and h.strip()]
    if dom and dom not in all_hosts:
        all_hosts.append(dom)

    # 1. Spesifik alt alan adı eşleşmesi (telemetri / güncelleme / giriş / reklam)
    #    Çoklu alt alan adı içeren geniş kök domainlerde (`microsoft.com`, `googleapis.com` vb.)
    #    yalnızca tek host varsa veya TÜM gözlenen hostlar aynı spesifik sınıfa giriyorsa
    #    alt alan adı sınıfını kullan — böylece karma `microsoft.com` grubu "Safe to block" olmaz!
    is_broad_root = dom in _ROOT_DOMAIN_MAP and len(all_hosts) > 1
    matched_sub_results: list[tuple[str, str, str, str]] = []
    sub_candidates = [h for h in all_hosts if h != dom] if is_broad_root else all_hosts
    for host in sub_candidates:
        hit_sub: tuple[str, str, str, str] | None = None
        for patterns, category, tone, summary, advice in _SUBDOMAIN_RULES:
            for pat in patterns:
                if pat.endswith("."):
                    if host.startswith(pat) or ("." + pat) in host:
                        hit_sub = (category, tone, summary, advice)
                        break
                elif host == pat or host.endswith("." + pat):
                    hit_sub = (category, tone, summary, advice)
                    break
            if hit_sub is not None:
                break
        if hit_sub is not None:
            matched_sub_results.append(hit_sub)

    if matched_sub_results:
        if not is_broad_root or len(matched_sub_results) == len(sub_candidates):
            cat, tone, summ, adv = matched_sub_results[0]
            return {"category": cat, "tone": tone, "summary": summ, "advice": adv}

    # 2. Bilinen kök alan adı eşleşmesi
    for cand in all_hosts:
        if cand in _ROOT_DOMAIN_MAP:
            cat, tone, summ, adv = _ROOT_DOMAIN_MAP[cand]
            return {"category": cat, "tone": tone, "summary": summ, "advice": adv}
        # Üst kökleri de dene (örn. sub.googlevideo.com -> googlevideo.com)
        parts = cand.split(".")
        if len(parts) >= 2:
            tail2 = ".".join(parts[-2:])
            if tail2 in _ROOT_DOMAIN_MAP:
                cat, tone, summ, adv = _ROOT_DOMAIN_MAP[tail2]
                return {"category": cat, "tone": tone, "summary": summ, "advice": adv}

    # 3. Genel anahtar kelime sezgisi (etiket sınırı korumalı: `blog.`/`soundtrack` yanlış eşleşmez)
    labels: set[str] = set()
    for h in all_hosts:
        for lbl in h.split("."):
            if lbl:
                labels.add(lbl)
    if labels & {"telemetry", "metrics", "analytics", "tracker", "tracking", "beacon", "log", "logs"}:
        return {
            "category": "Telemetry",
            "tone": "amber",
            "summary": "Background diagnostics or analytics endpoint",
            "advice": "Usually safe to limit or block.",
        }
    if any(k in joined for k in ("update", "patch", "download", "release", "installer")):
        return {
            "category": "Updates",
            "tone": "amber",
            "summary": "Software download or update server",
            "advice": "Safe to limit on mobile data.",
        }
    if any(k in joined for k in ("cdn", "static", "assets", "media", "img", "edge")):
        return {
            "category": "CDN / Assets",
            "tone": "muted",
            "summary": "Content delivery & static asset server",
            "advice": "Prefer 'This App' scope before limiting.",
        }
    if any(k in joined for k in ("api.", "-api.", "cloud", "graphql", "gateway")):
        return {
            "category": "App API",
            "tone": "sky",
            "summary": "Application backend API endpoint",
            "advice": "Blocking may break features in the app using it.",
        }

    return {
        "category": "Web Service",
        "tone": "muted",
        "summary": "Remote server contacted by this app",
        "advice": "Hover or inspect hosts before blocking; prefer 'This App' scope.",
    }


# ---------------------------------------------------------------------------
# SNI-Only Otomatik Telemetri Kalkanı (Yalnızca Doğrulanmış Telemetri/İzleme)
# ---------------------------------------------------------------------------
# DİKKAT: Buraya ASLA `microsoft.com`, `googleapis.com`, `google.com` gibi genel
# kök alan adları eklenmez! Yalnızca kesin telemetri/reklam alt alan adları
# yer alır ve engelleme IP kara listesine değil, YALNIZCA TLS ClientHello SNI
# paketine uygulanır (paylaşımlı CDN IP'lerinde sıfır yan etki!).
AUTO_TELEMETRY_SUFFIXES: tuple[str, ...] = (
    # Microsoft / Windows / Office / Edge / VS Code telemetri uç noktaları
    "events.data.microsoft.com",
    "vortex.data.microsoft.com",
    "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com",
    "aria.microsoft.com",
    "diagnostics.office.com",
    "nexusrules.officeapps.live.com",
    "dc.services.visualstudio.com",
    "exp-tas.com",
    # NVIDIA sürücü & GeForce Experience telemetri
    "events.gfe.nvidia.com",
    "telemetry.gfe.nvidia.com",
    "telemetry.nvidia.com",
    # Uygulama içi izleme / analitik / reklam sunucuları
    # NOT: Yalnızca veri toplama (ingest/API) uç noktaları eklenir — geliştiricilerin
    # tarayıcıdan girdiği web panelleri (`sentry.io`, `mixpanel.com`, `amplitude.com`,
    # `segment.io` ana sayfaları) ASLA engellenmez!
    "app-measurement.com",
    "google-analytics.com",
    "analytics.google.com",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "ingest.sentry.io",
    "browser-intake-datadoghq.com",
    "taboola.com",
    "outbrain.com",
    "scorecardresearch.com",
    "api.segment.io",
    "api.mixpanel.com",
    "api-js.mixpanel.com",
    "api2.amplitude.com",
    "api.amplitude.com",
)

# Güvenlik koruyucusu: giriş/kimlik/sertifika uç noktaları asla eşleşmez
_TELEMETRY_SAFE_KEYWORDS: tuple[str, ...] = (
    "login.",
    "oauth",
    "accounts.",
    "safebrowsing.",
    "ocsp.",
    "crl.",
)


def is_auto_telemetry_domain(hostname: str | None) -> bool:
    """
    Verilen TLS SNI alan adının doğrulanmış bir arka plan telemetri/izleme
    sunucusu olup olmadığını hızlı ve sıfır-ağ çağrısıyla denetler.
    """
    if not hostname:
        return False
    host = hostname.strip().lower().rstrip(".")
    if not host or "." not in host:
        return False
    for safe in _TELEMETRY_SAFE_KEYWORDS:
        if safe in host:
            return False
    for suf in AUTO_TELEMETRY_SUFFIXES:
        if host == suf or host.endswith("." + suf):
            return True
    return False

