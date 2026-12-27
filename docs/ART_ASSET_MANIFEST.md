# Pi-hole Lens — Human-Contractor Asset Manifest

- **Project:** `pihole-lens`
- **Companion Docs:** `ARCHITECTURE.md` · `UI_STATES.md` · `ANTIGRAVITY_HANDOFF.md`
- **Purpose:** Catalog every placeholder icon, badge, and illustration behind modular drop-in resource boundaries so a human designer can paint over or swap any asset with zero layout or code changes.
- **Date:** 2026-12-23

## 1. Modular Asset Table

| Asset ID | Resource Path | Technical Spec | Status | Art-Direction Brief / Prompt |
| :--- | :--- | :--- | :--- | :--- |
| `ASSET_APP_ICON_FG` | `res/drawable/ic_launcher_foreground.xml` | Adaptive icon foreground, 108x108dp canvas (66x66dp safe zone), vector XML | Placeholder | Minimalist geometric lens/aperture framing a subtle network node shield. Clean flat silhouette, 2dp balanced strokes, high contrast on light or dark ground. No tiny text or gradients. |
| `ASSET_APP_ICON_BG` | `res/drawable/ic_launcher_background.xml` | Adaptive icon background, 108x108dp, solid or subtle linear gradient | Placeholder | Deep slate (`#0F172A`) or crisp cool white (`#F8FAFC`) supporting sharp foreground contrast. |
| `ASSET_APP_ICON_MONO` | `res/drawable/ic_launcher_monochrome.xml` | Android 13+ themed icon, 108x108dp, single-color `#000000` vector | Placeholder | Single-color knockout silhouette matching `ASSET_APP_ICON_FG` geometry. |
| `ASSET_CAT_GAMING` | `res/drawable/ic_cat_gaming.xml` | 24x24dp vector drawable, tintable | Placeholder | Clean geometric controller glyph with rounded 2dp outline. |
| `ASSET_CAT_TELEMETRY` | `res/drawable/ic_cat_telemetry.xml` | 24x24dp vector drawable, tintable | Placeholder | Minimalist radar/pulse beacon glyph representing background telemetry pings. |
| `ASSET_CAT_ADS` | `res/drawable/ic_cat_ads_trackers.xml` | 24x24dp vector drawable, tintable | Placeholder | Geometric shield with crisp slash or block mark for ads and trackers. |
| `ASSET_CAT_STREAMING` | `res/drawable/ic_cat_streaming.xml` | 24x24dp vector drawable, tintable | Placeholder | Clean rounded play-frame glyph for video/audio streaming traffic. |
| `ASSET_CAT_SOCIAL` | `res/drawable/ic_cat_social.xml` | 24x24dp vector drawable, tintable | Placeholder | Minimalist dual speech-node glyph representing social network traffic. |
| `ASSET_CAT_SYSTEM` | `res/drawable/ic_cat_system_os.xml` | 24x24dp vector drawable, tintable | Placeholder | Crisp geometric chip/gear icon representing OS and infrastructure DNS queries. |
| `ASSET_CAT_UNCATEGORIZED` | `res/drawable/ic_cat_uncategorized.xml` | 24x24dp vector drawable, tintable | Placeholder | Clean dashed-circle or question-node glyph for uncategorized domains. |
| `ASSET_BADGE_HIGH_CONF` | `res/drawable/ic_badge_high_conf.xml` | 18x18dp vector drawable, crimson tint | Placeholder | Solid geometric warning shield for high-confidence block recommendations. |
| `ASSET_BADGE_NOISY` | `res/drawable/ic_badge_noisy.xml` | 18x18dp vector drawable, amber tint | Placeholder | Crisp signal-wave icon indicating high-frequency noisy unfiltered traffic. |
| `ASSET_BADGE_BREAKAGE` | `res/drawable/ic_badge_breakage.xml` | 18x18dp vector drawable, cobalt tint | Placeholder | Minimalist wrench/link-break glyph flagging suspected false-positive blocks. |
| `ASSET_STATUS_OFFLINE` | `res/drawable/ic_status_offline.xml` | 24x24dp vector drawable, amber tint | Placeholder | Clean LAN/Wi-Fi disconnected glyph for off-network read-only banner. |
| `ASSET_EMPTY_TRIAGE` | `res/drawable/img_empty_triage.xml` | 240x160dp vector (light + `res/drawable-night/` dark variant) | Placeholder | Calm minimalist line-art illustration of a quiet local network router with a clear optical lens sweep. Palette: Slate, Emerald, Cobalt. No text, no characters. |
| `ASSET_PAIRING_HERO` | `res/drawable/img_pairing_lan.xml` | 240x160dp vector (light + `res/drawable-night/` dark variant) | Placeholder | Minimalist diagram illustration of a phone pairing directly to a small Raspberry Pi board over a local shield icon. No cloud icons, no text. |

## 2. Paint-Over & Swap Rules

1. **Zero Inline Vector Paths:** Never embed raw SVG path data directly inside UI components; always load through named resource references matching the Asset IDs above.
2. **Theme Parity:** Provide `-night` qualified dark-mode equivalents in `res/drawable-night/` for all multi-color illustrations (`ASSET_EMPTY_TRIAGE`, `ASSET_PAIRING_HERO`).
3. **Audit Parity:** Every resource ID referenced in Android UI code must have a matching row in this manifest, verified during the Mandatory Pre-Test Fine-Toothed Audit Gate.
