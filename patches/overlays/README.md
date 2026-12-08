# RRO Overlay Deduplication & Precedence Plan (`patches/overlays/`)

## Findings (`reports/overlay-audit.csv`)

1. **7 Byte-Identical Duplicate Overlay Packages (`/product/overlay/*` vs `/vendor/overlay/*`):**
   - `CellbroadcastUIResOverlay.apk` (`com.mediatek.cellbroadcastuiresoverlay`, SHA-256 prefix `3b6a7d2e5308b6c0`)
   - `FrameworkResOverlay.apk` (`com.mediatek.frameworkresoverlay`, SHA-256 prefix `e952b00803717493`)
   - `FrameworkResOverlayExt.apk` (`com.mediatek.FrameworkResOverlayExt`, SHA-256 prefix `027d0be604591c19`)
   - `MtkSettingsResOverlay.apk` (`com.mediatek.MtkSettingsResOverlay`, SHA-256 prefix `ae9eafc1464391e6`)
   - `SettingsProviderResOverlay.apk` (`com.mediatek.SettingsProviderResOverlay`, SHA-256 prefix `a0821e72dddca282`)
   - `WifiResMainlineOverlay.apk` (`com.android.wifi.mainline.resources.overlay`, SHA-256 prefix `92c2c31d8325ab05`)
   - `WifiResOverlay.apk` (`com.android.wifi.resources.overlay`, SHA-256 prefix `853ccdce4dc2ed56`)

2. **Why the `/product/overlay/` Copies Must Be Retained (and `/vendor/overlay/` Duplicates Removed if Deduplicating):**
   - `/product/overlay/framework-res__auto_generated_rro_product.apk` (ASUS ROG Phone 6D auto-generated RRO, `priority=1`) resides in `/product/overlay/`.
   - Because `/product` outranks `/vendor` in Android RRO partition order, keeping `FrameworkResOverlayExt.apk` (`priority=2`), `treble-overlay-xiaomi-pocom5.apk` (`priority=340`), and `shitfinix.apk` (`priority=500`, POCO M5 display cutout/status bar height) inside `/product/overlay/` ensures POCO M5's display cutout, refresh rate, and brightness curves outrank ROG Phone 6D's `framework-res__auto_generated_rro_product.apk` (`priority=1`).
   - Note: `AsusImsOverlayRes.apk` (`priority=700` in `/product/overlay/`) currently outranks `treble-overlay-xiaomi-pocom5.apk` (`priority=340`) on `config_ambientBrighteningThresholds` / `config_ambientDarkeningThresholds` / `config_ambientThresholdLevels`. Avoid altering auto-brightness thresholds without physical light-sensor testing.
