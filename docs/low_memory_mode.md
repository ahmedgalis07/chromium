# Low-memory mode (`--low-memory-mode`)

An opt-in desktop mode that trades speed and tab-switch latency for a smaller
memory footprint. Start Chrome with:

```
chrome --low-memory-mode
```

## What it turns on

| Setting | Effect on memory |
|---|---|
| `--enable-low-end-device-mode` | Simulates 512 MB of RAM: caps renderer processes at 3, sizes V8 heap limits for a small device, disables the spare renderer and prerendering, shrinks the GPU transfer cache to 1 MB and Blink/raster budgets. |
| `--process-per-site` | Tabs on the same site share one renderer. |
| `--disable-site-isolation-for-policy` | Sites and cross-site iframes share renderer processes instead of one each. See the security trade-off below. |
| `--disable-back-forward-cache` | Pages you navigate away from are freed instead of kept alive. |
| `--js-flags=--optimize-for-size` | V8 prefers smaller code and heap. Optimizing compilers stay on, so CPU cost is moderate. |
| Memory Saver on, aggressive, 5-minute discard | Background tabs are discarded (renderer freed) after 5 minutes instead of 2 to 6 hours. A choice made in Settings still wins. Tabs playing audio, with unsaved forms, etc. are never discarded. |

## Security trade-off

This mode also turns off site isolation (`--disable-site-isolation-for-policy`).
Sites and cross-site iframes then share renderer processes, which is the
largest cut in process count (a handful of tabs typically goes from 15 to 25
processes down to under 10). The cost is that a malicious page in a shared
process could use Spectre-style attacks to read data from another site in the
same process.

## Realistic numbers

A renderer's floor (V8 + Blink + allocator) is roughly 15 to 25 MB. On top of
that sits the page's own JavaScript heap and DOM, which this mode cannot shrink
much: Gmail, YouTube Music, Reddit and claude.ai each keep 60 to 150 MB of JS
heap while in the foreground. So 30 to 40 MB per tab is reachable for simple
pages and for any discarded background tab (near 0 MB), not for a foreground
heavy web app.

## How to measure

1. Build `chrome` (release, `is_debug=false`, `is_official_build` optional).
2. Fresh profile, no extensions: open the same 5 tabs with and without
   `--low-memory-mode`, wait 2 minutes, record the total in the OS task
   manager and the per-process "Memory footprint" in Chrome's Task Manager
   (Shift+Esc).
3. Wait 6 minutes with one tab in front and record again to see discarding.
