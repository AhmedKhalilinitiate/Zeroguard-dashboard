# ZeroGuard production scale and release checks

**Decision:** Keep the static HTML/JavaScript application and Python collectors. No language rewrite or servers per visitor. Browser and CDN work should be reduced before adding any backend. Asset inventories and learner progress stay local to the browser.

## Measured baseline, 10 December 2026

A single read-only HTTPS download of the published intelligence snapshot (03:02 UTC) transferred **3,515,726 compressed bytes** and expanded to **28,184,590 bytes**, containing 12,656 vulnerability records including retained inactive records. The accompanying status response transferred **1,140 bytes** in that observation; it can grow when a window cursor contains more IDs. Repeated JSON.parse only (25 passes, Node 24 on one cloud machine, not a browser or load test) was **80 ms median / 181 ms p95**. It omits rendering, searching, slower devices, and transfer time.

The [GitHub Pages bandwidth budget](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits) is a **soft 100 GB/month**, not a concurrency guarantee. At the observed transfer size this is roughly 28,400 full snapshot downloads before any other static traffic. For example, 1,000 concurrent cold opens would request about 3.5 GB total, not counting other assets. Do not interpret this arithmetic as a tested traffic rating.

## This release

- Automatic polls check published status first. Identical snapshot timestamps return without transferring or reparsing the full index. Changed timestamps fetch a revalidated snapshot; a failed refresh preserves the old dataset and reports the failure. Startup and explicit refresh still request the full snapshot once.
- NVD source drift triggers a smaller oldest-first verification window with the unprocessed end retained. Completed subwindows and prior verified progress survive failures. Final success still depends on reconciling the pending window; equal-count upstream substitutions cannot be ruled out by offset-based scans alone.
- Manufacturer review never suppresses local asset rows or replaces missing evidence with guesses.

## Before a broad public launch

1. Publish a compact overview and small version manifest. Split index and detailed evidence into immutable, versioned shards, with verification before publishing the new manifest and an intact last-known-good snapshot. Move indexing and parsing off the UI thread if profiling warrants it. [Web Workers](https://web.dev/articles/off-main-thread) · [HTTP and service-worker caching](https://web.dev/articles/service-worker-caching-and-http-caching)
2. Test cold and warm mobile and desktop sessions on staging with 1×, 3× and 10× synthetic data. Measure transferred bytes, time to first useful render, p95 search latency, long tasks, memory, error rates and mismatched-version handling. Targets: at most 500 KiB compressed on first view and p95 warm search under 300 ms on the agreed test device. Monitor field p75 [Core Web Vitals](https://web.dev/articles/vitals) separately.
3. If measured traffic approaches the Pages budget, move **public** shards to a CDN-backed object store while keeping the static UI. [Cloudflare Pages’ 25 MiB single-asset cap](https://developers.cloudflare.com/pages/platform/limits/) is below the current raw snapshot; a host change alone is not a fix. [R2 public bucket production guidance](https://developers.cloudflare.com/r2/buckets/public-buckets/) describes custom-domain delivery. Add an authenticated search backend only for a measured browser limit or a requirement for private shared data.
