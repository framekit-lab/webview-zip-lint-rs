# webview-zip-lint

Zero-dependency Rust library for auditing static web ZIP archives (`dist/`, `build/`, `out/`) before embedding them inside an offline Android WebView container (`WebViewAssetLoader` or static APK packager).

## What It Checks

- **Archive root entry**: Ensures `index.html` is at the archive root and flags accidental wrapper directories such as `dist/index.html`.
- **Archive hygiene**: Detects path traversal (`..`), leading slashes, backslashes, macOS junk (`__MACOSX/`, `.DS_Store`), case-insensitive path collisions, and stray `.map` source maps.
- **Size budgets**: Enforces configurable compressed archive and single-file byte ceilings (default 15 MB archive / 5 MB single file).
- **Offline HTML audit**: Flags root-relative asset paths (`src="/assets/..."`, `href="/style.css"`), absolute `<base href="/">`, and external CDN dependencies (`fonts.googleapis.com`, `unpkg.com`, `cdn.jsdelivr.net`, `cdnjs.cloudflare.com`) that break offline startup.

## Quick Start

```rust
use webview_zip_lint::{
    LintPolicy, ZipEntrySpec, lint_archive_entries, scan_html_for_offline_issues,
};

let entries = [
    ZipEntrySpec::new("index.html", 2_048, 920),
    ZipEntrySpec::new("assets/app.js", 120_000, 38_000),
    ZipEntrySpec::new("assets/app.css", 14_000, 4_200),
];

let report = lint_archive_entries(&entries, &LintPolicy::default());
assert!(report.is_valid());

let html_issues = scan_html_for_offline_issues(
    r#"<!doctype html><script type="module" src="./assets/app.js"></script>"#,
);
assert!(html_issues.is_empty());
```

## Online References

- Static ZIP to signed Android APK packager: [WrapMyWeb ZIP to APK](https://wrapmyweb.com/zip-to-apk)
- Live HTTPS website packaging reference: [WrapMyWeb Website to APK](https://wrapmyweb.com/website-to-apk)

## License

MIT
