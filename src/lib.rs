//! Zero-dependency pre-package linter for static web ZIP archives embedded in
//! offline Android WebView containers.
//!
//! `webview-zip-lint` catches common archive and HTML issues before packaging a
//! compiled frontend bundle (`Vite`, `React`, `Svelte`, `Astro`, or static HTML)
//! into an Android APK:
//!
//! - Missing root `index.html` or accidental wrapper directory (for example `dist/index.html`)
//! - Unsafe archive entry paths (`..`, leading `/`, or Windows `\` separators)
//! - Hidden macOS metadata (`__MACOSX/`, `.DS_Store`) and stray `.map` source maps
//! - Case-insensitive filename collisions across archive entries
//! - Archive or single-file size budget overruns
//! - Root-relative HTML asset paths (`src="/assets/..."`) and external CDN URLs that fail offline
//!
//! ## Example
//!
//! ```rust
//! use webview_zip_lint::{
//!     LintPolicy, ZipEntrySpec, lint_archive_entries, scan_html_for_offline_issues,
//! };
//!
//! let entries = [
//!     ZipEntrySpec::new("index.html", 2_048, 920),
//!     ZipEntrySpec::new("assets/app.js", 120_000, 38_000),
//! ];
//!
//! let report = lint_archive_entries(&entries, &LintPolicy::default());
//! assert!(report.is_valid());
//!
//! let html_diags = scan_html_for_offline_issues(
//!     r#"<!doctype html><script type="module" src="./assets/app.js"></script>"#,
//! );
//! assert!(html_diags.is_empty());
//! ```
//!
//! ## Online References
//!
//! - Static ZIP to signed Android APK packager: [WrapMyWeb ZIP to APK](https://wrapmyweb.com/zip-to-apk)
//! - Live HTTPS website packaging reference: [WrapMyWeb Website to APK](https://wrapmyweb.com/website-to-apk)

use std::collections::HashMap;

/// Default maximum compressed ZIP archive size (15 MiB).
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 15 * 1024 * 1024;

/// Default maximum single uncompressed asset size (5 MiB).
pub const DEFAULT_MAX_SINGLE_FILE_BYTES: u64 = 5 * 1024 * 1024;

const EXTERNAL_CDN_HOSTS: &[&str] = &[
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
];

/// Severity level for a lint diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

/// A single diagnostic emitted by the archive or HTML linter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

impl Diagnostic {
    fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            code,
            message: message.into(),
        }
    }

    fn warning(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            message: message.into(),
        }
    }
}

/// Metadata for a single file entry inside a ZIP archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipEntrySpec<'a> {
    pub path: &'a str,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
}

impl<'a> ZipEntrySpec<'a> {
    /// Creates a new archive entry descriptor.
    pub const fn new(path: &'a str, uncompressed_bytes: u64, compressed_bytes: u64) -> Self {
        Self {
            path,
            uncompressed_bytes,
            compressed_bytes,
        }
    }
}

/// Configurable thresholds and hygiene rules for archive linting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LintPolicy {
    pub max_archive_bytes: u64,
    pub max_single_file_bytes: u64,
    pub allow_source_maps: bool,
    pub allow_macos_metadata: bool,
}

impl Default for LintPolicy {
    fn default() -> Self {
        Self {
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            max_single_file_bytes: DEFAULT_MAX_SINGLE_FILE_BYTES,
            allow_source_maps: false,
            allow_macos_metadata: false,
        }
    }
}

/// Summary report returned by [`lint_archive_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintReport {
    pub diagnostics: Vec<Diagnostic>,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub entry_count: usize,
    pub detected_wrapper_dir: Option<String>,
}

impl LintReport {
    /// Returns `true` when no [`Severity::Error`] diagnostics were recorded.
    pub fn is_valid(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }

    /// Returns the number of error-level diagnostics.
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    /// Returns the number of warning-level diagnostics.
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }
}

/// Detects whether all non-metadata entries sit inside a single top-level wrapper
/// directory (for example `dist/index.html` and `dist/assets/app.js`).
pub fn detect_single_nested_prefix(paths: &[&str]) -> Option<String> {
    let mut shared_prefix: Option<&str> = None;
    for raw in paths {
        let p = raw.trim_start_matches("./");
        if p.is_empty() || p.starts_with("__MACOSX/") || p.ends_with(".DS_Store") {
            continue;
        }
        let (first, rest) = p.split_once('/')?;
        if first.is_empty() || rest.is_empty() {
            return None;
        }
        match shared_prefix {
            None => shared_prefix = Some(first),
            Some(prev) if prev == first => {}
            Some(_) => return None,
        }
    }
    shared_prefix.map(ToString::to_string)
}

/// Validates ZIP archive entries against offline Android WebView packaging rules.
pub fn lint_archive_entries(entries: &[ZipEntrySpec<'_>], policy: &LintPolicy) -> LintReport {
    let mut diagnostics = Vec::new();
    let mut total_compressed: u64 = 0;
    let mut total_uncompressed: u64 = 0;
    let mut has_root_index = false;
    let mut nested_index_path: Option<&str> = None;
    let mut lower_seen: HashMap<String, &str> = HashMap::new();
    let mut all_paths = Vec::with_capacity(entries.len());

    if entries.is_empty() {
        diagnostics.push(Diagnostic::error(
            "EMPTY_ARCHIVE",
            "Archive contains zero entries.",
        ));
        return LintReport {
            diagnostics,
            total_compressed_bytes: 0,
            total_uncompressed_bytes: 0,
            entry_count: 0,
            detected_wrapper_dir: None,
        };
    }

    for entry in entries {
        let p = entry.path;
        all_paths.push(p);
        total_compressed = total_compressed.saturating_add(entry.compressed_bytes);
        total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed_bytes);

        if p.contains('\\') || p.starts_with('/') || p.split('/').any(|seg| seg == "..") {
            diagnostics.push(Diagnostic::error(
                "UNSAFE_ENTRY_PATH",
                format!("Unsafe archive entry path: {p}"),
            ));
        }

        let normalized = p.trim_start_matches("./");
        if normalized.eq_ignore_ascii_case("index.html") {
            has_root_index = true;
        } else if normalized.ends_with("/index.html") && nested_index_path.is_none() {
            nested_index_path = Some(normalized);
        }

        let is_macos_junk = normalized.starts_with("__MACOSX/")
            || normalized == ".DS_Store"
            || normalized.ends_with("/.DS_Store");
        if is_macos_junk && !policy.allow_macos_metadata {
            diagnostics.push(Diagnostic::warning(
                "MACOS_METADATA",
                format!("Strip macOS metadata file before packaging: {p}"),
            ));
        }

        if (normalized.ends_with(".js.map") || normalized.ends_with(".css.map"))
            && !policy.allow_source_maps
        {
            diagnostics.push(Diagnostic::warning(
                "SOURCE_MAP_INCLUDED",
                format!("Exclude source map from release archive: {p}"),
            ));
        }

        if entry.uncompressed_bytes > policy.max_single_file_bytes {
            diagnostics.push(Diagnostic::warning(
                "SINGLE_FILE_TOO_LARGE",
                format!(
                    "Entry {p} is {} bytes, exceeding single-file budget of {} bytes.",
                    entry.uncompressed_bytes, policy.max_single_file_bytes
                ),
            ));
        }

        let lower = normalized.to_ascii_lowercase();
        if let Some(prev) = lower_seen.insert(lower, normalized) {
            if prev != normalized {
                diagnostics.push(Diagnostic::error(
                    "CASE_INSENSITIVE_COLLISION",
                    format!("Entries '{prev}' and '{normalized}' collide case-insensitively."),
                ));
            }
        }
    }

    let detected_wrapper_dir = detect_single_nested_prefix(&all_paths);

    if !has_root_index {
        if let Some(nested) = nested_index_path {
            diagnostics.push(Diagnostic::error(
                "NESTED_ROOT_INDEX",
                format!(
                    "Found '{nested}' instead of root 'index.html'; zip from inside the build output folder."
                ),
            ));
        } else {
            diagnostics.push(Diagnostic::error(
                "MISSING_ROOT_INDEX",
                "Missing root 'index.html' at archive top level.",
            ));
        }
    }

    if total_compressed > policy.max_archive_bytes {
        diagnostics.push(Diagnostic::error(
            "ARCHIVE_SIZE_EXCEEDED",
            format!(
                "Compressed archive size ({total_compressed} bytes) exceeds policy limit ({} bytes).",
                policy.max_archive_bytes
            ),
        ));
    }

    LintReport {
        diagnostics,
        total_compressed_bytes: total_compressed,
        total_uncompressed_bytes: total_uncompressed,
        entry_count: entries.len(),
        detected_wrapper_dir,
    }
}

/// Scans an HTML entry document for root-relative asset paths, absolute `<base>`
/// tags, and external CDN hosts that break offline WebView rendering.
pub fn scan_html_for_offline_issues(html: &str) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let lower = html.to_ascii_lowercase();

    if lower.contains(r#"<base href="/""#) || lower.contains("<base href='/'") {
        out.push(Diagnostic::error(
            "ABSOLUTE_BASE_HREF",
            "Found absolute <base href=\"/\">; use relative paths or omit <base> for offline bundles.",
        ));
    }

    for attr in ["src=\"/", "src='/", "href=\"/", "href='/"] {
        let mut search_from = 0usize;
        while let Some(rel_idx) = lower[search_from..].find(attr) {
            let start = search_from + rel_idx;
            let quote = attr.as_bytes()[attr.len() - 2] as char;
            let val_start = start + attr.len() - 1;
            let rest = &html[val_start..];
            let val_end = rest.find(quote).unwrap_or(rest.len());
            let path_val = &rest[..val_end];
            // Ignore protocol-relative URLs (//...) and bare "/" links.
            if !path_val.starts_with("//") && path_val.len() > 1 {
                out.push(Diagnostic::error(
                    "ROOT_RELATIVE_ASSET_PATH",
                    format!(
                        "Root-relative reference '{path_val}' breaks under nested WebView asset mounts; use './...'."
                    ),
                ));
            }
            search_from = start + attr.len();
        }
    }

    for host in EXTERNAL_CDN_HOSTS {
        if lower.contains(host) {
            out.push(Diagnostic::warning(
                "EXTERNAL_CDN_DEPENDENCY",
                format!(
                    "Detected external host '{host}'; bundle fonts/scripts locally for airplane-mode startup."
                ),
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_clean_root_bundle() {
        let entries = [
            ZipEntrySpec::new("index.html", 2_048, 920),
            ZipEntrySpec::new("assets/index.js", 90_000, 28_000),
            ZipEntrySpec::new("assets/index.css", 12_000, 3_500),
        ];
        let report = lint_archive_entries(&entries, &LintPolicy::default());
        assert!(report.is_valid());
        assert_eq!(report.error_count(), 0);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.detected_wrapper_dir, None);
    }

    #[test]
    fn flags_nested_dist_wrapper_folder() {
        let entries = [
            ZipEntrySpec::new("dist/index.html", 2_048, 920),
            ZipEntrySpec::new("dist/assets/index.js", 40_000, 12_000),
        ];
        let report = lint_archive_entries(&entries, &LintPolicy::default());
        assert!(!report.is_valid());
        assert_eq!(report.detected_wrapper_dir.as_deref(), Some("dist"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "NESTED_ROOT_INDEX"));
    }

    #[test]
    fn flags_macos_junk_and_source_maps() {
        let entries = [
            ZipEntrySpec::new("index.html", 1_000, 500),
            ZipEntrySpec::new("__MACOSX/._index.html", 212, 120),
            ZipEntrySpec::new("assets/app.js.map", 500_000, 120_000),
        ];
        let report = lint_archive_entries(&entries, &LintPolicy::default());
        assert!(report.is_valid());
        assert_eq!(report.warning_count(), 2);
        assert!(report.diagnostics.iter().any(|d| d.code == "MACOS_METADATA"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "SOURCE_MAP_INCLUDED"));
    }

    #[test]
    fn flags_path_traversal_and_case_collision() {
        let entries = [
            ZipEntrySpec::new("index.html", 1_000, 500),
            ZipEntrySpec::new("../evil.js", 100, 50),
            ZipEntrySpec::new("assets/Logo.svg", 100, 50),
            ZipEntrySpec::new("assets/logo.svg", 100, 50),
        ];
        let report = lint_archive_entries(&entries, &LintPolicy::default());
        assert!(!report.is_valid());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "UNSAFE_ENTRY_PATH"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "CASE_INSENSITIVE_COLLISION"));
    }

    #[test]
    fn flags_archive_size_overrun() {
        let entries = [
            ZipEntrySpec::new("index.html", 1_000, 500),
            ZipEntrySpec::new("assets/video.mp4", 20_000_000, 16 * 1024 * 1024),
        ];
        let report = lint_archive_entries(&entries, &LintPolicy::default());
        assert!(!report.is_valid());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "ARCHIVE_SIZE_EXCEEDED"));
    }

    #[test]
    fn detects_root_relative_html_paths_and_external_cdns() {
        let html = r#"<!doctype html>
<html>
<head>
  <base href="/">
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
  <script type="module" src="/assets/index-abc.js"></script>
</head>
<body><img src="./icons/ok.svg"></body>
</html>"#;
        let diags = scan_html_for_offline_issues(html);
        assert!(diags.iter().any(|d| d.code == "ABSOLUTE_BASE_HREF"));
        assert!(diags.iter().any(|d| {
            d.code == "ROOT_RELATIVE_ASSET_PATH" && d.message.contains("'/assets/index-abc.js'")
        }));
        assert!(diags.iter().any(|d| d.code == "EXTERNAL_CDN_DEPENDENCY"));
    }
}
