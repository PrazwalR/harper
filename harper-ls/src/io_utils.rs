use anyhow::anyhow;
use std::path::{Component, PathBuf};

use tower_lsp_server::{UriExt, lsp_types::Uri};

/// Rewrites a path to a filename using the same conventions as
/// [Neovim's undo-files](https://neovim.io/doc/user/options.html#'undodir').
pub fn fileify_path(uri: &Uri) -> anyhow::Result<PathBuf> {
    let mut rewritten = String::new();

    // We assume all URLs are local files and have a base.
    for seg in uri
        .to_file_path()
        .ok_or_else(|| anyhow!("Unable to convert URI to file path."))?
        .components()
    {
        if !matches!(seg, Component::RootDir) {
            rewritten.push_str(&seg.as_os_str().to_string_lossy());
            rewritten.push('%');
        }
    }

    Ok(rewritten.into())
}

/// Whether `url` is safe to hand to the operating system's URI handler.
///
/// The linter tokenizes any `scheme://…` run as [`TokenKind::Url`], so document text
/// controls this string entirely. Handing it to `open::that` unfiltered lets a
/// malicious document reach any registered scheme — `file://` (a UNC path on Windows
/// executes a remote binary and leaks credentials), `smb://`, or an arbitrary app's
/// custom scheme. Only the schemes a reader would expect a link to use are allowed.
pub fn is_web_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };

    !rest.is_empty()
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
}

#[cfg(test)]
mod tests {
    use super::is_web_url;

    #[test]
    fn allows_http_and_https() {
        for url in [
            "http://example.com",
            "https://example.com",
            "HTTPS://EXAMPLE.COM",
            "https://example.com/a?b=c#d",
            "http://[::1]:8080/",
        ] {
            assert!(is_web_url(url), "{url} should be allowed");
        }
    }

    /// Each of these lexes as a `Url` token, so each could previously reach the
    /// operating system's URI handler straight from document text.
    #[test]
    fn rejects_schemes_that_reach_other_handlers() {
        for url in [
            "file:///etc/passwd",
            "file://///attacker.example/share/payload.exe",
            "smb://attacker.example/share",
            "ms-msdt://x",
            "search-ms://query=x",
            "javascript://alert",
            "vscode://file/etc/passwd",
            "data://text/html,x",
        ] {
            assert!(!is_web_url(url), "{url} should be rejected");
        }
    }

    /// A scheme that merely ends in "http"/"https" must not slip through.
    #[test]
    fn rejects_lookalike_schemes() {
        for url in [
            "nothttp://example.com",
            "xhttps://example.com",
            "http:/example.com",
            "http//example.com",
            "https://",
            "",
        ] {
            assert!(!is_web_url(url), "{url} should be rejected");
        }
    }
}
