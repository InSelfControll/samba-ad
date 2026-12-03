//! Media shipped inside the binary (the product tour video and its poster),
//! served with single-range support so `<video preload="metadata">` can seek.
//!
//! The files are compiled in with `include_bytes!`, like the stylesheet and
//! scripts, so the single `adctl` binary carries them (see docs/admin-app.md
//! for the size trade-off).

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

pub const TOUR_WEBM: &[u8] = include_bytes!("../static/media/adctl-tour.webm");
pub const TOUR_POSTER: &[u8] = include_bytes!("../static/media/adctl-tour.png");

/// Parse `Range: bytes=a-b` (one range only). `None` → whole body.
/// `Some(Err)` → unsatisfiable.
fn parse_range(headers: &HeaderMap, len: usize) -> Option<Result<(usize, usize), ()>> {
    let v = headers.get(header::RANGE)?.to_str().ok()?;
    let spec = v.strip_prefix("bytes=")?.trim();
    if spec.contains(',') {
        return Some(Err(()));
    }
    let (a, b) = spec.split_once('-')?;
    let (start, end) = match (a.trim(), b.trim()) {
        ("", suffix) => {
            let n: usize = suffix.parse().ok()?;
            if n == 0 {
                return Some(Err(()));
            }
            (len.saturating_sub(n), len - 1)
        }
        (s, "") => (s.parse().ok()?, len - 1),
        (s, e) => (s.parse().ok()?, e.parse::<usize>().ok()?.min(len - 1)),
    };
    if len == 0 || start >= len || start > end {
        return Some(Err(()));
    }
    Some(Ok((start, end)))
}

/// Serve an embedded file with `Accept-Ranges` and 206 partial responses.
pub fn serve(headers: &HeaderMap, body: &'static [u8], content_type: &'static str) -> Response {
    let len = body.len();
    let common = [
        (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
        (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
        (
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=3600"),
        ),
    ];
    match parse_range(headers, len) {
        None => (common, body).into_response(),
        Some(Err(())) => (
            StatusCode::RANGE_NOT_SATISFIABLE,
            [(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{len}")).expect("ascii"),
            )],
        )
            .into_response(),
        Some(Ok((start, end))) => (
            StatusCode::PARTIAL_CONTENT,
            common,
            [(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {start}-{end}/{len}")).expect("ascii"),
            )],
            &body[start..=end],
        )
            .into_response(),
    }
}

/// Human-readable size (`4.2 MB`).
pub fn human_size(bytes: usize) -> String {
    let b = bytes as f64;
    if b >= 1_000_000.0 {
        format!("{:.1} MB", b / 1_000_000.0)
    } else if b >= 1_000.0 {
        format!("{:.0} kB", b / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(v: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert(header::RANGE, HeaderValue::from_str(v).unwrap());
        m
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range(&HeaderMap::new(), 100), None);
        assert_eq!(parse_range(&h("bytes=0-9"), 100), Some(Ok((0, 9))));
        assert_eq!(parse_range(&h("bytes=90-"), 100), Some(Ok((90, 99))));
        assert_eq!(parse_range(&h("bytes=-10"), 100), Some(Ok((90, 99))));
        assert_eq!(parse_range(&h("bytes=0-500"), 100), Some(Ok((0, 99))));
        assert_eq!(parse_range(&h("bytes=100-"), 100), Some(Err(())));
        assert_eq!(parse_range(&h("bytes=5-2"), 100), Some(Err(())));
        assert_eq!(parse_range(&h("bytes=0-1,5-6"), 100), Some(Err(())));
        assert_eq!(parse_range(&h("items=0-1"), 100), None);
    }

    #[test]
    fn embedded_media_is_real() {
        assert!(TOUR_WEBM.len() > 100_000, "tour video missing or tiny");
        assert!(
            TOUR_WEBM.len() < 15_000_000,
            "tour video too large to embed"
        );
        assert_eq!(
            &TOUR_WEBM[..4],
            &[0x1a, 0x45, 0xdf, 0xa3],
            "EBML/WebM magic"
        );
        assert_eq!(&TOUR_POSTER[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(human_size(4_200_000), "4.2 MB");
    }
}
