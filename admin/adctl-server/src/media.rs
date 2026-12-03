//! Media shipped inside the binary (the product tour video, its poster and
//! its WebVTT captions), served with single-range support so
//! `<video preload="metadata">` can seek.
//!
//! The files are compiled in with `include_bytes!`, like the stylesheet and
//! scripts, so the single `adctl` binary carries them (see docs/admin-app.md
//! for the size trade-off). The transcript shown under the video comes from
//! the narration script the voice-over was generated from
//! (`admin/tests/tour-narration.json`), so it cannot drift from the audio.

use std::sync::OnceLock;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

pub const TOUR_WEBM: &[u8] = include_bytes!("../static/media/adctl-tour.webm");
pub const TOUR_POSTER: &[u8] = include_bytes!("../static/media/adctl-tour.png");
pub const TOUR_VTT: &[u8] = include_bytes!("../static/media/adctl-tour.vtt");
const TOUR_NARRATION: &str = include_str!("../../tests/tour-narration.json");

#[derive(Deserialize)]
struct Narration {
    scenes: Vec<Scene>,
}

#[derive(Deserialize)]
struct Scene {
    narration: String,
}

/// The spoken lines of the tour, one per scene, in order.
pub fn transcript() -> &'static [String] {
    static LINES: OnceLock<Vec<String>> = OnceLock::new();
    LINES.get_or_init(|| {
        serde_json::from_str::<Narration>(TOUR_NARRATION)
            .expect("admin/tests/tour-narration.json is valid")
            .scenes
            .into_iter()
            .map(|s| s.narration)
            .collect()
    })
}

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
        assert!(TOUR_VTT.starts_with(b"WEBVTT"), "captions are WebVTT");
        assert_eq!(human_size(4_200_000), "4.2 MB");
    }

    #[test]
    fn captions_match_the_narration() {
        // one cue per scene, in order, carrying the spoken line
        let vtt = std::str::from_utf8(TOUR_VTT).unwrap();
        let lines = transcript();
        assert!(lines.len() >= 10, "narration has {} scenes", lines.len());
        assert!(
            lines.iter().all(|l| !l.contains('<')),
            "transcript is plain text"
        );
        let cues = vtt.matches(" --> ").count();
        assert_eq!(cues, lines.len(), "one cue per scene");
        let mut pos = 0;
        for l in lines {
            let at = vtt[pos..]
                .find(l.as_str())
                .unwrap_or_else(|| panic!("cue missing or out of order: {l}"));
            pos += at + l.len();
        }
    }
}
