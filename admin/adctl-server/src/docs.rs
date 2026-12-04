//! In-app documentation ("Help"): Markdown pages under `docs/`, compiled into
//! the binary with `include_str!` and rendered once at start-up with
//! pulldown-cmark.
//!
//! Only our own Markdown is rendered, and raw HTML in it is downgraded to text,
//! so the output contains nothing but the elements pulldown-cmark emits: no
//! scripts, no inline styles, which keeps the strict CSP intact. Headings get
//! stable ids (slugs) so pages can deep-link (`/help/how-to#create-a-user`)
//! and the sidebar can show a table of contents.

use std::sync::OnceLock;

use pulldown_cmark::{html, CowStr, Event, HeadingLevel, Options, Parser, Tag, TagEnd};

struct Source {
    slug: &'static str,
    markdown: &'static str,
}

/// Page order as shown in the Help sidebar.
const SOURCES: &[Source] = &[
    Source {
        slug: "getting-started",
        markdown: include_str!("../docs/getting-started.md"),
    },
    Source {
        slug: "concepts",
        markdown: include_str!("../docs/concepts.md"),
    },
    Source {
        slug: "how-to",
        markdown: include_str!("../docs/how-to.md"),
    },
    Source {
        slug: "organization",
        markdown: include_str!("../docs/organization.md"),
    },
    Source {
        slug: "teams",
        markdown: include_str!("../docs/teams.md"),
    },
    Source {
        slug: "distribution-lists",
        markdown: include_str!("../docs/distribution-lists.md"),
    },
    Source {
        slug: "gpo-links",
        markdown: include_str!("../docs/gpo-links.md"),
    },
    Source {
        slug: "windows",
        markdown: include_str!("../docs/windows.md"),
    },
    Source {
        slug: "macos",
        markdown: include_str!("../docs/macos.md"),
    },
    Source {
        slug: "backups",
        markdown: include_str!("../docs/backups.md"),
    },
    Source {
        slug: "security",
        markdown: include_str!("../docs/security.md"),
    },
    Source {
        slug: "limits",
        markdown: include_str!("../docs/limits.md"),
    },
    Source {
        slug: "troubleshooting",
        markdown: include_str!("../docs/troubleshooting.md"),
    },
    Source {
        slug: "glossary",
        markdown: include_str!("../docs/glossary.md"),
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heading {
    /// 1 = page title, 2 = section, 3 = subsection.
    pub level: u8,
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct Rendered {
    pub slug: &'static str,
    /// Text of the first `#` heading (the page title).
    pub title: String,
    pub html: String,
    /// Every heading in document order (level 1–3).
    pub headings: Vec<Heading>,
}

impl Rendered {
    /// Sections and subsections for the table of contents.
    pub fn toc(&self) -> Vec<&Heading> {
        self.headings
            .iter()
            .filter(|h| h.level == 2 || h.level == 3)
            .collect()
    }
}

/// GitHub-style heading slug: lower case, non-alphanumerics to `-`.
pub fn slugify(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut dash = false;
    for c in text.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

fn level_u8(l: HeadingLevel) -> u8 {
    match l {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// Render one Markdown document: heading ids, raw HTML neutralised.
pub fn render(slug: &'static str, markdown: &str) -> Rendered {
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_FOOTNOTES;
    let mut events: Vec<Event> = Parser::new_ext(markdown, opts)
        .map(|ev| match ev {
            // Our Markdown never needs raw HTML; render any as literal text so
            // nothing can slip past the CSP.
            Event::Html(h) | Event::InlineHtml(h) => Event::Text(h),
            other => other,
        })
        .collect();

    let mut headings = Vec::new();
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut i = 0;
    while i < events.len() {
        if let Event::Start(Tag::Heading { level, .. }) = &events[i] {
            let level = *level;
            let mut text = String::new();
            let mut j = i + 1;
            while j < events.len() {
                match &events[j] {
                    Event::End(TagEnd::Heading(_)) => break,
                    Event::Text(t) | Event::Code(t) => text.push_str(t),
                    _ => {}
                }
                j += 1;
            }
            let mut id = slugify(&text);
            if id.is_empty() {
                id = format!("section-{}", headings.len() + 1);
            }
            let base = id.clone();
            let mut n = 2;
            while !used.insert(id.clone()) {
                id = format!("{base}-{n}");
                n += 1;
            }
            events[i] = Event::Start(Tag::Heading {
                level,
                id: Some(CowStr::from(id.clone())),
                classes: Vec::new(),
                attrs: Vec::new(),
            });
            headings.push(Heading {
                level: level_u8(level),
                id,
                text,
            });
            i = j;
        }
        i += 1;
    }

    let mut out = String::with_capacity(markdown.len() * 2);
    html::push_html(&mut out, events.into_iter());
    let title = headings
        .iter()
        .find(|h| h.level == 1)
        .map(|h| h.text.clone())
        .unwrap_or_else(|| slug.to_string());
    Rendered {
        slug,
        title,
        html: out,
        headings,
    }
}

/// All pages, rendered once.
pub fn all() -> &'static [Rendered] {
    static PAGES: OnceLock<Vec<Rendered>> = OnceLock::new();
    PAGES.get_or_init(|| SOURCES.iter().map(|s| render(s.slug, s.markdown)).collect())
}

pub fn page(slug: &str) -> Option<&'static Rendered> {
    all().iter().find(|p| p.slug == slug)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slugify("Create a user"), "create-a-user");
        assert_eq!(
            slugify("  DNS: REFUSED after re-creating a computer "),
            "dns-refused-after-re-creating-a-computer"
        );
        assert_eq!(
            slugify("POSIX identities & the ID range"),
            "posix-identities-the-id-range"
        );
    }

    #[test]
    fn headings_get_ids_and_html_is_neutralised() {
        let r = render(
            "t",
            "# Title\n\nIntro <script>alert(1)</script>\n\n## Create a user\n\n<div style=\"x\">raw</div>\n\n## Create a user\n\n### `code` heading\n",
        );
        assert_eq!(r.title, "Title");
        assert!(r.html.contains("<h1 id=\"title\">Title</h1>"));
        assert!(r.html.contains("<h2 id=\"create-a-user\">"));
        assert!(r.html.contains("<h2 id=\"create-a-user-2\">"), "{}", r.html);
        assert!(r.html.contains("<h3 id=\"code-heading\">"));
        assert!(!r.html.contains("<script"), "{}", r.html);
        assert!(!r.html.contains("<div"), "{}", r.html);
        assert!(r.html.contains("&lt;script&gt;"));
        assert_eq!(r.toc().len(), 3);
    }

    #[test]
    fn every_page_renders_with_a_title_and_sections() {
        let pages = all();
        assert_eq!(pages.len(), SOURCES.len());
        for p in pages {
            assert!(!p.title.is_empty(), "{}", p.slug);
            assert_ne!(p.title, p.slug, "{} has no # heading", p.slug);
            assert!(p.toc().len() >= 2, "{} needs sections", p.slug);
            assert!(!p.html.contains("<script"), "{}", p.slug);
            assert!(!p.html.contains(" style="), "{}", p.slug);
        }
        // cross-page links point at existing pages and anchors
        let anchors: Vec<(String, String)> = pages
            .iter()
            .flat_map(|p| {
                p.headings
                    .iter()
                    .map(move |h| (p.slug.to_string(), h.id.clone()))
            })
            .collect();
        for p in pages {
            for link in p.html.split("href=\"/help/").skip(1) {
                let target = link.split('"').next().unwrap_or("");
                let (slug, frag) = target.split_once('#').unwrap_or((target, ""));
                assert!(
                    page(slug).is_some(),
                    "{}: link to unknown help page {slug:?}",
                    p.slug
                );
                if !frag.is_empty() {
                    assert!(
                        anchors.iter().any(|(s, a)| s == slug && a == frag),
                        "{}: link to unknown anchor /help/{slug}#{frag}",
                        p.slug
                    );
                }
            }
        }
    }
}
