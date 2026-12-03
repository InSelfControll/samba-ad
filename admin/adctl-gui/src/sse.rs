//! Minimal server-sent events parser for `/api/v1/jobs/{id}/events`
//! (`line` events with the output, one final `done` event, `:` keep-alives).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Event name (`message` when the server sent none).
    pub event: String,
    pub data: String,
}

#[derive(Debug, Default)]
pub struct Parser {
    buf: Vec<u8>,
    event: Option<String>,
    data: Vec<String>,
}

impl Parser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds raw bytes, returns every event completed by them.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            let mut line = String::from_utf8_lossy(&line).into_owned();
            if line.ends_with('\n') {
                line.pop();
            }
            if line.ends_with('\r') {
                line.pop();
            }
            if let Some(ev) = self.line(&line) {
                out.push(ev);
            }
        }
        out
    }

    fn line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.dispatch();
        }
        if line.starts_with(':') {
            return None; // comment / keep-alive
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event = Some(value.to_string()),
            "data" => self.data.push(value.to_string()),
            _ => {} // id, retry, unknown fields: ignored
        }
        None
    }

    fn dispatch(&mut self) -> Option<SseEvent> {
        if self.event.is_none() && self.data.is_empty() {
            return None;
        }
        let ev = SseEvent {
            event: self.event.take().unwrap_or_else(|| "message".to_string()),
            data: std::mem::take(&mut self.data).join("\n"),
        };
        Some(ev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_chunks_and_keepalives() {
        let mut p = Parser::new();
        let mut got = p.feed(b"event: line\ndata: TASK [a");
        assert!(got.is_empty());
        got.extend(p.feed(b"]\n\n: keep-alive\n\nevent: line\ndata: one\ndata: two\n\nevent: done\ndata: succeeded\n\n"));
        assert_eq!(
            got,
            vec![
                SseEvent {
                    event: "line".into(),
                    data: "TASK [a]".into()
                },
                SseEvent {
                    event: "line".into(),
                    data: "one\ntwo".into()
                },
                SseEvent {
                    event: "done".into(),
                    data: "succeeded".into()
                },
            ]
        );
    }

    #[test]
    fn default_event_name_and_crlf() {
        let mut p = Parser::new();
        let got = p.feed(b"data:x\r\n\r\n");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].event, "message");
        assert_eq!(got[0].data, "x");
    }
}
