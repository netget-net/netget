//! The text of the documents a client has open on one connection.
//!
//! This is session state, not storage: it exists so an event can show the handler the line
//! under the cursor, it lives in the connection's task and it goes when the connection does.
//! It is bounded three ways — a document's size, the number of documents and
//! [`MAX_CACHE_BYTES`] for the connection as a whole — and a document that does not fit is
//! simply not held: its events say `document_known: false` and carry no text.
//!
//! Positions are LSP's default encoding: a zero-based line and a `character` counted in
//! UTF-16 code units. Lines end at `\n`, `\r\n` or `\r`.

use serde_json::Value;
use std::collections::HashMap;

/// Text one connection's cache may hold across all its documents.
pub const MAX_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// The longest document URI held.
pub const MAX_URI_BYTES: usize = 2048;
/// The longest language id held.
pub const MAX_LANGUAGE_ID_CHARS: usize = 64;
/// Content changes applied from one `didChange`.
pub const MAX_CHANGES_PER_NOTIFICATION: usize = 1000;

/// One open document.
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub language_id: String,
    pub version: i64,
    pub text: String,
}

/// Why a document is not (or no longer) held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The text is longer than `max_document_bytes`.
    DocumentTooLarge,
    /// `max_open_documents` are already open.
    TooManyDocuments,
    /// The connection's documents together would pass [`MAX_CACHE_BYTES`].
    CacheFull,
    /// The URI is longer than [`MAX_URI_BYTES`].
    UriTooLong,
    /// A change named a document that is not held.
    NotOpen,
    /// A change was not a `TextDocumentContentChangeEvent`, or there were too many.
    BadChange,
}

impl Refusal {
    pub fn describe(self) -> &'static str {
        match self {
            Self::DocumentTooLarge => "the document is larger than max_document_bytes",
            Self::TooManyDocuments => "max_open_documents are already open",
            Self::CacheFull => "the connection's document cache is full",
            Self::UriTooLong => "the document URI is too long",
            Self::NotOpen => "the document is not held",
            Self::BadChange => "the change is not a valid content change",
        }
    }
}

/// One connection's open documents.
pub struct Documents {
    documents: HashMap<String, Document>,
    bytes: usize,
    max_document_bytes: usize,
    max_documents: usize,
}

impl Documents {
    pub fn new(max_document_bytes: usize, max_documents: usize) -> Self {
        Self {
            documents: HashMap::new(),
            bytes: 0,
            max_document_bytes,
            max_documents,
        }
    }

    pub fn get(&self, uri: &str) -> Option<&Document> {
        self.documents.get(uri)
    }

    pub fn len(&self) -> usize {
        self.documents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.documents.is_empty()
    }

    /// Text held across every document.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// `textDocument/didOpen`. Opening a URI that is already open replaces it.
    pub fn open(
        &mut self,
        uri: &str,
        language_id: &str,
        version: i64,
        text: &str,
    ) -> Result<(), Refusal> {
        self.close(uri);
        if uri.len() > MAX_URI_BYTES {
            return Err(Refusal::UriTooLong);
        }
        if text.len() > self.max_document_bytes {
            return Err(Refusal::DocumentTooLarge);
        }
        if self.documents.len() >= self.max_documents {
            return Err(Refusal::TooManyDocuments);
        }
        if self.bytes + text.len() > MAX_CACHE_BYTES {
            return Err(Refusal::CacheFull);
        }
        self.bytes += text.len();
        self.documents.insert(
            uri.to_string(),
            Document {
                language_id: language_id.chars().take(MAX_LANGUAGE_ID_CHARS).collect(),
                version,
                text: text.to_string(),
            },
        );
        Ok(())
    }

    /// `textDocument/didChange`: apply `contentChanges` in order. A change with a `range`
    /// replaces that range; one without replaces the whole text.
    ///
    /// A document a change cannot be applied to is dropped rather than kept stale: text that
    /// no longer matches the editor's would put the wrong line in front of the handler.
    pub fn change(&mut self, uri: &str, version: i64, changes: &[Value]) -> Result<(), Refusal> {
        let Some(mut document) = self.documents.remove(uri) else {
            return Err(Refusal::NotOpen);
        };
        self.bytes -= document.text.len();
        if changes.len() > MAX_CHANGES_PER_NOTIFICATION {
            return Err(Refusal::BadChange);
        }
        for change in changes {
            let text = change
                .get("text")
                .and_then(Value::as_str)
                .ok_or(Refusal::BadChange)?;
            match change.get("range") {
                None | Some(Value::Null) => {
                    if text.len() > self.max_document_bytes {
                        return Err(Refusal::DocumentTooLarge);
                    }
                    document.text = text.to_string();
                }
                Some(range) => {
                    let (line, character, end_line, end_character) =
                        super::wire::range_corners(range).ok_or(Refusal::BadChange)?;
                    let start = document.offset(line, character);
                    let end = document.offset(end_line, end_character);
                    if start > end {
                        return Err(Refusal::BadChange);
                    }
                    if document.text.len() - (end - start) + text.len() > self.max_document_bytes {
                        return Err(Refusal::DocumentTooLarge);
                    }
                    document.text.replace_range(start..end, text);
                }
            }
        }
        if self.bytes + document.text.len() > MAX_CACHE_BYTES {
            return Err(Refusal::CacheFull);
        }
        document.version = version;
        self.bytes += document.text.len();
        self.documents.insert(uri.to_string(), document);
        Ok(())
    }

    /// `textDocument/didClose`.
    pub fn close(&mut self, uri: &str) {
        if let Some(document) = self.documents.remove(uri) {
            self.bytes -= document.text.len();
        }
    }
}

impl Document {
    /// Byte spans of every line, without its line ending. A text always has at least one
    /// line, and a trailing line ending is followed by an empty last line.
    fn line_spans(&self) -> Vec<(usize, usize)> {
        let bytes = self.text.as_bytes();
        let mut spans = Vec::new();
        let mut start = 0;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\n' => {
                    spans.push((start, i));
                    start = i + 1;
                }
                b'\r' => {
                    spans.push((start, i));
                    if bytes.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    start = i + 1;
                }
                _ => {}
            }
            i += 1;
        }
        spans.push((start, bytes.len()));
        spans
    }

    pub fn line_count(&self) -> usize {
        self.line_spans().len()
    }

    /// The text of line `line`, without its line ending.
    pub fn line(&self, line: u32) -> Option<&str> {
        let (start, end) = *self.line_spans().get(line as usize)?;
        Some(&self.text[start..end])
    }

    /// Lines `first..=last` that exist, each with its number.
    pub fn lines(&self, first: u32, last: u32) -> Vec<(u32, &str)> {
        let spans = self.line_spans();
        (first..=last)
            .filter_map(|n| {
                let (start, end) = *spans.get(n as usize)?;
                Some((n, &self.text[start..end]))
            })
            .collect()
    }

    /// The byte offset of a position, clamped as the specification says: a line past the end
    /// is the end of the text, and a character past the end of its line is the end of that
    /// line. A character inside a surrogate pair is the start of that code point.
    pub fn offset(&self, line: u32, character: u32) -> usize {
        match self.line_spans().get(line as usize) {
            Some(&(start, end)) => start + utf16_to_byte(&self.text[start..end], character),
            None => self.text.len(),
        }
    }

    /// The position just past the last character.
    pub fn end_position(&self) -> (u32, u32) {
        let spans = self.line_spans();
        let (start, end) = spans[spans.len() - 1];
        (
            (spans.len() - 1) as u32,
            utf16_len(&self.text[start..end]),
        )
    }
}

/// A string's length in UTF-16 code units.
pub fn utf16_len(s: &str) -> u32 {
    s.chars().map(|c| c.len_utf16() as u32).sum()
}

/// The byte offset in `line` of UTF-16 column `character`, clamped to the line.
pub fn utf16_to_byte(line: &str, character: u32) -> usize {
    let mut units = 0u32;
    for (offset, c) in line.char_indices() {
        if units + c.len_utf16() as u32 > character {
            return offset;
        }
        units += c.len_utf16() as u32;
    }
    line.len()
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The identifier touching UTF-16 column `character` of `line` (letters, digits and `_`),
/// or the empty string when the position touches none.
pub fn word_at(line: &str, character: u32) -> &str {
    let at = utf16_to_byte(line, character);
    let start = line[..at]
        .char_indices()
        .rev()
        .take_while(|(_, c)| is_word(*c))
        .last()
        .map_or(at, |(i, _)| i);
    let end = line[at..]
        .char_indices()
        .find(|(_, c)| !is_word(*c))
        .map_or(line.len(), |(i, _)| at + i);
    &line[start..end]
}

/// The UTF-16 column where `needle` first appears in `line` at or after column `from`.
pub fn column_of(line: &str, needle: &str, from: u32) -> Option<u32> {
    if needle.is_empty() {
        return None;
    }
    let start = utf16_to_byte(line, from);
    let found = start + line[start..].find(needle)?;
    Some(utf16_len(&line[..found]))
}
