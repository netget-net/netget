//! A one-page PDF of plain text: what a scan "contains" when the handler describes the page
//! in words. Hand-written PDF 1.4 with the standard Helvetica font, a single uncompressed
//! content stream and an exact cross-reference table.

/// Characters per rendered line before it wraps.
pub const LINE_CHARS: usize = 90;
/// Lines that fit on a page; the rest of the text is not drawn.
pub const MAX_LINES: usize = 200;

/// Escape one line for a PDF string literal. Only printable ASCII is drawn; anything else
/// becomes `?`, since the standard font's encoding is not Unicode.
fn literal(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + 2);
    for c in line.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            '\t' => out.push(' '),
            _ => out.push('?'),
        }
    }
    out
}

/// The text broken into lines of at most [`LINE_CHARS`] characters, at most [`MAX_LINES`].
pub fn lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let chars: Vec<char> = raw.chars().collect();
        if chars.is_empty() {
            out.push(String::new());
        }
        for chunk in chars.chunks(LINE_CHARS) {
            out.push(chunk.iter().collect());
        }
        if out.len() >= MAX_LINES {
            out.truncate(MAX_LINES);
            break;
        }
    }
    out
}

/// A PDF page `width_pt` × `height_pt` points carrying `text` from the top-left margin.
pub fn render(text: &str, width_pt: u64, height_pt: u64) -> Vec<u8> {
    let width_pt = width_pt.max(72);
    let height_pt = height_pt.max(72);
    let size = if height_pt < 300 { 8 } else { 11 };
    let leading = size + 3;
    let top = height_pt.saturating_sub(36 + size);
    let mut content = format!("BT\n/F1 {size} Tf\n{leading} TL\n36 {top} Td\n");
    for (i, line) in lines(text).iter().enumerate() {
        if i > 0 {
            content.push_str("T*\n");
        }
        content.push_str(&format!("({}) Tj\n", literal(line)));
    }
    content.push_str("ET\n");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width_pt} {height_pt}] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
        format!("<< /Length {} >>\nstream\n{content}endstream", content.len()),
    ];
    let mut pdf = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
    }
    let xref = pdf.len();
    // Each entry is exactly 20 bytes, the space before the newline included.
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for offset in offsets {
        table.push_str(&format!("{offset:010} 00000 n \n"));
    }
    pdf.extend_from_slice(table.as_bytes());
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    pdf
}

/// The text a PDF written by [`render`] (or any PDF with literal-string `Tj` operators in an
/// uncompressed stream) shows, one line per `Tj`. Empty for anything else, such as a PDF
/// whose streams are compressed: this reads what is trivially there, it is not a PDF parser.
pub fn extract_text(pdf: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(pdf);
    let mut out = String::new();
    let mut rest = text.as_ref();
    while let Some(open) = rest.find('(') {
        let after = &rest[open + 1..];
        let mut literal = String::new();
        let mut escaped = false;
        let mut end = None;
        for (i, c) in after.char_indices() {
            if escaped {
                literal.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == ')' {
                end = Some(i);
                break;
            } else {
                literal.push(c);
            }
        }
        let Some(end) = end else { break };
        let tail = after[end + 1..].trim_start();
        if tail.starts_with("Tj") {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&literal);
            if out.chars().count() >= max_chars {
                return crate::utils::sanitize::multiline(&out)
                    .chars()
                    .take(max_chars)
                    .collect();
            }
        }
        rest = &after[end + 1..];
    }
    crate::utils::sanitize::multiline(&out)
}
