//! A stub's target description (`target.xml` and the feature files it includes) reduced to
//! what the client needs: register names, numbers and sizes. The scan is flat - one pass over
//! the elements, no tree - so nesting depth costs nothing.
use anyhow::{ensure, Context, Result};
use quick_xml::events::Event;
use std::collections::HashMap;

/// Registers one description may list.
pub const MAX_REGISTERS: usize = 4096;

#[derive(Debug, Clone)]
struct Register {
    name: String,
    number: usize,
    bits: usize,
    /// lldb's `generic` attribute: pc, sp, fp, ra, flags.
    generic: Option<String>,
}

/// The registers a stub describes, in number order.
#[derive(Debug, Clone, Default)]
pub struct Registers {
    pub architecture: Option<String>,
    list: Vec<Register>,
}

enum Item {
    Register {
        name: String,
        bits: usize,
        number: Option<usize>,
        generic: Option<String>,
    },
    Include(String),
    Architecture(String),
}

fn scan(xml: &str) -> Result<Vec<Item>> {
    let mut reader = quick_xml::Reader::from_str(xml);
    let decoder = reader.decoder();
    let mut items = Vec::new();
    let mut in_architecture = false;
    loop {
        let event = reader.read_event().context("target description XML")?;
        match event {
            Event::Eof => break,
            Event::Start(e) | Event::Empty(e) => {
                let mut name = None;
                let mut bits = None;
                let mut number = None;
                let mut generic = None;
                let mut href = None;
                for attribute in e.attributes().flatten() {
                    let value = attribute
                        .decode_and_unescape_value(decoder)
                        .context("target description attribute")?
                        .into_owned();
                    match attribute.key.as_ref() {
                        b"name" => name = Some(value),
                        b"bitsize" => bits = value.parse::<usize>().ok(),
                        b"regnum" => number = value.parse::<usize>().ok(),
                        b"generic" => generic = Some(value),
                        b"href" => href = Some(value),
                        _ => {}
                    }
                }
                match e.name().as_ref() {
                    b"reg" => {
                        if let (Some(name), Some(bits)) = (name, bits) {
                            ensure!(
                                bits % 8 == 0 && (8..=65536).contains(&bits) && name.len() <= 64,
                                "register {name} has an unusable size or name"
                            );
                            items.push(Item::Register {
                                name,
                                bits,
                                number,
                                generic,
                            });
                        }
                    }
                    b"xi:include" => items.extend(href.map(Item::Include)),
                    b"architecture" => in_architecture = true,
                    _ => {}
                }
            }
            Event::Text(text) if in_architecture => {
                let text = text.unescape().context("architecture name")?;
                items.push(Item::Architecture(crate::utils::sanitize::token(
                    text.trim(),
                    64,
                )));
                in_architecture = false;
            }
            Event::End(_) => in_architecture = false,
            _ => {}
        }
        ensure!(
            items.len() <= MAX_REGISTERS,
            "target description lists more than {MAX_REGISTERS} items"
        );
    }
    Ok(items)
}

/// The files a description includes, in document order.
pub fn includes(xml: &str) -> Result<Vec<String>> {
    Ok(scan(xml)?
        .into_iter()
        .filter_map(|item| match item {
            Item::Include(href) => Some(href),
            _ => None,
        })
        .collect())
}

/// The register table of `main`, with each included file's registers where it is included.
/// Numbers run on from the previous register unless a `regnum` says otherwise, as gdb counts.
pub fn parse(main: &str, files: &HashMap<String, String>) -> Result<Registers> {
    let mut registers = Registers::default();
    let mut next = 0;
    let mut pending = Vec::new();
    for item in scan(main)? {
        match item {
            Item::Include(href) => {
                // An included file's own includes are not followed.
                if let Some(file) = files.get(&href) {
                    pending.extend(scan(file)?);
                }
            }
            other => pending.push(other),
        }
    }
    for item in pending {
        match item {
            Item::Architecture(name) => registers.architecture = Some(name),
            Item::Register {
                name,
                bits,
                number,
                generic,
            } => {
                let number = number.unwrap_or(next);
                ensure!(number < 65536, "register number {number} out of range");
                next = number + 1;
                registers.list.push(Register {
                    name,
                    number,
                    bits,
                    generic,
                });
                ensure!(
                    registers.list.len() <= MAX_REGISTERS,
                    "target description lists more than {MAX_REGISTERS} registers"
                );
            }
            Item::Include(_) => {}
        }
    }
    registers.list.sort_by_key(|r| r.number);
    Ok(registers)
}

impl Registers {
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    fn exact(&self, name: &str) -> Option<&Register> {
        self.list.iter().find(|r| r.name == name)
    }

    fn find(&self, name: &str) -> Option<&Register> {
        if let Some(found) = self.exact(name) {
            return Some(found);
        }
        // The generic names every architecture has, under whatever it calls them.
        let aliases: &[&str] = match name {
            "pc" => &["rip", "eip"],
            "sp" => &["rsp", "esp"],
            "fp" => &["rbp", "ebp", "x29"],
            _ => &[],
        };
        self.list
            .iter()
            .find(|r| r.generic.as_deref() == Some(name))
            .or_else(|| aliases.iter().find_map(|alias| self.exact(alias)))
    }

    /// The number of a register: by name, by a generic name (`pc`, `sp`, `fp`), or - when the
    /// stub described nothing - by `r<number>`.
    pub fn number(&self, name: &str) -> Option<usize> {
        if let Some(found) = self.find(name) {
            return Some(found.number);
        }
        if self.list.is_empty() {
            return name
                .strip_prefix('r')
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|n| *n < 65536);
        }
        None
    }

    pub fn name(&self, number: usize) -> Option<String> {
        self.list
            .iter()
            .find(|r| r.number == number)
            .map(|r| r.name.clone())
    }

    pub fn bits(&self, number: usize) -> Option<usize> {
        self.list
            .iter()
            .find(|r| r.number == number)
            .map(|r| r.bits)
    }

    pub fn names(&self, max: usize) -> Vec<String> {
        self.list.iter().take(max).map(|r| r.name.clone()).collect()
    }

    pub fn all(&self, max: usize) -> Vec<(String, usize)> {
        self.list
            .iter()
            .take(max)
            .map(|r| (r.name.clone(), r.number))
            .collect()
    }

    /// One register's hex digits within a `g` reply, which lays registers out in number order.
    pub fn slice<'a>(&self, number: usize, block: &'a [u8]) -> Option<&'a [u8]> {
        let mut at = 0;
        for register in &self.list {
            let digits = register.bits / 4;
            if register.number == number {
                return block.get(at..at + digits);
            }
            at += digits;
        }
        None
    }
}
