//! The register layout of the architecture a GDB stub claims to be: the `target.xml` served
//! over `qXfer:features:read`, and the conversion between named values and the
//! target-byte-order hex of the `g`/`G`/`p`/`P` packets. Both layouts are the core feature
//! gdb requires for the architecture and nothing more.
use anyhow::{bail, ensure, Context, Result};
use serde_json::{Map, Value};

pub const DEFAULT_ARCHITECTURE: &str = "x86_64";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

pub struct Reg {
    pub name: &'static str,
    pub bits: usize,
    /// The `type` attribute in the target description.
    pub kind: &'static str,
}

const fn reg(name: &'static str, bits: usize, kind: &'static str) -> Reg {
    Reg { name, bits, kind }
}

/// `org.gnu.gdb.i386.core` for amd64: gdb refuses the description without all forty.
static X86_64: [Reg; 40] = [
    reg("rax", 64, "int64"),
    reg("rbx", 64, "int64"),
    reg("rcx", 64, "int64"),
    reg("rdx", 64, "int64"),
    reg("rsi", 64, "int64"),
    reg("rdi", 64, "int64"),
    reg("rbp", 64, "data_ptr"),
    reg("rsp", 64, "data_ptr"),
    reg("r8", 64, "int64"),
    reg("r9", 64, "int64"),
    reg("r10", 64, "int64"),
    reg("r11", 64, "int64"),
    reg("r12", 64, "int64"),
    reg("r13", 64, "int64"),
    reg("r14", 64, "int64"),
    reg("r15", 64, "int64"),
    reg("rip", 64, "code_ptr"),
    reg("eflags", 32, "int32"),
    reg("cs", 32, "int32"),
    reg("ss", 32, "int32"),
    reg("ds", 32, "int32"),
    reg("es", 32, "int32"),
    reg("fs", 32, "int32"),
    reg("gs", 32, "int32"),
    reg("st0", 80, "i387_ext"),
    reg("st1", 80, "i387_ext"),
    reg("st2", 80, "i387_ext"),
    reg("st3", 80, "i387_ext"),
    reg("st4", 80, "i387_ext"),
    reg("st5", 80, "i387_ext"),
    reg("st6", 80, "i387_ext"),
    reg("st7", 80, "i387_ext"),
    reg("fctrl", 32, "int"),
    reg("fstat", 32, "int"),
    reg("ftag", 32, "int"),
    reg("fiseg", 32, "int"),
    reg("fioff", 32, "int"),
    reg("foseg", 32, "int"),
    reg("fooff", 32, "int"),
    reg("fop", 32, "int"),
];

/// `org.gnu.gdb.aarch64.core`.
static AARCH64: [Reg; 34] = [
    reg("x0", 64, "int64"),
    reg("x1", 64, "int64"),
    reg("x2", 64, "int64"),
    reg("x3", 64, "int64"),
    reg("x4", 64, "int64"),
    reg("x5", 64, "int64"),
    reg("x6", 64, "int64"),
    reg("x7", 64, "int64"),
    reg("x8", 64, "int64"),
    reg("x9", 64, "int64"),
    reg("x10", 64, "int64"),
    reg("x11", 64, "int64"),
    reg("x12", 64, "int64"),
    reg("x13", 64, "int64"),
    reg("x14", 64, "int64"),
    reg("x15", 64, "int64"),
    reg("x16", 64, "int64"),
    reg("x17", 64, "int64"),
    reg("x18", 64, "int64"),
    reg("x19", 64, "int64"),
    reg("x20", 64, "int64"),
    reg("x21", 64, "int64"),
    reg("x22", 64, "int64"),
    reg("x23", 64, "int64"),
    reg("x24", 64, "int64"),
    reg("x25", 64, "int64"),
    reg("x26", 64, "int64"),
    reg("x27", 64, "int64"),
    reg("x28", 64, "int64"),
    reg("x29", 64, "int64"),
    reg("x30", 64, "int64"),
    reg("sp", 64, "data_ptr"),
    reg("pc", 64, "code_ptr"),
    reg("cpsr", 32, "int32"),
];

/// One register's value in target byte order (little-endian for both layouts), or `None`
/// where the handler gave none: the wire then says "unavailable" (`xx`), never zero.
pub type Values = Vec<Option<Vec<u8>>>;

impl Arch {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    pub fn registers(self) -> &'static [Reg] {
        match self {
            Self::X86_64 => &X86_64,
            Self::Aarch64 => &AARCH64,
        }
    }

    pub fn register_names(self) -> Vec<&'static str> {
        self.registers().iter().map(|r| r.name).collect()
    }

    /// The index of a register, by its own name or by `pc`, `sp`, `fp`, `lr` or `flags`.
    pub fn index(self, name: &str) -> Option<usize> {
        let name = match (self, name) {
            (Self::X86_64, "pc") => "rip",
            (Self::X86_64, "sp") => "rsp",
            (Self::X86_64, "fp") => "rbp",
            (Self::X86_64, "flags") => "eflags",
            (Self::Aarch64, "fp") => "x29",
            (Self::Aarch64, "lr") => "x30",
            (Self::Aarch64, "flags") => "cpsr",
            (_, other) => other,
        };
        self.registers().iter().position(|r| r.name == name)
    }

    pub fn target_xml(self) -> String {
        let (architecture, feature) = match self {
            Self::X86_64 => ("i386:x86-64", "org.gnu.gdb.i386.core"),
            Self::Aarch64 => ("aarch64", "org.gnu.gdb.aarch64.core"),
        };
        let mut xml = format!(
            "<?xml version=\"1.0\"?>\n<!DOCTYPE target SYSTEM \"gdb-target.dtd\">\n<target version=\"1.0\">\n<architecture>{architecture}</architecture>\n<feature name=\"{feature}\">\n"
        );
        for r in self.registers() {
            xml.push_str(&format!(
                "<reg name=\"{}\" bitsize=\"{}\" type=\"{}\"/>\n",
                r.name, r.bits, r.kind
            ));
        }
        xml.push_str("</feature>\n</target>\n");
        xml
    }

    /// Named values from a handler (`{"rip": "0x401000", "rax": 60}`) laid out by register
    /// number. A name the layout does not have, or a value wider than its register, is an
    /// error rather than something to drop.
    pub fn values_from_json(self, registers: &Map<String, Value>) -> Result<Values> {
        let layout = self.registers();
        let mut values: Values = vec![None; layout.len()];
        for (name, value) in registers {
            let index = self
                .index(name)
                .with_context(|| format!("{} has no register named {name}", self.name()))?;
            values[index] = Some(
                value_bytes(value, layout[index].bits / 8)
                    .with_context(|| format!("register {name}"))?,
            );
        }
        Ok(values)
    }

    /// The `g` reply: every register in order, `xx` per byte where there is no value.
    pub fn encode_all(self, values: &Values) -> String {
        (0..self.registers().len())
            .map(|i| self.encode_one(values, i))
            .collect()
    }

    pub fn encode_one(self, values: &Values, index: usize) -> String {
        match values.get(index).and_then(Option::as_ref) {
            Some(bytes) => hex::encode(bytes),
            None => "xx".repeat(self.registers()[index].bits / 8),
        }
    }

    /// A `G` payload as named values. Registers the debugger marked unavailable are left out.
    pub fn decode_all(self, text: &[u8]) -> Result<Map<String, Value>> {
        let mut out = Map::new();
        let mut at = 0;
        for r in self.registers() {
            let digits = r.bits / 4;
            let field = text
                .get(at..at + digits)
                .context("register block is shorter than the layout")?;
            at += digits;
            if field.iter().all(|b| *b == b'x') {
                continue;
            }
            out.insert(r.name.into(), Value::String(value_text(field)?));
        }
        ensure!(at == text.len(), "register block is longer than the layout");
        Ok(out)
    }

    /// One `P` value as a named value.
    pub fn decode_one(self, index: usize, text: &[u8]) -> Result<(&'static str, Value)> {
        let r = self
            .registers()
            .get(index)
            .with_context(|| format!("no register {index}"))?;
        ensure!(text.len() == r.bits / 4, "value is not {} bits", r.bits);
        Ok((r.name, Value::String(value_text(text)?)))
    }
}

/// A handler's value as `width` little-endian bytes: a non-negative JSON integer, a decimal
/// string, or a `0x` hex string of any width up to the register's.
pub fn value_bytes(value: &Value, width: usize) -> Result<Vec<u8>> {
    let digits = match value {
        Value::Number(n) => format!("{:x}", n.as_u64().context("not a non-negative integer")?),
        Value::String(s) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(hex) => hex.to_string(),
            None => format!(
                "{:x}",
                s.parse::<u64>()
                    .context("a string value is 0x-prefixed hex or decimal")?
            ),
        },
        _ => bail!("a register value is a number or a string"),
    };
    ensure!(
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "not a hex number"
    );
    let digits = digits.trim_start_matches('0');
    ensure!(
        digits.len() <= width * 2,
        "value does not fit {} bits",
        width * 8
    );
    let padded = format!("{digits:0>len$}", len = width * 2);
    let mut bytes = hex::decode(padded)?;
    bytes.reverse();
    Ok(bytes)
}

/// Little-endian hex from the wire as a `0x` number.
pub fn value_text(field: &[u8]) -> Result<String> {
    let mut bytes = hex::decode(field).context("register value is not hex")?;
    bytes.reverse();
    let digits = hex::encode(bytes);
    let trimmed = digits.trim_start_matches('0');
    Ok(format!(
        "0x{}",
        if trimmed.is_empty() { "0" } else { trimmed }
    ))
}
