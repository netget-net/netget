//! NMEA 0183 sentences a handler supplies: checked, completed with their checksum, and read
//! into the TPV and SKY reports gpsd would derive from the same receiver output.
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};

/// NMEA 0183's own limit: `$` through the checksum, without CR LF.
pub const MAX_SENTENCE_LEN: usize = 82;
/// Sentences one handler answer may carry.
pub const MAX_SENTENCES: usize = 16;
/// Satellites a SKY report may list.
pub const MAX_SATELLITES: usize = 64;
/// gpsd's own conversion factor.
const KNOTS_TO_MPS: f64 = 0.514_444_44;
const KMPH_TO_MPS: f64 = 1.0 / 3.6;

/// The XOR of every byte between `$` and `*`.
pub fn checksum(body: &str) -> u8 {
    body.bytes().fold(0, |a, b| a ^ b)
}

/// One sentence as a handler gave it, checked and returned with its checksum (`$body*HH`).
/// The checksum may be left off and is then computed; one that is given must be right.
pub fn normalize(raw: &str) -> Result<String> {
    ensure!(
        raw.bytes().all(|b| (b' '..=b'~').contains(&b)),
        "a sentence is printable ASCII"
    );
    let rest = raw.strip_prefix('$').context("a sentence starts with $")?;
    let (body, given) = match rest.split_once('*') {
        Some((body, sum)) => (body, Some(sum)),
        None => (rest, None),
    };
    ensure!(!body.contains('$'), "one sentence per string");
    let sum = checksum(body);
    if let Some(given) = given {
        ensure!(
            given.len() == 2 && given.bytes().all(|b| b.is_ascii_hexdigit()),
            "the checksum after * is two hex digits"
        );
        ensure!(
            u8::from_str_radix(given, 16)? == sum,
            "checksum {given} does not match the sentence (its checksum is {sum:02X})"
        );
    }
    let address = body.split(',').next().unwrap_or_default();
    ensure!(
        (3..=6).contains(&address.len())
            && address
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
        "a sentence starts with its talker and type, such as GPRMC"
    );
    let text = format!("${body}*{sum:02X}");
    ensure!(
        text.len() <= MAX_SENTENCE_LEN,
        "a sentence is at most {MAX_SENTENCE_LEN} characters with its checksum"
    );
    Ok(text)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Satellite {
    pub prn: u16,
    pub el: i64,
    pub az: i64,
    pub ss: f64,
}

/// What the receiver reported, as gpsd keeps it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fix {
    /// The sentences, checksums included, for NMEA watchers.
    pub sentences: Vec<String>,
    /// 1 no fix, 2 two-dimensional, 3 three-dimensional.
    pub mode: u8,
    pub time: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub alt_msl: Option<f64>,
    pub geoid_sep: Option<f64>,
    pub speed: Option<f64>,
    pub track: Option<f64>,
    pub dgps: bool,
    pub satellites: Vec<Satellite>,
    pub used: Vec<u16>,
    pub pdop: Option<f64>,
    pub hdop: Option<f64>,
    pub vdop: Option<f64>,
    /// A GSA or GSV sentence described the sky, so a SKY report follows each TPV.
    pub has_sky: bool,
}

fn number(field: &str) -> Result<Option<f64>> {
    if field.is_empty() {
        return Ok(None);
    }
    let value: f64 = field
        .parse()
        .ok()
        .with_context(|| format!("{field} is not a number"))?;
    ensure!(value.is_finite(), "{field} is not a finite number");
    Ok(Some(value))
}

fn integer(field: &str) -> Result<Option<i64>> {
    if field.is_empty() {
        return Ok(None);
    }
    field
        .parse()
        .ok()
        .map(Some)
        .with_context(|| format!("{field} is not a whole number"))
}

/// `hhmmss` with optional fractional seconds, as (hours, minutes, seconds, milliseconds).
fn time_of_day(field: &str) -> Result<Option<(u32, u32, u32, u32)>> {
    if field.is_empty() {
        return Ok(None);
    }
    let (whole, fraction) = field.split_once('.').unwrap_or((field, ""));
    ensure!(
        whole.len() == 6
            && whole.bytes().all(|b| b.is_ascii_digit())
            && fraction.bytes().all(|b| b.is_ascii_digit()),
        "time {field} is not hhmmss.ss"
    );
    let part = |i: usize| whole[i..i + 2].parse::<u32>().unwrap_or(99);
    let (h, m, s) = (part(0), part(2), part(4));
    ensure!(h < 24 && m < 60 && s <= 60, "time {field} is out of range");
    let millis: String = fraction
        .chars()
        .chain(std::iter::repeat('0'))
        .take(3)
        .collect();
    let millis = millis.parse::<u32>().unwrap_or(0);
    Ok(Some((h, m, s, millis)))
}

/// `ddmmyy`, as (year, month, day).
fn date(field: &str) -> Result<Option<(i32, u32, u32)>> {
    if field.is_empty() {
        return Ok(None);
    }
    ensure!(
        field.len() == 6 && field.bytes().all(|b| b.is_ascii_digit()),
        "date {field} is not ddmmyy"
    );
    let part = |i: usize| field[i..i + 2].parse::<u32>().unwrap_or(0);
    let yy = part(4) as i32;
    // The two-digit year: 80-99 is the last century, as receivers of that age mean it.
    let year = if yy >= 80 { 1900 + yy } else { 2000 + yy };
    ensure!(
        chrono::NaiveDate::from_ymd_opt(year, part(2), part(0)).is_some(),
        "date {field} is not a calendar date"
    );
    Ok(Some((year, part(2), part(0))))
}

/// `ddmm.mmmm` (or `dddmm.mmmm`) and its hemisphere, as signed degrees.
fn coordinate(value: &str, hemisphere: &str, limit: f64, signs: [&str; 2]) -> Result<f64> {
    let raw = number(value)?.context("a position has both coordinates")?;
    ensure!(
        raw >= 0.0,
        "{value} is negative; the hemisphere carries the sign"
    );
    let degrees = (raw / 100.0).floor();
    let minutes = raw - degrees * 100.0;
    ensure!(minutes < 60.0, "{value} has 60 or more minutes");
    let result = degrees + minutes / 60.0;
    ensure!(result <= limit, "{value} is beyond {limit} degrees");
    match hemisphere {
        h if h == signs[0] => Ok(result),
        h if h == signs[1] => Ok(-result),
        other => bail!("hemisphere {other:?} is not {} or {}", signs[0], signs[1]),
    }
}

fn position(fix: &mut Fix, lat: &str, ns: &str, lon: &str, ew: &str) -> Result<()> {
    if lat.is_empty() && lon.is_empty() {
        return Ok(());
    }
    fix.lat = Some(coordinate(lat, ns, 90.0, ["N", "S"])?);
    fix.lon = Some(coordinate(lon, ew, 180.0, ["E", "W"])?);
    Ok(())
}

fn round(value: f64, places: i32) -> f64 {
    let scale = 10f64.powi(places);
    (value * scale).round() / scale
}

impl Fix {
    /// The receiver has no fix.
    pub fn none() -> Self {
        Self {
            mode: 1,
            ..Self::default()
        }
    }

    /// Read a handler's sentences. Any malformed sentence refuses the whole answer.
    pub fn parse(raw: &[String]) -> Result<Self> {
        ensure!(
            !raw.is_empty() && raw.len() <= MAX_SENTENCES,
            "give 1 to {MAX_SENTENCES} sentences"
        );
        let mut fix = Fix::default();
        let (mut rmc_valid, mut rmc_time, mut gga_time, mut day) = (None, None, None, None);
        let (mut quality, mut gsa_mode) = (None, None);
        let (mut vtg_track, mut vtg_speed) = (None, None);
        for (index, sentence) in raw.iter().enumerate() {
            let text = normalize(sentence).with_context(|| format!("sentence {}", index + 1))?;
            let body = &text[1..text.len() - 3];
            let fields: Vec<&str> = body.split(',').collect();
            let field = |n: usize| fields.get(n).copied().unwrap_or("");
            let address = fields[0];
            let kind = if address.len() == 5 && !address.starts_with('P') {
                &address[2..]
            } else {
                ""
            };
            match kind {
                "RMC" => {
                    ensure!(fields.len() >= 10, "RMC has at least 10 fields");
                    rmc_time = time_of_day(field(1))?;
                    rmc_valid = Some(match field(2) {
                        "A" => true,
                        "V" => false,
                        other => bail!("RMC status {other:?} is not A or V"),
                    });
                    position(&mut fix, field(3), field(4), field(5), field(6))?;
                    if let Some(knots) = number(field(7))? {
                        fix.speed = Some(knots * KNOTS_TO_MPS);
                    }
                    if let Some(track) = number(field(8))? {
                        fix.track = Some(track);
                    }
                    day = date(field(9))?;
                }
                "GGA" => {
                    ensure!(fields.len() >= 10, "GGA has at least 10 fields");
                    gga_time = time_of_day(field(1))?;
                    position(&mut fix, field(2), field(3), field(4), field(5))?;
                    let q = integer(field(6))?.unwrap_or(0);
                    ensure!((0..=9).contains(&q), "GGA quality {q} is not 0-9");
                    quality = Some(q);
                    if fix.hdop.is_none() {
                        fix.hdop = number(field(8))?;
                    }
                    fix.alt_msl = number(field(9))?;
                    fix.geoid_sep = number(field(11))?;
                }
                "GSA" => {
                    ensure!(fields.len() >= 18, "GSA has at least 18 fields");
                    let mode = integer(field(2))?.context("GSA gives the fix mode")?;
                    ensure!((1..=3).contains(&mode), "GSA fix mode {mode} is not 1-3");
                    gsa_mode = Some(mode as u8);
                    for n in 3..15 {
                        if let Some(prn) = integer(field(n))? {
                            ensure!((1..=999).contains(&prn), "PRN {prn} is out of range");
                            fix.used.push(prn as u16);
                        }
                    }
                    fix.pdop = number(field(15))?;
                    fix.hdop = number(field(16))?.or(fix.hdop);
                    fix.vdop = number(field(17))?;
                    fix.has_sky = true;
                }
                "GSV" => {
                    ensure!(fields.len() >= 4, "GSV has at least 4 fields");
                    // Four fields a satellite; NMEA 4.1 appends a lone signal id.
                    for satellite in fields[4..].chunks(4).filter(|s| s.len() == 4) {
                        let Some(prn) = integer(satellite[0])? else {
                            continue;
                        };
                        ensure!((1..=999).contains(&prn), "PRN {prn} is out of range");
                        ensure!(
                            fix.satellites.len() < MAX_SATELLITES,
                            "at most {MAX_SATELLITES} satellites"
                        );
                        let el = integer(satellite[1])?.unwrap_or(0);
                        let az = integer(satellite[2])?.unwrap_or(0);
                        ensure!((-90..=90).contains(&el), "elevation {el} is out of range");
                        ensure!((0..=359).contains(&az), "azimuth {az} is out of range");
                        let ss = number(satellite[3])?.unwrap_or(0.0);
                        ensure!((0.0..=99.0).contains(&ss), "SNR {ss} is out of range");
                        fix.satellites.retain(|s| s.prn != prn as u16);
                        fix.satellites.push(Satellite {
                            prn: prn as u16,
                            el,
                            az,
                            ss,
                        });
                    }
                    fix.has_sky = true;
                }
                "VTG" => {
                    vtg_track = number(field(1))?;
                    vtg_speed = match number(field(5))? {
                        Some(knots) => Some(knots * KNOTS_TO_MPS),
                        None => number(field(7))?.map(|kmph| kmph * KMPH_TO_MPS),
                    };
                }
                // Anything else is relayed to NMEA watchers and read no further.
                _ => {}
            }
            fix.sentences.push(text);
        }
        if fix.track.is_none() {
            fix.track = vtg_track;
        }
        if fix.speed.is_none() {
            fix.speed = vtg_speed;
        }
        if let (Some((year, month, d)), Some((h, m, s, ms))) = (day, rmc_time.or(gga_time)) {
            fix.time = Some(format!(
                "{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z"
            ));
        }
        fix.dgps = quality == Some(2);
        fix.mode = match gsa_mode {
            Some(mode) => mode,
            None if quality.unwrap_or(0) > 0 => {
                if fix.alt_msl.is_some() {
                    3
                } else {
                    2
                }
            }
            None if rmc_valid == Some(true) => 2,
            None => 1,
        };
        Ok(fix)
    }

    /// The TPV report's fields, without its class.
    pub fn tpv(&self, device: &str) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("device".into(), json!(device));
        out.insert("mode".into(), json!(self.mode));
        if let Some(time) = &self.time {
            out.insert("time".into(), json!(time));
        }
        if self.mode >= 2 {
            if let (Some(lat), Some(lon)) = (self.lat, self.lon) {
                out.insert("lat".into(), json!(round(lat, 9)));
                out.insert("lon".into(), json!(round(lon, 9)));
            }
            if let Some(speed) = self.speed {
                out.insert("speed".into(), json!(round(speed, 3)));
            }
            if let Some(track) = self.track {
                out.insert("track".into(), json!(round(track, 4)));
            }
            if self.dgps {
                out.insert("status".into(), json!(2));
            }
        }
        if self.mode >= 3 {
            if let Some(msl) = self.alt_msl {
                out.insert("altMSL".into(), json!(round(msl, 3)));
                // `alt` is what gpsd before 3.20 sent, and clients still read it.
                out.insert("alt".into(), json!(round(msl, 3)));
                if let Some(separation) = self.geoid_sep {
                    out.insert("altHAE".into(), json!(round(msl + separation, 3)));
                    out.insert("geoidSep".into(), json!(round(separation, 3)));
                }
            }
        }
        out
    }

    /// The SKY report's fields, without its class.
    pub fn sky(&self, device: &str) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("device".into(), json!(device));
        let satellites: Vec<Value> = self
            .satellites
            .iter()
            .map(|s| {
                // Every key, as gpsd 3.19 sent them: older clients index each one.
                json!({"PRN": s.prn, "el": s.el, "az": s.az, "ss": s.ss, "used": self.used.contains(&s.prn)})
            })
            .collect();
        let used = self
            .satellites
            .iter()
            .filter(|s| self.used.contains(&s.prn))
            .count();
        out.insert("nSat".into(), json!(satellites.len()));
        out.insert("uSat".into(), json!(used));
        out.insert("satellites".into(), Value::Array(satellites));
        for (key, value) in [
            ("pdop", self.pdop),
            ("hdop", self.hdop),
            ("vdop", self.vdop),
        ] {
            if let Some(value) = value {
                out.insert(key.into(), json!(round(value, 2)));
            }
        }
        out
    }
}
