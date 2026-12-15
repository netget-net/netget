//! eSCL's XML: a bounded element tree (shared with the client), the documents the scanner
//! serves (capabilities, status, image info) and the `ScanSettings` a client posts.
use anyhow::{bail, ensure, Context, Result};
use quick_xml::escape::escape;
use quick_xml::events::Event as XmlEvent;
use serde_json::{json, Map, Value};

pub const SCAN_NS: &str = "http://schemas.hp.com/imaging/escl/2011/05/03";
pub const PWG_NS: &str = "http://www.pwg.org/schemas/2010/12/sm";
/// The eSCL version this scanner speaks and a client announces.
pub const VERSION: &str = "2.63";
/// Elements one document may nest: real eSCL documents are five deep.
pub const MAX_DEPTH: usize = 16;
/// Elements one document may hold: a capabilities document has a few hundred.
pub const MAX_ELEMENTS: usize = 4096;

/// One element: its local name (namespace prefix dropped), its text and its children.
#[derive(Debug, Default, Clone)]
pub struct Element {
    pub name: String,
    pub text: String,
    pub children: Vec<Element>,
}

impl Element {
    /// The first child with this local name.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Every child with this local name.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// The trimmed text of the element at this path of local names, if there is one.
    pub fn text_at(&self, path: &[&str]) -> Option<String> {
        let mut at = self;
        for name in path {
            at = at.child(name)?;
        }
        let text = at.text.trim();
        (!text.is_empty()).then(|| text.to_string())
    }

    /// Every element at this path, the last step matching any number of siblings.
    pub fn find_all<'a>(&'a self, path: &[&'a str]) -> Vec<&'a Element> {
        let Some((last, parents)) = path.split_last() else {
            return vec![self];
        };
        let mut out = Vec::new();
        for parent in self.find_all(parents) {
            out.extend(parent.all(last));
        }
        out
    }
}

fn local(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    name.rsplit(':').next().unwrap_or_default().to_string()
}

/// Parse a document into its root element, refusing more than `max_bytes`, deeper nesting
/// than [`MAX_DEPTH`], more than [`MAX_ELEMENTS`] elements and any DOCTYPE.
pub fn parse(xml: &[u8], max_bytes: usize) -> Result<Element> {
    ensure!(
        xml.len() <= max_bytes,
        "document larger than {max_bytes} bytes"
    );
    let mut reader = quick_xml::Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<Element> = vec![Element::default()];
    let mut count = 0usize;
    let mut buf = Vec::new();
    loop {
        let ev = reader
            .read_event_into(&mut buf)
            .context("the document is not well-formed XML")?;
        let empty = matches!(ev, XmlEvent::Empty(_));
        match ev {
            XmlEvent::Start(e) | XmlEvent::Empty(e) => {
                count += 1;
                ensure!(count <= MAX_ELEMENTS, "more than {MAX_ELEMENTS} elements");
                // The stack holds a synthetic root, so its length is the depth of the new one.
                ensure!(stack.len() <= MAX_DEPTH, "nested deeper than {MAX_DEPTH}");
                let el = Element {
                    name: local(e.name().as_ref()),
                    ..Default::default()
                };
                if empty {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(el);
                    }
                } else {
                    stack.push(el);
                }
            }
            XmlEvent::End(_) => {
                ensure!(stack.len() > 1, "an end tag with nothing open");
                let el = stack.pop().unwrap_or_default();
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(el);
                }
            }
            XmlEvent::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text
                        .push_str(&t.unescape().context("bad character reference")?);
                }
            }
            XmlEvent::CData(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&String::from_utf8_lossy(&t));
                }
            }
            XmlEvent::DocType(_) => bail!("a DOCTYPE is not allowed in an eSCL document"),
            XmlEvent::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    ensure!(stack.len() == 1, "the document ends inside an element");
    stack
        .pop()
        .unwrap_or_default()
        .children
        .into_iter()
        .next()
        .context("an empty document")
}

/// Formats a `ScanSettings` may ask for, the ones this scanner advertises.
pub const DOCUMENT_FORMATS: [&str; 3] = ["application/pdf", "image/jpeg", "image/png"];
pub const COLOR_MODES: [&str; 3] = ["BlackAndWhite1", "Grayscale8", "RGB24"];
pub const RESOLUTIONS: [u64; 4] = [75, 150, 300, 600];
pub const INPUT_SOURCES: [&str; 2] = ["Platen", "Feeder"];
pub const INTENTS: [&str; 4] = ["Document", "TextAndGraphic", "Photo", "Preview"];
/// The platen, in three-hundredths of an inch: US Letter and A4 both fit.
pub const MAX_WIDTH: u64 = 2550;
pub const MAX_HEIGHT: u64 = 3508;
pub const MIN_SIZE: u64 = 16;

/// What the capabilities document says about this scanner.
pub struct Scanner<'a> {
    pub make_and_model: &'a str,
    pub serial_number: &'a str,
    pub uuid: &'a str,
    pub adf: bool,
}

fn source_caps(tag: &str) -> String {
    let modes: String = COLOR_MODES
        .iter()
        .map(|m| format!("<scan:ColorMode>{m}</scan:ColorMode>"))
        .collect();
    let formats: String = DOCUMENT_FORMATS
        .iter()
        .map(|f| format!("<pwg:DocumentFormat>{f}</pwg:DocumentFormat><scan:DocumentFormatExt>{f}</scan:DocumentFormatExt>"))
        .collect();
    let resolutions: String = RESOLUTIONS
        .iter()
        .map(|r| format!("<scan:DiscreteResolution><scan:XResolution>{r}</scan:XResolution><scan:YResolution>{r}</scan:YResolution></scan:DiscreteResolution>"))
        .collect();
    let intents: String = INTENTS
        .iter()
        .map(|i| format!("<scan:Intent>{i}</scan:Intent>"))
        .collect();
    format!(
        "<scan:{tag}><scan:MinWidth>{MIN_SIZE}</scan:MinWidth><scan:MaxWidth>{MAX_WIDTH}</scan:MaxWidth>\
<scan:MinHeight>{MIN_SIZE}</scan:MinHeight><scan:MaxHeight>{MAX_HEIGHT}</scan:MaxHeight>\
<scan:MaxScanRegions>1</scan:MaxScanRegions><scan:SettingProfiles><scan:SettingProfile>\
<scan:ColorModes>{modes}</scan:ColorModes><scan:DocumentFormats>{formats}</scan:DocumentFormats>\
<scan:SupportedResolutions><scan:DiscreteResolutions>{resolutions}</scan:DiscreteResolutions></scan:SupportedResolutions>\
</scan:SettingProfile></scan:SettingProfiles><scan:SupportedIntents>{intents}</scan:SupportedIntents>\
<scan:MaxOpticalXResolution>600</scan:MaxOpticalXResolution><scan:MaxOpticalYResolution>600</scan:MaxOpticalYResolution>\
</scan:{tag}>"
    )
}

/// `GET /eSCL/ScannerCapabilities`.
pub fn capabilities(scanner: &Scanner<'_>) -> String {
    let adf = if scanner.adf {
        format!(
            "<scan:Adf><scan:AdfSimplexInputCaps>{}</scan:AdfSimplexInputCaps><scan:FeederCapacity>50</scan:FeederCapacity></scan:Adf>",
            inner(&source_caps("X"))
        )
    } else {
        String::new()
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan:ScannerCapabilities xmlns:scan=\"{SCAN_NS}\" xmlns:pwg=\"{PWG_NS}\">\
<pwg:Version>{VERSION}</pwg:Version><pwg:MakeAndModel>{}</pwg:MakeAndModel><pwg:SerialNumber>{}</pwg:SerialNumber>\
<scan:UUID>{}</scan:UUID><scan:Platen>{}</scan:Platen>{adf}</scan:ScannerCapabilities>\n",
        escape(scanner.make_and_model),
        escape(scanner.serial_number),
        escape(scanner.uuid),
        source_caps("PlatenInputCaps"),
    )
}

/// The content of a `<scan:X>…</scan:X>` wrapper, to reuse one source's caps under another name.
fn inner(wrapped: &str) -> &str {
    wrapped
        .strip_prefix("<scan:X>")
        .and_then(|s| s.strip_suffix("</scan:X>"))
        .unwrap_or(wrapped)
}

/// One job as `ScannerStatus` lists it.
pub struct JobInfo {
    pub id: String,
    pub age_secs: u64,
    pub images_completed: u64,
    pub state: &'static str,
    pub reason: &'static str,
}

/// `GET /eSCL/ScannerStatus`.
pub fn status(state: &str, adf_state: Option<&str>, jobs: &[JobInfo]) -> String {
    let jobs: String = jobs
        .iter()
        .map(|j| {
            format!(
                "<scan:JobInfo><pwg:JobUri>/eSCL/ScanJobs/{id}</pwg:JobUri><pwg:JobUuid>{id}</pwg:JobUuid>\
<scan:Age>{}</scan:Age><pwg:ImagesCompleted>{}</pwg:ImagesCompleted><pwg:ImagesToTransfer>{}</pwg:ImagesToTransfer>\
<pwg:JobState>{}</pwg:JobState><pwg:JobStateReasons><pwg:JobStateReason>{}</pwg:JobStateReason></pwg:JobStateReasons></scan:JobInfo>",
                j.age_secs,
                j.images_completed,
                u64::from(j.state == "Processing"),
                j.state,
                j.reason,
                id = j.id,
            )
        })
        .collect();
    let adf = adf_state
        .map(|s| format!("<scan:AdfState>{s}</scan:AdfState>"))
        .unwrap_or_default();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan:ScannerStatus xmlns:scan=\"{SCAN_NS}\" xmlns:pwg=\"{PWG_NS}\">\
<pwg:Version>{VERSION}</pwg:Version><pwg:State>{state}</pwg:State>{adf}<scan:Jobs>{jobs}</scan:Jobs></scan:ScannerStatus>\n"
    )
}

/// `GET /eSCL/ScanJobs/<id>/ScanImageInfo`.
pub fn image_info(id: &str, width: u64, height: u64, x_resolution: u64) -> String {
    // Width and height are in three-hundredths of an inch; the image's own are in pixels.
    let pixels_wide = width * x_resolution / 300;
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan:ScanImageInfo xmlns:scan=\"{SCAN_NS}\" xmlns:pwg=\"{PWG_NS}\">\
<pwg:JobUri>/eSCL/ScanJobs/{id}</pwg:JobUri><pwg:JobUuid>{id}</pwg:JobUuid>\
<scan:ActualWidth>{pixels_wide}</scan:ActualWidth><scan:ActualHeight>{}</scan:ActualHeight>\
<scan:ActualBytesPerLine>{}</scan:ActualBytesPerLine></scan:ScanImageInfo>\n",
        height * x_resolution / 300,
        pixels_wide * 3,
    )
}

fn one_of(value: Option<String>, allowed: &[&str], name: &str, default: &str) -> Result<String> {
    match value {
        None => Ok(default.to_string()),
        Some(v) => {
            ensure!(
                allowed.contains(&v.as_str()),
                "{name} must be one of {}",
                allowed.join(", ")
            );
            Ok(v)
        }
    }
}

fn number(value: Option<String>, name: &str) -> Result<Option<u64>> {
    value
        .map(|v| {
            v.parse::<u64>()
                .with_context(|| format!("{name} is not a number"))
        })
        .transpose()
}

/// A posted `ScanSettings`, as the fields of an `escl_scan_job` event. Every value is checked
/// against what the capabilities advertise; anything else is a 400 before any handler is asked.
pub fn scan_settings(root: &Element) -> Result<Map<String, Value>> {
    ensure!(
        root.name == "ScanSettings",
        "the body is a {}, not a ScanSettings",
        crate::utils::sanitize::token(&root.name, 64)
    );
    let input_source = one_of(
        root.text_at(&["InputSource"]),
        &INPUT_SOURCES,
        "InputSource",
        "Platen",
    )?;
    let color_mode = one_of(
        root.text_at(&["ColorMode"]),
        &COLOR_MODES,
        "ColorMode",
        "RGB24",
    )?;
    // DocumentFormatExt is what eSCL 2.x clients mean; DocumentFormat is the older field.
    let format = root
        .text_at(&["DocumentFormatExt"])
        .or_else(|| root.text_at(&["DocumentFormat"]));
    let document_format = one_of(
        format,
        &DOCUMENT_FORMATS,
        "DocumentFormat",
        "application/pdf",
    )?;
    let intent = one_of(root.text_at(&["Intent"]), &INTENTS, "Intent", "Document")?;
    let x_resolution = number(root.text_at(&["XResolution"]), "XResolution")?.unwrap_or(300);
    let y_resolution =
        number(root.text_at(&["YResolution"]), "YResolution")?.unwrap_or(x_resolution);
    for (name, value) in [("XResolution", x_resolution), ("YResolution", y_resolution)] {
        ensure!(
            RESOLUTIONS.contains(&value),
            "{name} {value} is not a supported resolution"
        );
    }
    let regions = root.find_all(&["ScanRegions", "ScanRegion"]);
    ensure!(regions.len() <= 1, "at most one ScanRegion is supported");
    let (mut x_offset, mut y_offset, mut width, mut height) = (0, 0, 2550, 3300);
    if let Some(region) = regions.first() {
        let field = |name: &str| number(region.text_at(&[name]), name);
        x_offset = field("XOffset")?.unwrap_or(0);
        y_offset = field("YOffset")?.unwrap_or(0);
        width = field("Width")?.context("a ScanRegion needs a Width")?;
        height = field("Height")?.context("a ScanRegion needs a Height")?;
    }
    ensure!(
        (MIN_SIZE..=MAX_WIDTH).contains(&width) && x_offset <= MAX_WIDTH - width,
        "the region is wider than the platen"
    );
    ensure!(
        (MIN_SIZE..=MAX_HEIGHT).contains(&height) && y_offset <= MAX_HEIGHT - height,
        "the region is taller than the platen"
    );
    let mut out = Map::new();
    out.insert("input_source".into(), json!(input_source));
    out.insert("color_mode".into(), json!(color_mode));
    out.insert("document_format".into(), json!(document_format));
    out.insert("intent".into(), json!(intent));
    out.insert("x_resolution".into(), json!(x_resolution));
    out.insert("y_resolution".into(), json!(y_resolution));
    out.insert(
        "region".into(),
        json!({"x_offset": x_offset, "y_offset": y_offset, "width": width, "height": height}),
    );
    Ok(out)
}

/// A `ScanSettings` document for the given fields (the client's request body).
pub fn scan_settings_xml(settings: &Value) -> String {
    let text = |k: &str, d: &str| -> String {
        settings[k]
            .as_str()
            .map(|s| escape(s).into_owned())
            .unwrap_or_else(|| d.to_string())
    };
    let x = settings["x_resolution"].as_u64().unwrap_or(300);
    let y = settings["y_resolution"].as_u64().unwrap_or(x);
    let region = &settings["region"];
    let r = |k: &str, d: u64| region[k].as_u64().unwrap_or(d);
    let format = text("document_format", "application/pdf");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan:ScanSettings xmlns:scan=\"{SCAN_NS}\" xmlns:pwg=\"{PWG_NS}\">\
<pwg:Version>{VERSION}</pwg:Version><scan:Intent>{}</scan:Intent><pwg:ScanRegions><pwg:ScanRegion>\
<pwg:ContentRegionUnits>escl:ThreeHundredthsOfInches</pwg:ContentRegionUnits>\
<pwg:XOffset>{}</pwg:XOffset><pwg:YOffset>{}</pwg:YOffset><pwg:Width>{}</pwg:Width><pwg:Height>{}</pwg:Height>\
</pwg:ScanRegion></pwg:ScanRegions><pwg:InputSource>{}</pwg:InputSource><scan:ColorMode>{}</scan:ColorMode>\
<pwg:DocumentFormat>{format}</pwg:DocumentFormat><scan:DocumentFormatExt>{format}</scan:DocumentFormatExt>\
<scan:XResolution>{x}</scan:XResolution><scan:YResolution>{y}</scan:YResolution></scan:ScanSettings>\n",
        text("intent", "Document"),
        r("x_offset", 0),
        r("y_offset", 0),
        r("width", 2550),
        r("height", 3300),
        text("input_source", "Platen"),
        text("color_mode", "RGB24"),
    )
}
