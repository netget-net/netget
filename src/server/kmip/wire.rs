//! KMIP's vocabulary over [`super::ttlv`]: tags, enumerations and their handler-facing names,
//! protocol versions, and the attribute forms of KMIP 1.x (`Attribute` with a text name,
//! inside a `TemplateAttribute` for Create) and 2.x (an `Attributes` structure whose items are
//! the attributes themselves, tagged). Shared by the server and the client.
use super::ttlv::{Item, Value};
use serde_json::{json, Map, Value as Json};

pub mod tag {
    pub const ATTRIBUTE: u32 = 0x420008;
    pub const ATTRIBUTE_INDEX: u32 = 0x420009;
    pub const ATTRIBUTE_NAME: u32 = 0x42000A;
    pub const ATTRIBUTE_VALUE: u32 = 0x42000B;
    pub const AUTHENTICATION: u32 = 0x42000C;
    pub const BATCH_COUNT: u32 = 0x42000D;
    pub const BATCH_ITEM: u32 = 0x42000F;
    pub const CREDENTIAL: u32 = 0x420023;
    pub const CREDENTIAL_TYPE: u32 = 0x420024;
    pub const CREDENTIAL_VALUE: u32 = 0x420025;
    pub const CRYPTOGRAPHIC_ALGORITHM: u32 = 0x420028;
    pub const CRYPTOGRAPHIC_LENGTH: u32 = 0x42002A;
    pub const CRYPTOGRAPHIC_USAGE_MASK: u32 = 0x42002C;
    pub const KEY_BLOCK: u32 = 0x420040;
    pub const KEY_FORMAT_TYPE: u32 = 0x420042;
    pub const KEY_MATERIAL: u32 = 0x420043;
    pub const KEY_VALUE: u32 = 0x420045;
    pub const MAXIMUM_ITEMS: u32 = 0x42004F;
    pub const NAME: u32 = 0x420053;
    pub const NAME_TYPE: u32 = 0x420054;
    pub const NAME_VALUE: u32 = 0x420055;
    pub const OBJECT_GROUP: u32 = 0x420056;
    pub const OBJECT_TYPE: u32 = 0x420057;
    pub const OPERATION: u32 = 0x42005C;
    pub const PROTOCOL_VERSION: u32 = 0x420069;
    pub const PROTOCOL_VERSION_MAJOR: u32 = 0x42006A;
    pub const PROTOCOL_VERSION_MINOR: u32 = 0x42006B;
    pub const QUERY_FUNCTION: u32 = 0x420074;
    pub const REQUEST_HEADER: u32 = 0x420077;
    pub const REQUEST_MESSAGE: u32 = 0x420078;
    pub const REQUEST_PAYLOAD: u32 = 0x420079;
    pub const RESPONSE_HEADER: u32 = 0x42007A;
    pub const RESPONSE_MESSAGE: u32 = 0x42007B;
    pub const RESPONSE_PAYLOAD: u32 = 0x42007C;
    pub const RESULT_MESSAGE: u32 = 0x42007D;
    pub const RESULT_REASON: u32 = 0x42007E;
    pub const RESULT_STATUS: u32 = 0x42007F;
    pub const SERVER_INFORMATION: u32 = 0x420088;
    pub const STATE: u32 = 0x42008D;
    pub const SYMMETRIC_KEY: u32 = 0x42008F;
    pub const TEMPLATE_ATTRIBUTE: u32 = 0x420091;
    pub const TIME_STAMP: u32 = 0x420092;
    pub const UNIQUE_BATCH_ITEM_ID: u32 = 0x420093;
    pub const UNIQUE_IDENTIFIER: u32 = 0x420094;
    pub const USERNAME: u32 = 0x420099;
    pub const VENDOR_IDENTIFICATION: u32 = 0x42009D;
    pub const PASSWORD: u32 = 0x4200A1;
    pub const OFFSET_ITEMS: u32 = 0x4200D4;
    pub const LOCATED_ITEMS: u32 = 0x4200D5;
    pub const ATTRIBUTES: u32 = 0x420125;
}

pub mod op {
    pub const CREATE: u32 = 0x01;
    pub const LOCATE: u32 = 0x08;
    pub const GET: u32 = 0x0A;
    pub const DESTROY: u32 = 0x14;
    pub const QUERY: u32 = 0x18;
    pub const DISCOVER_VERSIONS: u32 = 0x1E;
}

pub mod status {
    pub const SUCCESS: u32 = 0;
    pub const OPERATION_FAILED: u32 = 1;
}

pub mod reason {
    pub const ITEM_NOT_FOUND: u32 = 0x01;
    pub const AUTHENTICATION_NOT_SUCCESSFUL: u32 = 0x03;
    pub const INVALID_MESSAGE: u32 = 0x04;
    pub const OPERATION_NOT_SUPPORTED: u32 = 0x05;
    pub const INVALID_FIELD: u32 = 0x07;
    pub const PERMISSION_DENIED: u32 = 0x0C;
    pub const KEY_FORMAT_TYPE_NOT_SUPPORTED: u32 = 0x10;
    pub const GENERAL_FAILURE: u32 = 0x100;
}

pub const OBJECT_TYPE_SYMMETRIC_KEY: u32 = 0x02;
pub const KEY_FORMAT_RAW: u32 = 0x01;
pub const NAME_TYPE_TEXT: u32 = 0x01;
pub const CREDENTIAL_USERNAME_PASSWORD: u32 = 0x01;
pub const QUERY_OPERATIONS: u32 = 0x01;
pub const QUERY_OBJECTS: u32 = 0x02;
pub const QUERY_SERVER_INFORMATION: u32 = 0x03;

/// Every KMIP 1.4 / 2.0 operation, by code.
pub const OPERATIONS: &[(u32, &str)] = &[
    (0x01, "create"),
    (0x02, "create_key_pair"),
    (0x03, "register"),
    (0x04, "rekey"),
    (0x05, "derive_key"),
    (0x06, "certify"),
    (0x07, "recertify"),
    (0x08, "locate"),
    (0x09, "check"),
    (0x0A, "get"),
    (0x0B, "get_attributes"),
    (0x0C, "get_attribute_list"),
    (0x0D, "add_attribute"),
    (0x0E, "modify_attribute"),
    (0x0F, "delete_attribute"),
    (0x10, "obtain_lease"),
    (0x11, "get_usage_allocation"),
    (0x12, "activate"),
    (0x13, "revoke"),
    (0x14, "destroy"),
    (0x15, "archive"),
    (0x16, "recover"),
    (0x17, "validate"),
    (0x18, "query"),
    (0x19, "cancel"),
    (0x1A, "poll"),
    (0x1B, "notify"),
    (0x1C, "put"),
    (0x1D, "rekey_key_pair"),
    (0x1E, "discover_versions"),
    (0x1F, "encrypt"),
    (0x20, "decrypt"),
    (0x21, "sign"),
    (0x22, "signature_verify"),
    (0x23, "mac"),
    (0x24, "mac_verify"),
    (0x25, "rng_retrieve"),
    (0x26, "rng_seed"),
    (0x27, "hash"),
    (0x28, "create_split_key"),
    (0x29, "join_split_key"),
    (0x2A, "import"),
    (0x2B, "export"),
];

/// The operations NetGet's server implements, as Query reports them.
pub const SERVER_OPERATIONS: &[u32] = &[
    op::CREATE,
    op::LOCATE,
    op::GET,
    op::DESTROY,
    op::QUERY,
    op::DISCOVER_VERSIONS,
];

pub const RESULT_STATUSES: &[(u32, &str)] = &[
    (0, "success"),
    (1, "operation_failed"),
    (2, "operation_pending"),
    (3, "operation_undone"),
];

pub const RESULT_REASONS: &[(u32, &str)] = &[
    (0x01, "item_not_found"),
    (0x02, "response_too_large"),
    (0x03, "authentication_not_successful"),
    (0x04, "invalid_message"),
    (0x05, "operation_not_supported"),
    (0x06, "missing_data"),
    (0x07, "invalid_field"),
    (0x08, "feature_not_supported"),
    (0x09, "operation_canceled_by_requester"),
    (0x0A, "cryptographic_failure"),
    (0x0B, "illegal_operation"),
    (0x0C, "permission_denied"),
    (0x0D, "object_archived"),
    (0x0E, "index_out_of_bounds"),
    (0x0F, "application_namespace_not_supported"),
    (0x10, "key_format_type_not_supported"),
    (0x11, "key_compression_type_not_supported"),
    (0x12, "encoding_option_error"),
    (0x13, "key_value_not_present"),
    (0x14, "attestation_required"),
    (0x15, "attestation_failed"),
    (0x16, "sensitive"),
    (0x17, "not_extractable"),
    (0x18, "object_already_exists"),
    (0x100, "general_failure"),
];

pub const OBJECT_TYPES: &[(u32, &str)] = &[
    (0x01, "certificate"),
    (0x02, "symmetric_key"),
    (0x03, "public_key"),
    (0x04, "private_key"),
    (0x05, "split_key"),
    (0x06, "template"),
    (0x07, "secret_data"),
    (0x08, "opaque_object"),
    (0x09, "pgp_key"),
    (0x0A, "certificate_request"),
];

pub const ALGORITHMS: &[(u32, &str)] = &[
    (0x01, "DES"),
    (0x02, "3DES"),
    (0x03, "AES"),
    (0x04, "RSA"),
    (0x05, "DSA"),
    (0x06, "ECDSA"),
    (0x07, "HMAC-SHA1"),
    (0x08, "HMAC-SHA224"),
    (0x09, "HMAC-SHA256"),
    (0x0A, "HMAC-SHA384"),
    (0x0B, "HMAC-SHA512"),
    (0x0C, "HMAC-MD5"),
    (0x10, "Blowfish"),
    (0x11, "Camellia"),
    (0x19, "Twofish"),
    (0x1C, "ChaCha20"),
    (0x1E, "ChaCha20Poly1305"),
    (0x29, "ARIA"),
    (0x2D, "SM4"),
];

pub const USAGES: &[(u32, &str)] = &[
    (0x0001, "sign"),
    (0x0002, "verify"),
    (0x0004, "encrypt"),
    (0x0008, "decrypt"),
    (0x0010, "wrap_key"),
    (0x0020, "unwrap_key"),
    (0x0040, "export"),
    (0x0080, "mac_generate"),
    (0x0100, "mac_verify"),
    (0x0200, "derive_key"),
    (0x0400, "content_commitment"),
    (0x0800, "key_agreement"),
    (0x1000, "certificate_sign"),
    (0x2000, "crl_sign"),
    (0x0010_0000, "authenticate"),
    (0x0020_0000, "unrestricted"),
];

pub const KEY_FORMATS: &[(u32, &str)] = &[
    (0x01, "raw"),
    (0x02, "opaque"),
    (0x03, "pkcs1"),
    (0x04, "pkcs8"),
    (0x05, "x509"),
    (0x06, "ec_private_key"),
    (0x07, "transparent_symmetric_key"),
];

pub const QUERY_FUNCTIONS: &[(u32, &str)] = &[
    (QUERY_OPERATIONS, "operations"),
    (QUERY_OBJECTS, "objects"),
    (QUERY_SERVER_INFORMATION, "server_information"),
    (0x04, "application_namespaces"),
    (0x05, "extension_list"),
    (0x06, "extension_map"),
    (0x07, "attestation_types"),
    (0x08, "rngs"),
    (0x09, "validations"),
    (0x0A, "profiles"),
    (0x0B, "capabilities"),
    (0x0C, "client_registration_methods"),
];

/// The 1.x attribute names whose 2.x form is a tag of its own.
pub const ATTRIBUTE_TAGS: &[(&str, u32)] = &[
    ("Unique Identifier", tag::UNIQUE_IDENTIFIER),
    ("Name", tag::NAME),
    ("Object Type", tag::OBJECT_TYPE),
    ("Cryptographic Algorithm", tag::CRYPTOGRAPHIC_ALGORITHM),
    ("Cryptographic Length", tag::CRYPTOGRAPHIC_LENGTH),
    ("Cryptographic Usage Mask", tag::CRYPTOGRAPHIC_USAGE_MASK),
    ("Object Group", tag::OBJECT_GROUP),
    ("State", tag::STATE),
];

pub fn name_of(table: &[(u32, &'static str)], code: u32) -> String {
    table
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, n)| (*n).to_owned())
        .unwrap_or_else(|| format!("0x{code:08x}"))
}

/// A handler-facing name back to its code: the table's name, case-insensitively, or `0x…`.
pub fn code_of(table: &[(u32, &'static str)], name: &str) -> Option<u32> {
    if let Some(hex) = name.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).ok();
    }
    table
        .iter()
        .find(|(_, n)| n.eq_ignore_ascii_case(name))
        .map(|(c, _)| *c)
}

pub fn usage_names(mask: i32) -> Vec<String> {
    let mask = mask as u32;
    let mut names: Vec<String> = USAGES
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, n)| (*n).to_owned())
        .collect();
    let known: u32 = USAGES.iter().map(|(b, _)| b).fold(0, |a, b| a | b);
    if mask & !known != 0 {
        names.push(format!("0x{:08x}", mask & !known));
    }
    names
}

/// A KMIP protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: i32,
    pub minor: i32,
}

/// The versions NetGet speaks, most preferred first.
pub const VERSIONS: &[Version] = &[
    Version { major: 2, minor: 1 },
    Version { major: 2, minor: 0 },
    Version { major: 1, minor: 4 },
    Version { major: 1, minor: 3 },
    Version { major: 1, minor: 2 },
    Version { major: 1, minor: 1 },
    Version { major: 1, minor: 0 },
];

impl Version {
    pub fn is_v2(self) -> bool {
        self.major >= 2
    }
    pub fn supported(self) -> bool {
        VERSIONS.contains(&self)
    }
    pub fn item(self) -> Item {
        Item::structure(
            tag::PROTOCOL_VERSION,
            vec![
                Item::integer(tag::PROTOCOL_VERSION_MAJOR, self.major),
                Item::integer(tag::PROTOCOL_VERSION_MINOR, self.minor),
            ],
        )
    }
    pub fn from_item(item: &Item) -> Option<Self> {
        Some(Self {
            major: item.child(tag::PROTOCOL_VERSION_MAJOR)?.as_int()?,
            minor: item.child(tag::PROTOCOL_VERSION_MINOR)?.as_int()?,
        })
    }
    pub fn parse(text: &str) -> Option<Self> {
        let (major, minor) = text.split_once('.')?;
        Some(Self {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Peer text as a handler sees it: one line, at most `max` characters.
pub fn shown_text(s: &str, max: usize) -> String {
    crate::utils::truncate_str(&crate::utils::sanitize::line_field(s), max).to_string()
}

/// An item's value for a handler, when no better reading is known.
fn generic(item: &Item) -> Json {
    match &item.value {
        Value::Text(s) => json!(shown_text(s, 256)),
        Value::Integer(v) => json!(v),
        Value::LongInteger(v) | Value::DateTime(v) | Value::DateTimeExtended(v) => json!(v),
        Value::Enumeration(v) | Value::Interval(v) => json!(v),
        Value::Boolean(v) => json!(v),
        Value::Bytes(v) | Value::BigInteger(v) => {
            json!({"encoding": "hex", "value": hex::encode(&v[..v.len().min(64)])})
        }
        Value::Structure(items) => json!(format!("structure of {} items", items.len())),
    }
}

/// The most attributes shown to a handler; the rest are counted.
pub const MAX_SHOWN_ATTRIBUTES: usize = 32;

/// One attribute (its 1.x name, or the 2.x tag's) and its value.
struct Attribute<'a> {
    name: String,
    value: &'a Item,
}

/// The attributes of a request payload in either form: 1.x `Attribute` items (directly or
/// inside a `TemplateAttribute`, whose `Name` items count too) and 2.x `Attributes`.
fn attributes_1x<'a>(holder: &'a Item, out: &mut Vec<Attribute<'a>>) {
    for a in holder.children(tag::ATTRIBUTE) {
        if let (Some(name), Some(value)) = (
            a.child(tag::ATTRIBUTE_NAME).and_then(Item::as_text),
            a.child(tag::ATTRIBUTE_VALUE),
        ) {
            out.push(Attribute {
                name: name.to_owned(),
                value,
            });
        }
    }
}

fn attributes(payload: &Item) -> Vec<Attribute<'_>> {
    let mut out = Vec::new();
    attributes_1x(payload, &mut out);
    let mut extra = Vec::new();
    for template in payload.children(tag::TEMPLATE_ATTRIBUTE) {
        attributes_1x(template, &mut out);
        for name in template.children(tag::NAME) {
            extra.push(Attribute {
                name: "Name".into(),
                value: name,
            });
        }
    }
    out.extend(extra);
    for holder in payload.children(tag::ATTRIBUTES) {
        for value in holder.items() {
            let name = ATTRIBUTE_TAGS
                .iter()
                .find(|(_, t)| *t == value.tag)
                .map(|(n, _)| (*n).to_owned())
                .unwrap_or_else(|| format!("tag 0x{:06x}", value.tag));
            out.push(Attribute { name, value });
        }
    }
    out
}

/// What a request payload says about the object it creates or looks for, as a handler sees
/// it: `object_type`, `algorithm`, `length`, `usage_mask`, `names`, `object_group`, and
/// `other_attributes` for the rest.
pub fn describe_attributes(payload: &Item) -> Map<String, Json> {
    let mut m = Map::new();
    if let Some(t) = payload.child(tag::OBJECT_TYPE).and_then(Item::as_enum) {
        m.insert("object_type".into(), json!(name_of(OBJECT_TYPES, t)));
    }
    let mut names = Vec::new();
    let mut others = Vec::new();
    let mut omitted = 0usize;
    for a in attributes(payload) {
        let v = a.value;
        match (a.name.as_str(), &v.value) {
            ("Object Type", Value::Enumeration(t)) => {
                m.insert("object_type".into(), json!(name_of(OBJECT_TYPES, *t)));
            }
            ("Cryptographic Algorithm", Value::Enumeration(c)) => {
                m.insert("algorithm".into(), json!(name_of(ALGORITHMS, *c)));
            }
            ("Cryptographic Length", Value::Integer(n)) => {
                m.insert("length".into(), json!(n));
            }
            ("Cryptographic Usage Mask", Value::Integer(mask)) => {
                m.insert("usage_mask".into(), json!(usage_names(*mask)));
            }
            ("Object Group", Value::Text(g)) => {
                m.insert("object_group".into(), json!(shown_text(g, 128)));
            }
            ("Name", Value::Structure(_)) => {
                if let Some(n) = v.child(tag::NAME_VALUE).and_then(Item::as_text) {
                    if names.len() < MAX_SHOWN_ATTRIBUTES {
                        names.push(json!(shown_text(n, 256)));
                    } else {
                        omitted += 1;
                    }
                }
            }
            (name, _) => {
                if others.len() < MAX_SHOWN_ATTRIBUTES {
                    others.push(json!({"name": shown_text(name, 64), "value": generic(v)}));
                } else {
                    omitted += 1;
                }
            }
        }
    }
    m.insert("names".into(), json!(names));
    if !others.is_empty() {
        m.insert("other_attributes".into(), json!(others));
    }
    if omitted > 0 {
        m.insert("attributes_omitted".into(), json!(omitted));
    }
    m
}

/// A Name attribute's value.
pub fn name_item(name: &str) -> Item {
    Item::structure(
        tag::NAME,
        vec![
            Item::text(tag::NAME_VALUE, name),
            Item::enumeration(tag::NAME_TYPE, NAME_TYPE_TEXT),
        ],
    )
}

/// Attributes in the form `version` writes them: 1.x `Attribute`s (name, value), 2.x the
/// values themselves inside one `Attributes`.
pub fn attribute_items(version: Version, values: Vec<Item>) -> Vec<Item> {
    if version.is_v2() {
        return vec![Item::structure(tag::ATTRIBUTES, values)];
    }
    values
        .into_iter()
        .filter_map(|v| {
            let name = ATTRIBUTE_TAGS.iter().find(|(_, t)| *t == v.tag)?.0;
            Some(Item::structure(
                tag::ATTRIBUTE,
                vec![
                    Item::text(tag::ATTRIBUTE_NAME, name),
                    Item::new(tag::ATTRIBUTE_VALUE, v.value),
                ],
            ))
        })
        .collect()
}

/// A symmetric key's Get payload: object type, identifier and a Raw key block.
pub fn symmetric_key_items(uid: &str, algorithm: u32, key: &[u8]) -> Vec<Item> {
    vec![
        Item::enumeration(tag::OBJECT_TYPE, OBJECT_TYPE_SYMMETRIC_KEY),
        Item::text(tag::UNIQUE_IDENTIFIER, uid),
        Item::structure(
            tag::SYMMETRIC_KEY,
            vec![Item::structure(
                tag::KEY_BLOCK,
                vec![
                    Item::enumeration(tag::KEY_FORMAT_TYPE, KEY_FORMAT_RAW),
                    Item::structure(
                        tag::KEY_VALUE,
                        vec![Item::bytes(tag::KEY_MATERIAL, key.to_vec())],
                    ),
                    Item::enumeration(tag::CRYPTOGRAPHIC_ALGORITHM, algorithm),
                    Item::integer(
                        tag::CRYPTOGRAPHIC_LENGTH,
                        i32::try_from(key.len() * 8).unwrap_or(i32::MAX),
                    ),
                ],
            )],
        ),
    ]
}

/// The time now as a KMIP Date-Time.
pub fn now() -> Item {
    Item::new(
        tag::TIME_STAMP,
        Value::DateTime(crate::utils::pki::now_unix() as i64),
    )
}
