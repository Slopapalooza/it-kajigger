//! Certificate subjects as sets of attributes.
//!
//! The same subject is written differently by different programs: Windows
//! prints `CN=Example, O="Example, Inc.", S=Ohio, C=US`, a server written in
//! Go prints `CN=Example,O=Example\, Inc.,ST=Ohio,C=US`, and either may list
//! the attributes in the opposite order. Comparing the texts would refuse
//! good builds, so both sides are turned into the same form first: a sorted
//! list of (attribute type as a dotted OID, value), with the values in lower
//! case, so that case does not matter.
//!
//! This is the comparison for servers that send a publisher's subject as
//! text only. A server that also sends `subject_sha256` (the SHA-256 of the
//! encoded name) is taken at that instead, and no text is compared at all.

/// A subject in comparable form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubjectName(Vec<(String, String)>);

/// Attribute names as they are written, and their OIDs.
const ATTRIBUTE_NAMES: &[(&str, &str)] = &[
    ("CN", "2.5.4.3"),
    ("SN", "2.5.4.4"),
    ("SURNAME", "2.5.4.4"),
    ("SERIALNUMBER", "2.5.4.5"),
    ("C", "2.5.4.6"),
    ("L", "2.5.4.7"),
    ("S", "2.5.4.8"),
    ("ST", "2.5.4.8"),
    ("STREET", "2.5.4.9"),
    ("O", "2.5.4.10"),
    ("OU", "2.5.4.11"),
    ("T", "2.5.4.12"),
    ("TITLE", "2.5.4.12"),
    ("BUSINESSCATEGORY", "2.5.4.15"),
    ("POSTALCODE", "2.5.4.17"),
    ("G", "2.5.4.42"),
    ("GN", "2.5.4.42"),
    ("GIVENNAME", "2.5.4.42"),
    ("I", "2.5.4.43"),
    ("INITIALS", "2.5.4.43"),
    ("E", "1.2.840.113549.1.9.1"),
    ("EMAIL", "1.2.840.113549.1.9.1"),
    ("EMAILADDRESS", "1.2.840.113549.1.9.1"),
    ("DC", "0.9.2342.19200300.100.1.25"),
    ("UID", "0.9.2342.19200300.100.1.1"),
];

fn is_dotted_oid(s: &str) -> bool {
    !s.is_empty()
        && s.split('.').count() >= 2
        && s.split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
}

/// The OID an attribute name stands for; `None` for a name this agent does not know.
fn attribute_oid(name: &str) -> Option<String> {
    let name = name.trim();
    let upper = name.to_ascii_uppercase();
    let bare = upper.strip_prefix("OID.").unwrap_or(&upper);
    if is_dotted_oid(bare) {
        return Some(bare.to_string());
    }
    ATTRIBUTE_NAMES
        .iter()
        .find(|(known, _)| *known == upper)
        .map(|(_, oid)| oid.to_string())
}

fn hex_value(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// A value written as `#` and the hex of its DER encoding (how Go prints
/// attribute types it has no name for). Only text types are understood.
fn decode_hex_der(hex: &str) -> Option<String> {
    let hex = hex.as_bytes();
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = hex
        .chunks(2)
        .map(|pair| Some(hex_value(pair[0])? << 4 | hex_value(pair[1])?))
        .collect();
    let bytes = bytes?;
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, content) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 2 || rest.len() < count {
            return None;
        }
        let len = rest[..count].iter().fold(0usize, |n, b| n << 8 | *b as usize);
        (len, &rest[count..])
    };
    if content.len() != len {
        return None;
    }
    match tag {
        // UTF8String, PrintableString, IA5String.
        0x0c | 0x13 | 0x16 => String::from_utf8(content.to_vec()).ok(),
        // BMPString.
        0x1e if len.is_multiple_of(2) => {
            let units: Vec<u16> = content.chunks(2).map(|p| u16::from_be_bytes([p[0], p[1]])).collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

/// Reads the tag and length of the DER element at the start of `der`: the tag, its content, and
/// what follows it. `None` when it is not complete or longer than a name could be.
fn der_element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 3 || rest.len() < count {
            return None;
        }
        let len = rest[..count].iter().fold(0usize, |n, b| n << 8 | *b as usize);
        (len, &rest[count..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The number of relative distinguished names in an encoded name (a `SEQUENCE` of `SET`s).
/// `None` when `der` is not exactly one such name, or when a `SET` does not hold exactly one
/// attribute (`SEQUENCE { OID, value }`).
///
/// The count is compared with the lines Windows prints, one per name, so every name must print as
/// exactly one line of its own: an empty `SET` prints nothing (and would make room for a line forged
/// with a line break inside a value), and a `SET` of several attributes prints them on one line.
pub fn rdn_count(der: &[u8]) -> Option<usize> {
    let (tag, mut content, rest) = der_element(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let mut count = 0;
    while !content.is_empty() {
        let (tag, set, rest) = der_element(content)?;
        if tag != 0x31 {
            return None;
        }
        let (tag, attribute, after) = der_element(set)?;
        if tag != 0x30 || !after.is_empty() {
            return None;
        }
        let (tag, oid, _) = der_element(attribute)?;
        if tag != 0x06 || oid.is_empty() {
            return None;
        }
        count += 1;
        content = rest;
    }
    Some(count)
}

/// Reads one written value: quoted (`"a, b"`, with `""` or `\"` for a
/// quote), escaped (`a\, b`, `\2C`), hex DER (`#0c0141`), or plain.
fn parse_value(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Some(hex) = raw.strip_prefix('#') {
        return decode_hex_der(hex);
    }
    let bytes = raw.as_bytes();
    let quoted = bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"';
    let inner = if quoted { &bytes[1..bytes.len() - 1] } else { bytes };
    let mut out: Vec<u8> = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        match inner[i] {
            b'\\' => {
                let next = *inner.get(i + 1)?;
                match (hex_value(next), inner.get(i + 2).copied().and_then(hex_value)) {
                    (Some(high), Some(low)) => {
                        out.push(high << 4 | low);
                        i += 3;
                    }
                    _ => {
                        out.push(next);
                        i += 2;
                    }
                }
            }
            b'"' if quoted => {
                // Inside quotes a quote is written twice.
                if inner.get(i + 1) != Some(&b'"') {
                    return None;
                }
                out.push(b'"');
                i += 2;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Splits a written subject at the commas (or semicolons) that separate
/// attributes, leaving those inside quotes or after a backslash alone.
fn split_attributes(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' | ';' if !in_quotes => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

impl SubjectName {
    fn from_pairs(pairs: Vec<(String, String)>) -> SubjectName {
        // Only ASCII letters are folded. Unicode lower-casing turns some letters into others
        // (the Kelvin sign into `k`, the Angstrom sign into `å`), which would let a look-alike
        // name match; both sides are read from the same certificate, so other letters agree anyway.
        let mut pairs: Vec<(String, String)> = pairs
            .into_iter()
            .map(|(oid, value)| (oid, value.trim().to_ascii_lowercase()))
            .collect();
        pairs.sort();
        SubjectName(pairs)
    }

    /// Reads a subject as a person or a server writes it. `None` when it
    /// cannot be read with certainty; such a subject matches nothing.
    pub fn parse(text: &str) -> Option<SubjectName> {
        let mut pairs = Vec::new();
        for part in split_attributes(text) {
            if part.trim().is_empty() {
                continue;
            }
            let (name, value) = part.split_once('=')?;
            pairs.push((attribute_oid(name)?, parse_value(value)?));
        }
        if pairs.is_empty() {
            return None;
        }
        Some(SubjectName::from_pairs(pairs))
    }

    /// Reads what Windows returns for a certificate when asked for one
    /// attribute per line as `<dotted OID>=<value>` without quoting.
    ///
    /// A value with a line break in it would read as more than one
    /// attribute; the caller checks the number of lines against the encoded
    /// name (`rdn_count`) before it trusts the result.
    pub fn from_oid_lines(lines: &str) -> SubjectName {
        SubjectName::from_pairs(
            lines
                .lines()
                .filter_map(|line| line.split_once('='))
                .filter_map(|(oid, value)| Some((attribute_oid(oid)?, value.trim().to_string())))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> SubjectName {
        SubjectName::parse(text).unwrap_or_else(|| panic!("{text:?} should parse"))
    }

    #[test]
    fn the_same_subject_in_different_spellings_is_equal() {
        let windows = SubjectName::from_oid_lines(
            "2.5.4.6=US\r\n2.5.4.8=Washington\r\n2.5.4.7=Redmond\r\n2.5.4.10=Microsoft Corporation\r\n2.5.4.3=Microsoft Windows",
        );
        for text in [
            // As Windows shows it, in either order.
            "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
            "C=US, S=Washington, L=Redmond, O=Microsoft Corporation, CN=Microsoft Windows",
            // As Go and OpenSSL print it.
            "CN=Microsoft Windows,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US",
            "C = US, ST = Washington, L = Redmond, O = Microsoft Corporation, CN = Microsoft Windows",
            // Without regard to case.
            "CN=MICROSOFT WINDOWS,O=microsoft corporation,L=Redmond,ST=washington,C=us",
            // Names in any case, OIDs, and semicolons.
            "cn=Microsoft Windows; o=Microsoft Corporation; l=Redmond; st=Washington; c=US",
            "2.5.4.3=Microsoft Windows,OID.2.5.4.10=Microsoft Corporation,L=Redmond,ST=Washington,C=US",
        ] {
            assert_eq!(parsed(text), windows, "{text}");
        }
    }

    #[test]
    fn a_different_subject_is_not_equal() {
        let real = parsed("CN=Example MSP Code Signing, O=Example MSP LLC, C=US");
        for other in [
            "CN=Example MSP Code Signing",
            "CN=Example MSP Code Signing, O=Example MSP LLC, C=US, OU=Extra",
            "CN=Example MSP Code Signing, O=Example MSP LLC, C=CA",
            "CN=Example MSP Code Signing , O=Example MSP LLC., C=US",
            "CN=Example MSP LLC, O=Example MSP Code Signing, C=US",
        ] {
            assert_ne!(parsed(other), real, "{other}");
        }
    }

    #[test]
    fn commas_and_quotes_inside_values() {
        let expected = SubjectName::from_oid_lines("2.5.4.3=Example\r\n2.5.4.10=Example, Inc.");
        assert_eq!(parsed(r#"CN=Example, O="Example, Inc.""#), expected);
        assert_eq!(parsed(r"CN=Example,O=Example\, Inc."), expected);
        assert_eq!(parsed(r"CN=Example,O=Example\2C Inc."), expected);

        let quoted = SubjectName::from_oid_lines("2.5.4.3=The \"Best\" Tools; really");
        assert_eq!(parsed(r#"CN="The ""Best"" Tools; really""#), quoted);
        assert_eq!(parsed(r#"CN=The \"Best\" Tools\; really"#), quoted);
        // Non-ASCII text, plain and as escaped UTF-8 bytes.
        let umlaut = SubjectName::from_oid_lines("2.5.4.10=Müller GmbH");
        assert_eq!(parsed("O=Müller GmbH"), umlaut);
        assert_eq!(parsed(r"O=M\C3\BCller GmbH"), umlaut);
    }

    #[test]
    fn hex_encoded_values_from_go() {
        // businessCategory and the jurisdiction country of an extended validation certificate.
        let expected = SubjectName::from_oid_lines(
            "2.5.4.15=Private Organization\r\n1.3.6.1.4.1.311.60.2.1.3=US\r\n2.5.4.3=Example",
        );
        assert_eq!(
            parsed(
                "CN=Example,2.5.4.15=#0c1450726976617465204f7267616e697a6174696f6e,1.3.6.1.4.1.311.60.2.1.3=#13025553"
            ),
            expected
        );
        assert_eq!(
            parsed("CN=Example, BusinessCategory=Private Organization, OID.1.3.6.1.4.1.311.60.2.1.3=US"),
            expected
        );
    }

    /// Case is ignored for ASCII letters only: Unicode lower-casing turns the Kelvin sign into `k`
    /// and the Angstrom sign into `å`, and a look-alike name must not pass for the real one.
    #[test]
    fn look_alike_letters_are_not_folded_into_others() {
        let real = parsed("CN=Kajigger Code Signing, O=Åkesson AB");
        assert_eq!(parsed("cn=kajigger code signing, o=Åkesson ab"), real);
        assert_ne!(parsed("CN=\u{212A}ajigger Code Signing, O=Åkesson AB"), real);
        assert_ne!(parsed("CN=Kajigger Code Signing, O=\u{212B}kesson AB"), real);
    }

    /// Element by element: `SEQUENCE { SET { SEQUENCE { OID, value } } ... }`.
    fn encoded_name(values: &[&[u8]]) -> Vec<u8> {
        let tlv = |tag: u8, content: &[u8]| {
            let mut out = vec![tag, content.len() as u8];
            out.extend_from_slice(content);
            out
        };
        let rdns: Vec<u8> = values
            .iter()
            .flat_map(|value| {
                let oid = tlv(0x06, &[0x55, 0x04, 0x03]);
                let attribute = tlv(0x30, &[oid, tlv(0x0c, value)].concat());
                tlv(0x31, &attribute)
            })
            .collect();
        tlv(0x30, &rdns)
    }

    #[test]
    fn the_relative_names_in_an_encoded_name_are_counted() {
        assert_eq!(rdn_count(&encoded_name(&[b"Example"])), Some(1));
        assert_eq!(rdn_count(&encoded_name(&[b"a", b"b\r\n2.5.4.3=c"])), Some(2));
        assert_eq!(rdn_count(&encoded_name(&[])), Some(0));
        // Not a name, cut short, or followed by something else.
        let name = encoded_name(&[b"Example"]);
        assert_eq!(rdn_count(&name[..name.len() - 1]), None);
        assert_eq!(rdn_count(&[name.clone(), vec![0]].concat()), None);
        assert_eq!(rdn_count(&[0x31, 0x00]), None);
        assert_eq!(rdn_count(&[0x30, 0x02, 0x30, 0x00]), None);
        assert_eq!(rdn_count(&[]), None);
        assert_eq!(rdn_count(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }

    /// Every name must print as one line: an empty `SET` prints none, so with a value that carries
    /// a line break (`CN=Example MSP Code Signing\r\n2.5.4.10=Example MSP LLC`) the lines would add up
    /// to the count and read as two attributes the certificate does not have.
    #[test]
    fn names_that_do_not_print_as_one_line_each_are_not_counted() {
        let empty_set = [0x31, 0x00];
        let forged = encoded_name(&[b"Example MSP Code Signing\r\n2.5.4.10=Example MSP LLC"]);
        let mut with_empty = vec![0x30, (forged.len() - 2 + empty_set.len()) as u8];
        with_empty.extend_from_slice(&empty_set);
        with_empty.extend_from_slice(&forged[2..]);
        assert_eq!(rdn_count(&with_empty), None);

        // Two attributes in one name (`CN=a+O=b`) print on one line.
        let tlv = |tag: u8, content: &[u8]| [&[tag, content.len() as u8][..], content].concat();
        let attribute = |oid: &[u8], value: &[u8]| tlv(0x30, &[tlv(0x06, oid), tlv(0x0c, value)].concat());
        let multi = tlv(
            0x30,
            &tlv(
                0x31,
                &[
                    attribute(&[0x55, 0x04, 0x03], b"a"),
                    attribute(&[0x55, 0x04, 0x0a], b"b"),
                ]
                .concat(),
            ),
        );
        assert_eq!(rdn_count(&multi), None);
        // A name whose attribute is not `SEQUENCE { OID, ... }`.
        assert_eq!(rdn_count(&tlv(0x30, &tlv(0x31, &tlv(0x30, &tlv(0x0c, b"x"))))), None);
        assert_eq!(rdn_count(&tlv(0x30, &tlv(0x31, &tlv(0x0c, b"x")))), None);
    }

    #[test]
    fn what_cannot_be_read_matches_nothing() {
        for bad in [
            "",
            "   ",
            "Example MSP",
            "CN",
            "FAVORITECOLOR=blue",
            "CN=Example, nonsense",
            "CN=#zz",
            "CN=#0c05414243",
            "CN=#0203010001",
            "CN=\"unbalanced \" quote\"",
            "CN=trailing\\",
        ] {
            assert_eq!(SubjectName::parse(bad), None, "{bad:?}");
        }
        assert_eq!(SubjectName::from_oid_lines(""), SubjectName::default());
        assert_ne!(parsed("CN=x"), SubjectName::default());
    }
}
