//! Just enough X.509 to check a certificate before it is added to a store (protocol section 16.25): the issuer and
//! subject, the validity, the key's kind and size, basic constraints, and the pieces a self-signature is verified
//! from. Nothing here decides trust; the agent verifies the signature with its own crypto library.

/// One DER element: its tag, its content, and the whole element.
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    whole: &'a [u8],
}

fn tlv(b: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    let bad = || "the certificate is not well-formed DER".to_string();
    let tag = *b.first().ok_or_else(bad)?;
    let first = *b.get(1).ok_or_else(bad)?;
    let (len, head) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 3 || b.len() < 2 + n {
            return Err(bad());
        }
        (b[2..2 + n].iter().fold(0usize, |a, x| (a << 8) | *x as usize), 2 + n)
    };
    let end = head.checked_add(len).filter(|e| *e <= b.len()).ok_or_else(bad)?;
    Ok((
        Tlv {
            tag,
            content: &b[head..end],
            whole: &b[..end],
        },
        &b[end..],
    ))
}

fn expect<'a>(b: &'a [u8], tag: u8) -> Result<(Tlv<'a>, &'a [u8]), String> {
    let (t, rest) = tlv(b)?;
    if t.tag != tag {
        return Err("the certificate is not well-formed DER".into());
    }
    Ok((t, rest))
}

/// The key of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Rsa(usize),
    Ec(usize),
    Other,
}

/// What the agent checks about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    /// Issuer and subject are the same name.
    pub self_issued: bool,
    /// Basic constraints: `None` when absent, else whether they say CA.
    pub ca: Option<bool>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub key: KeyKind,
    /// The subject's common name, when it has one.
    pub common_name: Option<String>,
    /// What a self-signature is verified from: the signed part, the signature algorithm's OID (DER content), the
    /// signature, the key algorithm's OID, the curve's OID for EC keys, and the key's bits.
    pub tbs: Vec<u8>,
    pub signature_algorithm: Vec<u8>,
    pub signature: Vec<u8>,
    pub key_algorithm: Vec<u8>,
    pub key_curve: Vec<u8>,
    pub key_bits: Vec<u8>,
}

pub const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
pub const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
pub const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
pub const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
pub const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
pub const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
pub const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];

fn time_of(t: &Tlv<'_>) -> Result<i64, String> {
    let s = std::str::from_utf8(t.content).map_err(|_| "the certificate's validity is not readable")?;
    let digits = |a: usize, b: usize| s.get(a..b).and_then(|x| x.parse::<i64>().ok());
    let (year, at) = match t.tag {
        0x17 => (digits(0, 2).map(|y| if y < 50 { 2000 + y } else { 1900 + y }), 2),
        0x18 => (digits(0, 4), 4),
        _ => (None, 0),
    };
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) = (
        year,
        digits(at, at + 2),
        digits(at + 2, at + 4),
        digits(at + 4, at + 6),
        digits(at + 6, at + 8),
        digits(at + 8, at + 10),
    ) else {
        return Err("the certificate's validity is not readable".into());
    };
    if !s.ends_with('Z') || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return Err("the certificate's validity is not readable".into());
    }
    // Days from the civil date (proleptic Gregorian).
    let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Ok(days * 86400 + h * 3600 + mi * 60 + se)
}

fn common_name(name: &[u8]) -> Option<String> {
    let mut rest = name;
    while let Ok((set, r)) = tlv(rest) {
        rest = r;
        let Ok((attr, _)) = tlv(set.content) else { continue };
        let Ok((oid, value)) = expect(attr.content, 0x06) else { continue };
        if oid.content == OID_CN {
            if let Ok((v, _)) = tlv(value) {
                return std::str::from_utf8(v.content).ok().map(str::to_string);
            }
        }
    }
    None
}

/// Reads the facts of a DER certificate.
pub fn inspect(der: &[u8]) -> Result<CertFacts, String> {
    let (cert, _) = expect(der, 0x30)?;
    let (tbs, rest) = expect(cert.content, 0x30)?;
    let (sig_alg, rest) = expect(rest, 0x30)?;
    let (sig, _) = expect(rest, 0x03)?;
    let (sig_oid, _) = expect(sig_alg.content, 0x06)?;

    let mut f = tbs.content;
    let (first, r) = tlv(f)?;
    if first.tag == 0xa0 {
        f = r;
    }
    let (_serial, f) = expect(f, 0x02)?;
    let (_alg, f) = expect(f, 0x30)?;
    let (issuer, f) = expect(f, 0x30)?;
    let (validity, f) = expect(f, 0x30)?;
    let (subject, f) = expect(f, 0x30)?;
    let (spki, mut f) = expect(f, 0x30)?;
    let (nb, v) = tlv(validity.content)?;
    let (na, _) = tlv(v)?;

    let (alg, key_rest) = expect(spki.content, 0x30)?;
    let (key_oid, params) = expect(alg.content, 0x06)?;
    let (bits, _) = expect(key_rest, 0x03)?;
    let key_bits = bits.content.get(1..).unwrap_or_default().to_vec();
    let mut key_curve = Vec::new();
    let key = if key_oid.content == OID_RSA {
        let (seq, _) = expect(&key_bits, 0x30)?;
        let (modulus, _) = expect(seq.content, 0x02)?;
        let m = modulus.content;
        let m = m.iter().position(|b| *b != 0).map(|i| &m[i..]).unwrap_or_default();
        let bits = m.len() * 8 - m.first().map(|b| b.leading_zeros() as usize).unwrap_or(0);
        KeyKind::Rsa(bits)
    } else if key_oid.content == OID_EC {
        let (curve, _) = expect(params, 0x06)?;
        key_curve = curve.content.to_vec();
        match curve.content {
            c if c == OID_P256 => KeyKind::Ec(256),
            c if c == OID_P384 => KeyKind::Ec(384),
            c if c == OID_P521 => KeyKind::Ec(521),
            _ => KeyKind::Other,
        }
    } else {
        KeyKind::Other
    };

    let mut ca = None;
    while !f.is_empty() {
        let (t, r) = tlv(f)?;
        f = r;
        if t.tag != 0xa3 {
            continue;
        }
        let (exts, _) = expect(t.content, 0x30)?;
        let mut e = exts.content;
        while !e.is_empty() {
            let (ext, r) = expect(e, 0x30)?;
            e = r;
            let (oid, mut body) = expect(ext.content, 0x06)?;
            if oid.content != OID_BASIC_CONSTRAINTS {
                continue;
            }
            let (maybe_critical, r) = tlv(body)?;
            if maybe_critical.tag == 0x01 {
                body = r;
            }
            let (octets, _) = expect(body, 0x04)?;
            let (seq, _) = expect(octets.content, 0x30)?;
            ca = Some(match tlv(seq.content) {
                Ok((b, _)) if b.tag == 0x01 => b.content.first().is_some_and(|x| *x != 0),
                _ => false,
            });
        }
    }

    Ok(CertFacts {
        self_issued: issuer.whole == subject.whole,
        ca,
        not_before: time_of(&nb)?,
        not_after: time_of(&na)?,
        key,
        common_name: common_name(subject.content),
        tbs: tbs.whole.to_vec(),
        signature_algorithm: sig_oid.content.to_vec(),
        signature: sig.content.get(1..).unwrap_or_default().to_vec(),
        key_algorithm: key_oid.content.to_vec(),
        key_curve,
        key_bits,
    })
}

/// The store rules of 16.25 (everything but the signature, which the agent verifies). `Ok` carries warnings.
pub fn check(store: super::CertStore, f: &CertFacts, now: i64) -> Result<Vec<String>, String> {
    use super::CertStore;
    match f.key {
        KeyKind::Rsa(b) if b >= 2048 => {}
        KeyKind::Ec(b) if b >= 256 => {}
        KeyKind::Rsa(b) => return Err(format!("its RSA key has {b} bits; at least 2048 are needed")),
        _ => return Err("its key is neither RSA of at least 2048 bits nor EC of at least 256".into()),
    }
    if f.not_after < now {
        return Err(format!(
            "it expired on {}",
            crate::timefmt::unix_to_rfc3339(f.not_after).unwrap_or_default().get(..10).unwrap_or("")
        ));
    }
    match store {
        CertStore::Root => {
            if !f.self_issued {
                return Err("it is not self-signed, so it is not a root: put it in ca".into());
            }
            if f.ca == Some(false) {
                return Err("its basic constraints say it is not a CA".into());
            }
        }
        CertStore::Ca => {
            if f.ca != Some(true) {
                return Err("it is not a CA (its basic constraints do not say CA)".into());
            }
            if f.self_issued {
                return Err("a self-signed certificate belongs in root".into());
            }
        }
        CertStore::TrustedPublisher => {
            if f.ca == Some(true) {
                return Err("a CA certificate does not belong in trusted_publisher".into());
            }
        }
    }
    let mut warnings = Vec::new();
    if f.not_before > now {
        warnings.push(format!(
            "{} is not valid until {}",
            f.common_name.as_deref().unwrap_or("the certificate"),
            crate::timefmt::unix_to_rfc3339(f.not_before).unwrap_or_default().get(..10).unwrap_or("")
        ));
    }
    Ok(warnings)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::configs::{base64_decode, CertStore};

    /// Throwaway test certificates made for these tests (their private keys were discarded): an RSA 2048 root, an
    /// EC P-256 intermediate it signed, an RSA 1024 self-signed one, and an EC P-256 self-signed root.
    pub const ROOT: &str = include_str!("../../testdata/certs/root.b64");
    pub const INTER: &str = include_str!("../../testdata/certs/inter.b64");
    pub const WEAK: &str = include_str!("../../testdata/certs/weak.b64");
    pub const EC_ROOT: &str = include_str!("../../testdata/certs/ecroot.b64");

    #[test]
    fn times_are_read() {
        let utc = Tlv { tag: 0x17, content: b"700101000000Z", whole: &[] };
        assert_eq!(time_of(&utc).unwrap(), 0);
        let gen = Tlv { tag: 0x18, content: b"20261221185603Z", whole: &[] };
        assert_eq!(time_of(&gen).unwrap(), 1_797_879_363);
    }

    #[test]
    fn garbage_is_refused() {
        assert!(inspect(&[0x30, 0x03, 0x01, 0x01, 0x00]).is_err());
        assert!(inspect(&base64_decode("MAA=").unwrap()).is_err());
    }

    #[test]
    fn real_certificates_are_read_and_checked() {
        let now = 1_800_000_000;
        let root = inspect(&base64_decode(ROOT).unwrap()).unwrap();
        assert_eq!((root.self_issued, root.ca, root.key), (true, Some(true), KeyKind::Rsa(2048)));
        assert_eq!(root.common_name.as_deref(), Some("ITKJ Test Root"));
        assert_eq!(root.signature_algorithm, OID_SHA256_RSA);
        assert!(check(CertStore::Root, &root, now).unwrap().is_empty());
        assert!(check(CertStore::Ca, &root, now).unwrap_err().contains("belongs in root"));
        assert!(check(CertStore::TrustedPublisher, &root, now).is_err());
        assert!(check(CertStore::Root, &root, root.not_after + 1).unwrap_err().contains("expired"));
        assert!(!check(CertStore::Root, &root, root.not_before - 1).unwrap().is_empty(), "not yet valid warns");

        let inter = inspect(&base64_decode(INTER).unwrap()).unwrap();
        assert_eq!((inter.self_issued, inter.ca, inter.key), (false, Some(true), KeyKind::Ec(256)));
        assert!(check(CertStore::Ca, &inter, now).is_ok());
        assert!(check(CertStore::Root, &inter, now).unwrap_err().contains("not self-signed"));

        let weak = inspect(&base64_decode(WEAK).unwrap()).unwrap();
        assert_eq!(weak.key, KeyKind::Rsa(1024));
        assert!(check(CertStore::Root, &weak, now).unwrap_err().contains("1024"));

        let ec = inspect(&base64_decode(EC_ROOT).unwrap()).unwrap();
        assert_eq!((ec.key, ec.key_curve.as_slice()), (KeyKind::Ec(256), OID_P256));
        assert_eq!(ec.signature_algorithm, OID_ECDSA_SHA256);
    }
}
