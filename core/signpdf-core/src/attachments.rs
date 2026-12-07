//! Attachment fields (envelope schema version 13): files a signer adds to their revision.
//!
//! An attachment field's value lists the files the signer attached, in order, as canonical JSON:
//! `[{"name":"invoice.pdf","type":"application/pdf","size":1234,"sha256":"<64 lower-case hex>"}]`.
//! Each file is embedded in the signer's own incremental update, as an `/EmbeddedFile` stream
//! and a `/Filespec` whose `/F` is [`filespec_name`] (the field id and the file's position), so
//! the signer's `ByteRange` covers the files with the value that names them. The page shows the
//! file names in the field.
//!
//! The verifier reads every file specification the revision adds
//! ([`crate::pades::IncrementAudit::added_files`]) and requires exactly the envelope and one
//! file per listed entry, each with the listed size, type and SHA-256 (`attachment_mismatch`);
//! any other file in the revision is refused (`unexpected_attachment`). The engine checks the
//! form of the files only: which types and sizes a host accepts, and whether a file is safe to
//! open, is the host's business (a hosted service scans them).

use serde::{Deserialize, Serialize};

use crate::crypto::sha256_hex;
use crate::documents::check_name;

/// The most files one attachment field holds.
pub const MAX_FILES_PER_FIELD: usize = 10;

/// The largest file an attachment field takes, in bytes (24 MiB): below the 32 MiB an embedded
/// file may inflate to when it is read back ([`crate::pades::MAX_ATTACHMENT_INFLATED`]).
pub const MAX_FILE_BYTES: usize = 24 * 1024 * 1024;

/// The most bytes the files of one revision may hold together (48 MiB), so that a browser can
/// still sign and verify it.
pub const MAX_REVISION_BYTES: usize = 48 * 1024 * 1024;

/// The longest media type (`type/subtype`).
pub const MAX_MEDIA_TYPE_LEN: usize = 100;

/// The `/AFRelationship` of a signer's file: material the signer supplied with the document.
pub const RELATIONSHIP: &str = "Supplement";

/// One file of an attachment field's value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachedFile {
    /// The file's name as the signer gave it (1 to 200 characters, no control or direction
    /// characters, no slash or backslash).
    pub name: String,
    /// Its media type, lower case (`application/pdf`).
    #[serde(rename = "type")]
    pub media_type: String,
    /// Its length in bytes.
    pub size: u64,
    /// The SHA-256 of its bytes, lower-case hex.
    pub sha256: String,
}

/// A file a signer attaches when signing: the sign request's `attachments`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AttachmentUpload {
    /// The attachment field it goes in (one of the signer's).
    pub field_id: String,
    pub name: String,
    pub media_type: String,
    /// The file's bytes (base64 in JSON).
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

mod b64 {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(data))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

impl AttachedFile {
    /// The entry for `upload`'s bytes.
    pub fn of(upload: &AttachmentUpload) -> Self {
        AttachedFile {
            name: upload.name.clone(),
            media_type: upload.media_type.clone(),
            size: upload.data.len() as u64,
            sha256: sha256_hex(&upload.data),
        }
    }

    /// Check the entry's form (an English fragment that follows "the file ...").
    pub fn check(&self) -> std::result::Result<(), String> {
        check_file_name(&self.name)?;
        check_media_type(&self.media_type)?;
        if self.size == 0 {
            return Err(format!("'{}' is empty", self.name));
        }
        if self.size > MAX_FILE_BYTES as u64 {
            return Err(format!(
                "'{}' is larger than {} MB",
                self.name,
                MAX_FILE_BYTES / (1024 * 1024)
            ));
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "'{}' has no lower-case hex SHA-256 in the value",
                self.name
            ));
        }
        Ok(())
    }
}

/// Check a file name: a document name ([`check_name`]) without a slash or backslash, so no host
/// can read it as a path.
pub fn check_file_name(name: &str) -> std::result::Result<(), String> {
    check_name(name).map_err(|e| e.replace("document", "file"))?;
    if name.contains(['/', '\\']) {
        return Err(format!(
            "the file name '{}' holds a slash or a backslash",
            name.escape_debug()
        ));
    }
    Ok(())
}

/// Check a media type: `type/subtype`, lower-case letters, digits and `.+-` only, at most
/// [`MAX_MEDIA_TYPE_LEN`] characters.
pub fn check_media_type(media_type: &str) -> std::result::Result<(), String> {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-')
            })
    };
    let ok = media_type.len() <= MAX_MEDIA_TYPE_LEN
        && media_type
            .split_once('/')
            .is_some_and(|(t, s)| part(t) && part(s));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "has the media type '{}', not a lower-case type/subtype",
            media_type.escape_debug()
        ))
    }
}

/// The value of an attachment field holding `files`: canonical JSON (members in this order, no
/// spaces).
pub fn encode_value(files: &[AttachedFile]) -> String {
    serde_json::to_string(files).expect("attachment entries always serialize")
}

/// The files an attachment field's value lists, when the value is in canonical form with 1 to
/// [`MAX_FILES_PER_FIELD`] well-formed entries (an English fragment that follows "field X ..."
/// otherwise).
pub fn parse_value(value: &str) -> std::result::Result<Vec<AttachedFile>, String> {
    let files: Vec<AttachedFile> = serde_json::from_str(value)
        .map_err(|_| "holds a value that is not a list of attached files".to_string())?;
    if files.is_empty() || files.len() > MAX_FILES_PER_FIELD {
        return Err(format!(
            "lists {} files, and an attachment field holds 1 to {MAX_FILES_PER_FIELD}",
            files.len()
        ));
    }
    for f in &files {
        f.check().map_err(|e| format!("lists a file that {e}"))?;
    }
    if encode_value(&files) != value {
        return Err("holds a list of files that is not written in canonical form".into());
    }
    Ok(files)
}

/// The `/F` of the file specification of the `index`-th file (from 0) of field `field_id`. The
/// engine finds the envelope by its own name ([`crate::workflow::ENVELOPE_NAME`]), which no
/// name of this form can be, whatever the file is called.
pub fn filespec_name(field_id: &str, index: usize) -> String {
    format!("signpdf-attachment-{field_id}-{}", index + 1)
}

/// What the field shows on the page: the file names, separated by commas.
pub fn display(files: &[AttachedFile]) -> String {
    files
        .iter()
        .map(|f| f.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> AttachedFile {
        AttachedFile::of(&AttachmentUpload {
            field_id: "f".into(),
            name: name.into(),
            media_type: "application/pdf".into(),
            data: b"%PDF-1.7 hello".to_vec(),
        })
    }

    #[test]
    fn values_round_trip_in_canonical_form_only() {
        let files = vec![file("a.pdf"), file("b é.pdf")];
        let v = encode_value(&files);
        assert!(v.starts_with(r#"[{"name":"a.pdf","type":"application/pdf","size":14,"sha256":""#));
        assert_eq!(parse_value(&v).unwrap(), files);
        // Same files, other spacing or member order: not canonical.
        let spaced = v.replace(",\"type\"", ", \"type\"");
        assert!(parse_value(&spaced).unwrap_err().contains("canonical"));
        assert!(parse_value("[]").is_err());
        assert!(parse_value("hello").is_err());
        let extra = v.replacen("\"name\"", "\"x\":1,\"name\"", 1);
        assert!(parse_value(&extra).is_err());
    }

    #[test]
    fn entries_are_checked() {
        let mut f = file("a.pdf");
        assert!(f.check().is_ok());
        f.name = "../x.pdf".into();
        assert!(f.check().unwrap_err().contains("slash"));
        f.name = "a\u{202E}fdp.exe".into();
        assert!(f.check().is_err());
        f = file("a.pdf");
        f.media_type = "Application/PDF".into();
        assert!(f.check().is_err());
        f = file("a.pdf");
        f.sha256 = "AB".repeat(32);
        assert!(f.check().is_err());
        f = file("a.pdf");
        f.size = MAX_FILE_BYTES as u64 + 1;
        assert!(f.check().is_err());
        let many = vec![file("a.pdf"); MAX_FILES_PER_FIELD + 1];
        assert!(parse_value(&encode_value(&many)).is_err());
    }

    #[test]
    fn uploads_read_base64_data() {
        let u: AttachmentUpload = serde_json::from_str(
            r#"{"field_id":"f1","name":"a.png","media_type":"image/png","data":"aGk="}"#,
        )
        .unwrap();
        assert_eq!(u.data, b"hi");
        assert_eq!(filespec_name("f1", 0), "signpdf-attachment-f1-1");
    }
}
