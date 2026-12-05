// SPDX-License-Identifier: GPL-2.0-or-later
use quick_xml::{events::Event, name::ResolveResult, reader::NsReader};

use crate::{
    MetadataError,
    limits::{MAX_FILELISTS_COMPRESSED_BYTES, MAX_FILELISTS_OPEN_BYTES, checked_total_open},
    xml::{attribute, decode_text, default_namespace, parse_number},
};

pub const MAX_PRIMARY_COMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_PRIMARY_OPEN_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataRecord {
    pub href: String,
    pub checksum: String,
    pub size: u64,
    pub open_checksum: String,
    pub open_size: u64,
}

pub type PrimaryRecord = MetadataRecord;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuxiliaryRecord {
    pub href: String,
    pub checksum: String,
    pub size: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RepomdFreshness {
    pub revision: Option<String>,
    pub primary_timestamp: Option<u64>,
    pub filelists_timestamp: Option<u64>,
    pub max_timestamp: Option<u64>,
}

impl RepomdFreshness {
    pub fn effective_timestamp(&self) -> Option<u64> {
        self.max_timestamp
            .or(self.primary_timestamp)
            .or(self.filelists_timestamp)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepomdRecords {
    pub primary: MetadataRecord,
    pub filelists: MetadataRecord,
    pub group: Option<AuxiliaryRecord>,
    pub modules: Option<AuxiliaryRecord>,
    pub updateinfo: Option<AuxiliaryRecord>,
    pub freshness: RepomdFreshness,
}

pub fn verify_repomd_monotonicity(
    previous: &RepomdFreshness,
    candidate: &RepomdFreshness,
) -> Result<(), MetadataError> {
    if let Some(prev_ts) = previous.effective_timestamp() {
        match candidate.effective_timestamp() {
            Some(cand_ts) if cand_ts < prev_ts => {
                return Err(MetadataError::Rollback {
                    previous_timestamp: prev_ts,
                    candidate_timestamp: cand_ts,
                });
            }
            None => {
                return Err(MetadataError::Rollback {
                    previous_timestamp: prev_ts,
                    candidate_timestamp: 0,
                });
            }
            Some(_) => {}
        }
    }
    if let (Some(prev_rev), Some(cand_rev)) =
        (previous.revision.as_deref(), candidate.revision.as_deref())
        && let (Ok(prev_num), Ok(cand_num)) = (prev_rev.parse::<u64>(), cand_rev.parse::<u64>())
        && cand_num < prev_num
    {
        return Err(MetadataError::Rollback {
            previous_timestamp: prev_num,
            candidate_timestamp: cand_num,
        });
    }
    Ok(())
}

pub fn verify_repomd_not_stale(
    freshness: &RepomdFreshness,
    now_unix: u64,
    max_age_seconds: u64,
) -> Result<(), MetadataError> {
    if let Some(timestamp) = freshness.effective_timestamp()
        && now_unix.saturating_sub(timestamp) > max_age_seconds
    {
        return Err(MetadataError::StaleMetadata {
            timestamp,
            now_unix,
            max_age_seconds,
        });
    }
    Ok(())
}

pub fn parse_repomd(input: &[u8]) -> Result<PrimaryRecord, MetadataError> {
    parse_document(input, false)?
        .primary
        .ok_or(MetadataError::MissingPrimary)
}

pub fn parse_repomd_records(input: &[u8]) -> Result<RepomdRecords, MetadataError> {
    let parsed = parse_document(input, true)?;
    let primary = parsed.primary.ok_or(MetadataError::MissingPrimary)?;
    let filelists = parsed.filelists.ok_or(MetadataError::MissingFilelists)?;
    checked_total_open([primary.open_size, filelists.open_size])?;
    Ok(RepomdRecords {
        primary,
        filelists,
        group: parsed.group,
        modules: parsed.modules,
        updateinfo: parsed.updateinfo,
        freshness: RepomdFreshness {
            revision: parsed.revision,
            primary_timestamp: parsed.primary_timestamp,
            filelists_timestamp: parsed.filelists_timestamp,
            max_timestamp: parsed.max_timestamp,
        },
    })
}

#[derive(Default)]
struct Document {
    primary: Option<MetadataRecord>,
    filelists: Option<MetadataRecord>,
    group: Option<AuxiliaryRecord>,
    modules: Option<AuxiliaryRecord>,
    updateinfo: Option<AuxiliaryRecord>,
    revision: Option<String>,
    in_revision: bool,
    primary_timestamp: Option<u64>,
    filelists_timestamp: Option<u64>,
    max_timestamp: Option<u64>,
    root_seen: bool,
    root_closed: bool,
    declaration_seen: bool,
}

#[derive(Default)]
struct Builder {
    kind: Option<String>,
    field: Option<Vec<u8>>,
    href: Option<String>,
    checksum: Option<String>,
    size: Option<u64>,
    open_checksum: Option<String>,
    open_size: Option<u64>,
    timestamp: Option<u64>,
}

fn parse_document(input: &[u8], require_filelists: bool) -> Result<Document, MetadataError> {
    let mut reader = NsReader::from_reader(input);
    reader.config_mut().trim_text(true);
    reader.config_mut().check_end_names = true;
    let mut document = Document::default();
    let mut current = Builder::default();
    loop {
        match reader.read_resolved_event() {
            Ok((namespace, Event::Start(event))) if !document.root_seen => {
                let valid = resolved_is_valid(&namespace);
                if event.name().as_ref() != b"repomd"
                    || default_namespace(&reader, &event)?.as_deref()
                        != Some("http://linux.duke.edu/metadata/repo")
                {
                    return Err(MetadataError::Xml(
                        "unexpected repomd root or namespace".into(),
                    ));
                }
                if !valid {
                    return Err(MetadataError::Xml(
                        "unexpected repomd resolved namespace".into(),
                    ));
                }
                document.root_seen = true;
            }
            Ok((_, Event::Start(_))) if document.root_closed => {
                return Err(MetadataError::Xml("element outside repomd root".into()));
            }
            Ok((namespace, Event::Start(event))) => {
                let valid = resolved_is_valid(&namespace);
                start(&reader, &event, &mut document, &mut current)?;
                if !valid {
                    return Err(MetadataError::Xml(
                        "unexpected repomd resolved namespace".into(),
                    ));
                }
            }
            Ok((_, Event::Empty(_))) if !document.root_seen || document.root_closed => {
                return Err(MetadataError::Xml("element outside repomd root".into()));
            }
            Ok((namespace, Event::Empty(event))) => {
                let valid = resolved_is_valid(&namespace);
                empty(&reader, &event, &document, &mut current)?;
                if !valid {
                    return Err(MetadataError::Xml(
                        "unexpected repomd resolved namespace".into(),
                    ));
                }
            }
            Ok((_, Event::Text(event))) if current.kind.is_some() => text(&event, &mut current)?,
            Ok((_, Event::Text(event))) if document.in_revision => {
                revision_text(&event, &mut document)?;
            }
            Ok((_, Event::Text(event)))
                if !decode_text(&event)?.trim().is_empty()
                    && (!document.root_seen || document.root_closed) =>
            {
                return Err(MetadataError::Xml("text outside repomd root".into()));
            }
            Ok((_, Event::End(event))) if event.name().as_ref() == b"data" => finish_record(
                &mut document,
                std::mem::take(&mut current),
                require_filelists,
            )?,
            Ok((_, Event::End(event))) if event.name().as_ref() == b"revision" => {
                document.in_revision = false;
            }
            Ok((_, Event::End(event))) if event.name().as_ref() == b"repomd" => {
                document.root_closed = true
            }
            Ok((_, Event::End(_))) if !document.root_seen || document.root_closed => {
                return Err(MetadataError::Xml("end element outside repomd root".into()));
            }
            Ok((_, Event::End(_))) => current.field = None,
            Ok((_, Event::Decl(_))) if !document.root_seen && !document.declaration_seen => {
                document.declaration_seen = true
            }
            Ok((_, Event::Decl(_) | Event::DocType(_))) => {
                return Err(MetadataError::Xml(
                    "misplaced XML declaration or doctype".into(),
                ));
            }
            Ok((_, Event::Comment(_) | Event::PI(_))) => {}
            Ok((_, Event::Eof)) => break,
            Ok((_, _)) if !document.root_seen || document.root_closed => {
                return Err(MetadataError::Xml("content outside repomd root".into()));
            }
            Err(error) => return Err(MetadataError::Xml(error.to_string())),
            _ => {}
        }
    }
    if !document.root_seen || !document.root_closed {
        return Err(MetadataError::Xml("incomplete repomd root".into()));
    }
    if document.primary.is_none() {
        return Err(MetadataError::MissingPrimary);
    }
    if require_filelists && document.filelists.is_none() {
        return Err(MetadataError::MissingFilelists);
    }
    Ok(document)
}

fn start(
    reader: &NsReader<&[u8]>,
    event: &quick_xml::events::BytesStart<'_>,
    document: &mut Document,
    builder: &mut Builder,
) -> Result<(), MetadataError> {
    namespace(reader, event, document)?;
    if event.name().as_ref() == b"data" {
        builder.kind = attribute(reader, event, b"type")?;
    } else if builder.kind.is_none() && event.name().as_ref() == b"revision" {
        if document.revision.is_some() || document.in_revision {
            return Err(MetadataError::DuplicateRecord("revision".into()));
        }
        document.in_revision = true;
    } else if builder.kind.is_some() {
        match event.name().as_ref() {
            b"checksum" | b"open-checksum" => {
                let kind = attribute(reader, event, b"type")?.unwrap_or_default();
                if kind != "sha256" {
                    return Err(MetadataError::UnsupportedChecksum(kind));
                }
                builder.field = Some(event.name().as_ref().to_vec());
            }
            b"size" | b"open-size" | b"timestamp" => {
                builder.field = Some(event.name().as_ref().to_vec());
            }
            _ => {}
        }
    }
    Ok(())
}

fn empty(
    reader: &NsReader<&[u8]>,
    event: &quick_xml::events::BytesStart<'_>,
    document: &Document,
    builder: &mut Builder,
) -> Result<(), MetadataError> {
    namespace(reader, event, document)?;
    if builder.kind.is_some() && event.name().as_ref() == b"location" {
        builder.href = attribute(reader, event, b"href")?;
    }
    Ok(())
}

fn namespace(
    reader: &NsReader<&[u8]>,
    event: &quick_xml::events::BytesStart<'_>,
    document: &Document,
) -> Result<(), MetadataError> {
    if !document.root_seen || document.root_closed {
        return Err(MetadataError::Xml("element outside repomd root".into()));
    }
    if event.name().as_ref().contains(&b':') {
        return Err(MetadataError::Xml(
            "unexpected repomd namespace prefix".into(),
        ));
    }
    if default_namespace(reader, event)?
        .is_some_and(|value| value != "http://linux.duke.edu/metadata/repo")
    {
        return Err(MetadataError::Xml("unexpected repomd namespace".into()));
    }
    Ok(())
}

fn revision_text(
    event: &quick_xml::events::BytesText<'_>,
    document: &mut Document,
) -> Result<(), MetadataError> {
    let value = decode_text(event)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(MetadataError::Xml("invalid repomd revision".into()));
    }
    if document.revision.replace(trimmed.to_owned()).is_some() {
        return Err(MetadataError::DuplicateRecord("revision".into()));
    }
    Ok(())
}

fn text(
    event: &quick_xml::events::BytesText<'_>,
    builder: &mut Builder,
) -> Result<(), MetadataError> {
    let value = decode_text(event)?;
    match builder.field.as_deref() {
        Some(b"checksum") => builder.checksum = Some(value),
        Some(b"open-checksum") => builder.open_checksum = Some(value),
        Some(b"size") => builder.size = Some(parse_number(&value)?),
        Some(b"open-size") => builder.open_size = Some(parse_number(&value)?),
        Some(b"timestamp") => {
            let timestamp = parse_number(&value)?;
            if builder.timestamp.replace(timestamp).is_some() {
                return Err(MetadataError::DuplicateRecord("timestamp".into()));
            }
        }
        _ => {}
    }
    Ok(())
}

fn note_timestamp(slot: &mut Option<u64>, timestamp: Option<u64>) {
    if let Some(ts) = timestamp {
        *slot = Some(slot.map_or(ts, |existing| existing.max(ts)));
    }
}

fn finish_record(
    document: &mut Document,
    builder: Builder,
    collect_filelists: bool,
) -> Result<(), MetadataError> {
    let Some(kind) = builder.kind.clone() else {
        return Ok(());
    };
    let timestamp = builder.timestamp;
    if kind == "filelists" && !collect_filelists {
        return Ok(());
    }
    if matches!(kind.as_str(), "group" | "modules" | "updateinfo") {
        if !collect_filelists {
            return Ok(());
        }
        let record = build_auxiliary(builder, 512 * 1024 * 1024)?;
        let slot = match kind.as_str() {
            "group" => &mut document.group,
            "modules" => &mut document.modules,
            "updateinfo" => &mut document.updateinfo,
            _ => unreachable!(),
        };
        if slot.replace(record).is_some() {
            return Err(MetadataError::DuplicateRecord(kind));
        }
        note_timestamp(&mut document.max_timestamp, timestamp);
        return Ok(());
    }
    let limits = match kind.as_str() {
        "primary" => Some((MAX_PRIMARY_COMPRESSED_BYTES, MAX_PRIMARY_OPEN_BYTES)),
        "filelists" => Some((MAX_FILELISTS_COMPRESSED_BYTES, MAX_FILELISTS_OPEN_BYTES)),
        _ => None,
    };
    let Some((compressed_limit, open_limit)) = limits else {
        return Ok(());
    };
    let record = build(builder, compressed_limit, open_limit)?;
    let slot = if kind == "primary" {
        document.primary_timestamp = timestamp;
        &mut document.primary
    } else {
        document.filelists_timestamp = timestamp;
        &mut document.filelists
    };
    if slot.replace(record).is_some() {
        return Err(MetadataError::DuplicateRecord(kind));
    }
    note_timestamp(&mut document.max_timestamp, timestamp);
    Ok(())
}

fn build_auxiliary(
    builder: Builder,
    compressed_limit: u64,
) -> Result<AuxiliaryRecord, MetadataError> {
    let href = builder.href.ok_or(MetadataError::MissingPrimary)?;
    validate_location(&href)?;
    let checksum = valid_checksum(builder.checksum.ok_or(MetadataError::MissingPrimary)?)?;
    let size = bounded(
        builder.size.ok_or(MetadataError::MissingPrimary)?,
        compressed_limit,
    )?;
    if size == 0 {
        return Err(MetadataError::SizeMismatch {
            expected: 1,
            actual: 0,
        });
    }
    Ok(AuxiliaryRecord {
        href,
        checksum,
        size,
    })
}

fn build(
    builder: Builder,
    compressed_limit: u64,
    open_limit: u64,
) -> Result<MetadataRecord, MetadataError> {
    let href = builder.href.ok_or(MetadataError::MissingPrimary)?;
    validate_location(&href)?;
    let checksum = valid_checksum(builder.checksum.ok_or(MetadataError::MissingPrimary)?)?;
    let open_checksum =
        valid_checksum(builder.open_checksum.ok_or(MetadataError::MissingPrimary)?)?;
    let size = bounded(
        builder.size.ok_or(MetadataError::MissingPrimary)?,
        compressed_limit,
    )?;
    let open_size = bounded(
        builder.open_size.ok_or(MetadataError::MissingPrimary)?,
        open_limit,
    )?;
    Ok(MetadataRecord {
        href,
        checksum,
        size,
        open_checksum,
        open_size,
    })
}

fn valid_checksum(value: String) -> Result<String, MetadataError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(MetadataError::UnsupportedChecksum(value));
    }
    Ok(value.to_ascii_lowercase())
}
fn bounded(value: u64, maximum: u64) -> Result<u64, MetadataError> {
    if value > maximum {
        return Err(MetadataError::SizeMismatch {
            expected: maximum,
            actual: value,
        });
    }
    Ok(value)
}
fn validate_location(href: &str) -> Result<(), MetadataError> {
    let lowered = href.to_ascii_lowercase();
    if href.is_empty()
        || !href.starts_with("repodata/")
        || href.starts_with('/')
        || href.contains("//")
        || href.contains('\\')
        || href.contains('?')
        || href.contains('#')
        || href.contains('%')
        || href.chars().any(char::is_control)
        || href
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || lowered.contains("://")
    {
        return Err(MetadataError::UnsafeLocation(href.to_owned()));
    }
    Ok(())
}
fn resolved_is_valid(namespace: &ResolveResult<'_>) -> bool {
    matches!(namespace, ResolveResult::Bound(actual) if actual.as_ref() == b"http://linux.duke.edu/metadata/repo")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: &str, checksum: char, href: &str, size: u64, opened: bool) -> String {
        let open = if opened {
            format!(
                "<open-checksum type=\"sha256\">{}</open-checksum><open-size>{size}</open-size>",
                checksum.to_string().repeat(64)
            )
        } else {
            String::new()
        };
        format!(
            "<data type=\"{kind}\"><checksum type=\"sha256\">{}</checksum>{open}<location href=\"{href}\"/><size>{size}</size></data>",
            checksum.to_string().repeat(64)
        )
    }

    fn document(extra: &str) -> Vec<u8> {
        format!(
            "<repomd xmlns=\"http://linux.duke.edu/metadata/repo\">{}{}{extra}</repomd>",
            record("primary", 'a', "repodata/primary.xml.zst", 10, true),
            record("filelists", 'b', "repodata/filelists.xml.zst", 20, true),
        )
        .into_bytes()
    }

    #[test]
    fn optional_auxiliary_records_are_exact_checksum_bound_records() {
        let extra = format!(
            "{}{}{}{}",
            record("group", 'c', "repodata/comps.xml.zst", 30, false),
            record("group_zck", 'd', "repodata/comps.xml.zck", 40, false),
            record("modules", 'e', "repodata/modules.yaml.zst", 50, false),
            record("updateinfo", 'f', "repodata/updateinfo.xml.zst", 60, false),
        );
        let parsed = parse_repomd_records(&document(&extra)).expect("optional records");
        assert_eq!(parsed.group.expect("group").checksum, "c".repeat(64));
        assert_eq!(parsed.modules.expect("modules").size, 50);
        assert_eq!(parsed.updateinfo.expect("updateinfo").size, 60);
    }

    #[test]
    fn optional_records_reject_duplicates_unsafe_locations_and_zero_sizes() {
        let group = record("group", 'c', "repodata/comps.xml.zst", 30, false);
        assert!(parse_repomd_records(&document(&format!("{group}{group}"))).is_err());
        assert!(
            parse_repomd_records(&document(&record(
                "group",
                'c',
                "../comps.xml.zst",
                30,
                false
            )))
            .is_err()
        );
        assert!(
            parse_repomd_records(&document(&record(
                "modules",
                'e',
                "repodata/modules.yaml.zst",
                0,
                false
            )))
            .is_err()
        );
        let updateinfo = record("updateinfo", 'f', "repodata/updateinfo.xml.zst", 60, false);
        assert!(parse_repomd_records(&document(&format!("{updateinfo}{updateinfo}"))).is_err());
    }

    #[test]
    fn parses_revision_and_timestamps_and_enforces_monotonicity_and_staleness() {
        let xml = format!(
            "<repomd xmlns=\"http://linux.duke.edu/metadata/repo\">\
             <revision>1704067200</revision>\
             <data type=\"primary\"><checksum type=\"sha256\">{}</checksum>\
             <open-checksum type=\"sha256\">{}</open-checksum>\
             <location href=\"repodata/primary.xml.zst\"/>\
             <timestamp>1783868691</timestamp><size>10</size><open-size>20</open-size></data>\
             <data type=\"filelists\"><checksum type=\"sha256\">{}</checksum>\
             <open-checksum type=\"sha256\">{}</open-checksum>\
             <location href=\"repodata/filelists.xml.zst\"/>\
             <timestamp>1783868700</timestamp><size>15</size><open-size>30</open-size></data>\
             </repomd>",
            "a".repeat(64),
            "a".repeat(64),
            "b".repeat(64),
            "b".repeat(64),
        );
        let parsed = parse_repomd_records(xml.as_bytes()).expect("timestamped repomd");
        assert_eq!(parsed.freshness.revision.as_deref(), Some("1704067200"));
        assert_eq!(parsed.freshness.primary_timestamp, Some(1783868691));
        assert_eq!(parsed.freshness.filelists_timestamp, Some(1783868700));
        assert_eq!(parsed.freshness.effective_timestamp(), Some(1783868700));

        let equal = parsed.freshness.clone();
        assert!(verify_repomd_monotonicity(&parsed.freshness, &equal).is_ok());

        let newer = RepomdFreshness {
            revision: Some("1704067300".into()),
            primary_timestamp: Some(1783868800),
            filelists_timestamp: Some(1783868800),
            max_timestamp: Some(1783868800),
        };
        assert!(verify_repomd_monotonicity(&parsed.freshness, &newer).is_ok());

        let rolled_back = RepomdFreshness {
            revision: Some("1704067200".into()),
            primary_timestamp: Some(1783868600),
            filelists_timestamp: Some(1783868600),
            max_timestamp: Some(1783868600),
        };
        assert_eq!(
            verify_repomd_monotonicity(&parsed.freshness, &rolled_back),
            Err(MetadataError::Rollback {
                previous_timestamp: 1783868700,
                candidate_timestamp: 1783868600,
            })
        );

        let stripped = RepomdFreshness::default();
        assert_eq!(
            verify_repomd_monotonicity(&parsed.freshness, &stripped),
            Err(MetadataError::Rollback {
                previous_timestamp: 1783868700,
                candidate_timestamp: 0,
            })
        );

        let revision_downgrade = RepomdFreshness {
            revision: Some("1704067100".into()),
            primary_timestamp: Some(1783868700),
            filelists_timestamp: Some(1783868700),
            max_timestamp: Some(1783868700),
        };
        assert_eq!(
            verify_repomd_monotonicity(&parsed.freshness, &revision_downgrade),
            Err(MetadataError::Rollback {
                previous_timestamp: 1704067200,
                candidate_timestamp: 1704067100,
            })
        );

        assert!(verify_repomd_not_stale(&parsed.freshness, 1783869000, 600).is_ok());
        assert_eq!(
            verify_repomd_not_stale(&parsed.freshness, 1783870000, 600),
            Err(MetadataError::StaleMetadata {
                timestamp: 1783868700,
                now_unix: 1783870000,
                max_age_seconds: 600,
            })
        );

        let dup_rev = xml.replace(
            "<revision>1704067200</revision>",
            "<revision>1</revision><revision>2</revision>",
        );
        assert_eq!(
            parse_repomd_records(dup_rev.as_bytes()),
            Err(MetadataError::DuplicateRecord("revision".into()))
        );

        let bad_ts = xml.replace(
            "<timestamp>1783868691</timestamp>",
            "<timestamp>bad</timestamp>",
        );
        assert_eq!(
            parse_repomd_records(bad_ts.as_bytes()),
            Err(MetadataError::InvalidNumber("bad".into()))
        );
    }
}
