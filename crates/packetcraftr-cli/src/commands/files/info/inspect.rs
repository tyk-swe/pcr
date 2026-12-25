// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::Path;
use std::time::{Duration, SystemTime};

use packetcraftr_core::capture_file::{
    self, Budget, CaptureHeader, Endianness as CoreEndianness, MetadataBlockKind,
    PcapNgOption as CoreOption, RecordKind, Section as CoreSection, SourceTimestamp,
    TruncationNotice,
};
use packetcraftr_core::error::{Classification, Code, Kind};

use super::output::{
    CaptureFormat, Endianness, EntryStatus, FileEntry, Interface, PcapNgOption, Section,
    TimestampResolution,
};
use crate::command_options::OfflineCaptureLimits;
use crate::errors::CliError;
use crate::input::{CaptureInfoInput, open_capture_for_info};
use crate::output::capture::Compression;
use crate::output::frame::Timestamp;
use crate::output::hex::compact_hex;

pub(super) const MAX_RETAINED_SECTIONS: usize = 4_096;
pub(super) const MAX_RETAINED_METADATA_BYTES: usize = 16 * 1024 * 1024;

struct MetadataBudget {
    retained_bytes: usize,
    limit: usize,
}

impl MetadataBudget {
    const fn new(limit: usize) -> Self {
        Self {
            retained_bytes: 0,
            limit,
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), CliError> {
        let Some(total) = self
            .retained_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.limit)
        else {
            return Err(CliError::from_classification(
                Classification::new(
                    Code::PolicyCaptureStreamLimit,
                    Kind::Policy,
                    Some("reduce the capture's PCAPNG section and interface metadata"),
                ),
                format!(
                    "pcapng stream exceeds the retained-metadata budget of {} bytes",
                    self.limit
                ),
                Vec::new(),
            ));
        };
        self.retained_bytes = total;
        Ok(())
    }
}

pub(super) struct InspectOptions {
    pub header_only: bool,
    pub no_hash: bool,
    pub limits: OfflineCaptureLimits,
}

pub(super) struct InspectedFile {
    pub entry: FileEntry,
    pub truncation: Option<TruncationNotice>,
}

pub(super) fn inspect_path(
    control: &crate::invocation::Control,
    path: &Path,
    options: &InspectOptions,
) -> Result<InspectedFile, CliError> {
    let hash = !options.header_only && !options.no_hash;
    let CaptureInfoInput {
        mut reader,
        compression,
        file_size,
        fingerprint,
        encoded_bytes,
    } = open_capture_for_info(control, path, options.limits, hash)?;

    let format = CaptureFormat::from(reader.format());
    let endianness = Endianness::from(reader.endianness());
    let mut sections = Vec::new();
    let mut interfaces = Vec::new();
    let mut section_endianness = reader.endianness();
    let mut metadata_budget = MetadataBudget::new(MAX_RETAINED_METADATA_BYTES);

    match reader.header() {
        CaptureHeader::Pcap(_) => {
            for (index, interface) in reader.interfaces().iter().enumerate() {
                interfaces.push(Interface {
                    global_id: u32::try_from(index).unwrap_or(u32::MAX),
                    section: None,
                    local_id: None,
                    link_type: interface.link_type.0,
                    snap_length: interface.snap_len,
                    timestamp_resolution: TimestampResolution::from(interface.timestamp_resolution),
                    timestamp_offset: interface.timestamp_offset,
                    name: None,
                    description: None,
                    os: None,
                    hardware: None,
                    speed_bps: None,
                    fcs_length_bits: None,
                    comments: Vec::new(),
                    options: Vec::new(),
                });
            }
        }
        CaptureHeader::PcapNg(section) => {
            section_endianness = section.endianness;
            sections.push(build_section(section, &mut metadata_budget)?);
        }
    }

    if options.header_only {
        while let Some(record) = reader
            .next_initial_metadata_record()
            .map_err(CliError::classified)?
        {
            if let RecordKind::Metadata(MetadataBlockKind::InterfaceDescription {
                section,
                local_id,
                global_id,
                interface,
                options,
            }) = record.kind
            {
                interfaces.push(build_interface(
                    global_id,
                    section,
                    local_id,
                    &interface,
                    &options,
                    section_endianness,
                    &mut metadata_budget,
                )?);
            }
        }
        let declares_fcs = match format {
            CaptureFormat::Pcap => Some(reader.declares_fcs()),
            CaptureFormat::PcapNg => reader.declares_fcs().then_some(true),
        };
        return Ok(InspectedFile {
            entry: FileEntry {
                path: path.display().to_string(),
                status: EntryStatus::Ok,
                format: Some(format),
                endianness: Some(endianness),
                compression: Some(Compression::from(compression)),
                file_size,
                sha256: None,
                packets: None,
                captured_bytes: None,
                original_bytes: None,
                first_timestamp: None,
                last_timestamp: None,
                duration: None,
                average_packet_size: None,
                packets_per_second: None,
                bytes_per_second: None,
                strict_time_order: None,
                declares_fcs,
                packet_comments: None,
                sections,
                interfaces,
                error: None,
            },
            truncation: reader.truncation_notice(),
        });
    }

    let mut budget = Budget::new(options.limits.stream_limits()).map_err(CliError::classified)?;
    let mut original_bytes = 0_u64;
    let mut packet_comments = 0_u64;
    let mut first_timestamp: Option<SystemTime> = None;
    let mut last_timestamp: Option<SystemTime> = None;
    let mut previous_timestamp: Option<SourceTimestamp> = None;
    let mut strict_time_order = true;
    let mut saw_untimed_packet = false;

    while let Some(record) = reader
        .next_record_flooring()
        .map_err(CliError::classified)?
    {
        let source_timestamp = record.source_timestamp();
        match record.kind {
            RecordKind::Metadata(MetadataBlockKind::Section(section)) => {
                if sections.len() >= MAX_RETAINED_SECTIONS {
                    return Err(CliError::from_classification(
                        Classification::new(
                            Code::PolicyCaptureStreamLimit,
                            Kind::Policy,
                            Some(
                                "reduce the number of PCAPNG sections or inspect with --header-only",
                            ),
                        ),
                        format!(
                            "pcapng stream exceeds the retained-section limit of {MAX_RETAINED_SECTIONS}"
                        ),
                        Vec::new(),
                    ));
                }
                section_endianness = section.endianness;
                sections.push(build_section(&section, &mut metadata_budget)?);
            }
            RecordKind::Metadata(MetadataBlockKind::InterfaceDescription {
                section,
                local_id,
                global_id,
                interface,
                options,
            }) => {
                interfaces.push(build_interface(
                    global_id,
                    section,
                    local_id,
                    &interface,
                    &options,
                    section_endianness,
                    &mut metadata_budget,
                )?);
            }
            RecordKind::Packet { options, .. } => {
                let comment_hits = options.iter().filter(|opt| opt.code == 1).count() as u64;
                packet_comments = packet_comments.saturating_add(comment_hits);
                if let Some(frame) = record.frame {
                    budget
                        .charge(frame.captured_length())
                        .map_err(CliError::classified)?;
                    original_bytes =
                        original_bytes.saturating_add(u64::from(frame.original_length()));
                    if let Some(timestamp) = frame.timestamp {
                        first_timestamp = Some(match first_timestamp {
                            Some(current) => current.min(timestamp),
                            None => timestamp,
                        });
                        last_timestamp = Some(match last_timestamp {
                            Some(current) => current.max(timestamp),
                            None => timestamp,
                        });
                    }
                    match source_timestamp {
                        Some(source) => {
                            if let Some(previous) = previous_timestamp
                                && source <= previous
                            {
                                strict_time_order = false;
                            }
                            previous_timestamp = Some(source);
                        }
                        None => {
                            saw_untimed_packet = true;
                        }
                    }
                }
            }
            RecordKind::Metadata(_) => {}
        }
    }

    let packets = budget.frames();
    let captured_bytes = budget.captured_bytes();
    let duration = first_timestamp
        .zip(last_timestamp)
        .map(|(first, last)| last.duration_since(first).unwrap_or(Duration::ZERO));
    let average_packet_size = (packets > 0).then(|| captured_bytes as f64 / packets as f64);
    let duration_seconds = duration.map(|span| span.as_secs_f64()).filter(|s| *s > 0.0);
    let packets_per_second = duration_seconds.map(|seconds| packets as f64 / seconds);
    let bytes_per_second = duration_seconds.map(|seconds| captured_bytes as f64 / seconds);

    let first_timestamp = first_timestamp
        .map(Timestamp::try_from)
        .transpose()
        .map_err(CliError::classified)?;
    let last_timestamp = last_timestamp
        .map(Timestamp::try_from)
        .transpose()
        .map_err(CliError::classified)?;

    let (sha256, resolved_file_size) = match fingerprint {
        Some(fingerprint) => {
            let source = fingerprint.finish();
            (
                Some(source.sha256),
                file_size.or(Some(source.encoded_bytes)),
            )
        }
        None => (
            None,
            file_size.or_else(|| encoded_bytes.map(|counter| counter.bytes())),
        ),
    };

    let strict_time_order = if !strict_time_order {
        Some(false)
    } else if previous_timestamp.is_some() && !saw_untimed_packet {
        Some(true)
    } else {
        None
    };

    Ok(InspectedFile {
        entry: FileEntry {
            path: path.display().to_string(),
            status: EntryStatus::Ok,
            format: Some(format),
            endianness: Some(endianness),
            compression: Some(Compression::from(compression)),
            file_size: resolved_file_size,
            sha256,
            packets: Some(packets),
            captured_bytes: Some(captured_bytes),
            original_bytes: Some(original_bytes),
            first_timestamp,
            last_timestamp,
            duration,
            average_packet_size,
            packets_per_second,
            bytes_per_second,
            strict_time_order,
            declares_fcs: Some(reader.declares_fcs()),
            packet_comments: Some(packet_comments),
            sections,
            interfaces,
            error: None,
        },
        truncation: reader.truncation_notice(),
    })
}

fn lossy_utf8_len(bytes: &[u8]) -> usize {
    bytes
        .utf8_chunks()
        .map(|chunk| chunk.valid().len() + if chunk.invalid().is_empty() { 0 } else { 3 })
        .sum()
}

fn decode_lossy_utf8(bytes: &[u8], budget: &mut MetadataBudget) -> Result<String, CliError> {
    budget.charge(lossy_utf8_len(bytes))?;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn section_option_name(code: u16) -> Option<&'static str> {
    match code {
        1 => Some("opt_comment"),
        2 => Some("shb_hardware"),
        3 => Some("shb_os"),
        4 => Some("shb_userappl"),
        _ => None,
    }
}

fn interface_option_name(code: u16) -> Option<&'static str> {
    match code {
        1 => Some("opt_comment"),
        2 => Some("if_name"),
        3 => Some("if_description"),
        4 => Some("if_ipv4addr"),
        5 => Some("if_ipv6addr"),
        6 => Some("if_macaddr"),
        7 => Some("if_euiaddr"),
        8 => Some("if_speed"),
        9 => Some("if_tsresol"),
        10 => Some("if_tzone"),
        11 => Some("if_filter"),
        12 => Some("if_os"),
        13 => Some("if_fcslen"),
        14 => Some("if_tsoffset"),
        15 => Some("if_hardware"),
        16 => Some("if_txspeed"),
        17 => Some("if_rxspeed"),
        _ => None,
    }
}

fn encode_option(
    option: &CoreOption,
    name: Option<&'static str>,
    binary_hint: bool,
    budget: &mut MetadataBudget,
) -> Result<PcapNgOption, CliError> {
    if let Some(name) = name {
        budget.charge(name.len())?;
    }
    let bytes = option.value.as_ref();
    let (value, value_hex) = if !binary_hint && let Ok(text) = std::str::from_utf8(bytes) {
        budget.charge(text.len())?;
        (Some(text.to_owned()), None)
    } else {
        budget.charge(bytes.len().saturating_mul(2))?;
        (None, Some(compact_hex(bytes)))
    };
    Ok(PcapNgOption {
        code: option.code,
        name: name.map(str::to_owned),
        value,
        value_hex,
    })
}

fn encode_interface_filter(
    option: &CoreOption,
    budget: &mut MetadataBudget,
) -> Result<PcapNgOption, CliError> {
    let name = interface_option_name(option.code);
    if let Some(name) = name {
        budget.charge(name.len())?;
    }
    let bytes = option.value.as_ref();
    let (value, value_hex) = match bytes
        .strip_prefix(&[0])
        .and_then(|payload| std::str::from_utf8(payload).ok())
    {
        Some(text) => {
            budget.charge(text.len())?;
            (Some(text.to_owned()), None)
        }
        None => {
            budget.charge(bytes.len().saturating_mul(2))?;
            (None, Some(compact_hex(bytes)))
        }
    };
    Ok(PcapNgOption {
        code: option.code,
        name: name.map(str::to_owned),
        value,
        value_hex,
    })
}

fn build_section(section: &CoreSection, budget: &mut MetadataBudget) -> Result<Section, CliError> {
    budget.charge(size_of::<Section>())?;
    budget.charge(
        section
            .options
            .len()
            .saturating_mul(size_of::<PcapNgOption>()),
    )?;
    let mut hardware = None;
    let mut os = None;
    let mut user_application = None;
    let mut comments = Vec::new();
    let mut options = Vec::with_capacity(section.options.len());

    for option in &section.options {
        match option.code {
            1 => {
                budget.charge(size_of::<String>())?;
                comments.push(decode_lossy_utf8(&option.value, budget)?);
            }
            2 => hardware = Some(decode_lossy_utf8(&option.value, budget)?),
            3 => os = Some(decode_lossy_utf8(&option.value, budget)?),
            4 => user_application = Some(decode_lossy_utf8(&option.value, budget)?),
            _ => {}
        }
        options.push(encode_option(
            option,
            section_option_name(option.code),
            false,
            budget,
        )?);
    }

    Ok(Section {
        index: section.index,
        endianness: Endianness::from(section.endianness),
        version_major: section.major,
        version_minor: section.minor,
        section_length: section.length,
        hardware,
        os,
        user_application,
        comments,
        options,
    })
}

fn decode_u64(endianness: CoreEndianness, bytes: &[u8]) -> Option<u64> {
    let array: [u8; 8] = bytes.try_into().ok()?;
    Some(match endianness {
        CoreEndianness::Little => u64::from_le_bytes(array),
        CoreEndianness::Big => u64::from_be_bytes(array),
    })
}

fn build_interface(
    global_id: u32,
    section: u64,
    local_id: u32,
    interface: &capture_file::Interface,
    raw_options: &[CoreOption],
    endianness: CoreEndianness,
    budget: &mut MetadataBudget,
) -> Result<Interface, CliError> {
    budget.charge(size_of::<Interface>())?;
    budget.charge(raw_options.len().saturating_mul(size_of::<PcapNgOption>()))?;
    let mut name = None;
    let mut description = None;
    let mut os = None;
    let mut hardware = None;
    let mut speed_bps = None;
    let mut fcs_length_bits = None;
    let mut comments = Vec::new();
    let mut options = Vec::with_capacity(raw_options.len());

    for option in raw_options {
        let binary_hint = matches!(option.code, 4..=10 | 13 | 14 | 16 | 17);
        match option.code {
            1 => {
                budget.charge(size_of::<String>())?;
                comments.push(decode_lossy_utf8(&option.value, budget)?);
            }
            2 => name = Some(decode_lossy_utf8(&option.value, budget)?),
            3 => description = Some(decode_lossy_utf8(&option.value, budget)?),
            8 => speed_bps = decode_u64(endianness, &option.value),
            12 => os = Some(decode_lossy_utf8(&option.value, budget)?),
            13 if option.value.len() == 1 => fcs_length_bits = Some(option.value[0]),
            15 => hardware = Some(decode_lossy_utf8(&option.value, budget)?),
            _ => {}
        }
        options.push(if option.code == 11 {
            encode_interface_filter(option, budget)?
        } else {
            encode_option(
                option,
                interface_option_name(option.code),
                binary_hint,
                budget,
            )?
        });
    }

    Ok(Interface {
        global_id,
        section: Some(section),
        local_id: Some(local_id),
        link_type: interface.link_type.0,
        snap_length: interface.snap_len,
        timestamp_resolution: TimestampResolution::from(interface.timestamp_resolution),
        timestamp_offset: interface.timestamp_offset,
        name,
        description,
        os,
        hardware,
        speed_bps,
        fcs_length_bits,
        comments,
        options,
    })
}
