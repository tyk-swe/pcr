// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::output::{EntryStatus, FileEntry, Interface, PcapNgOption, Section};
use crate::errors::CliError;
use crate::terminal::{duration_text, terminal_safe, write_stdout_line};

pub(super) fn render_entry(
    invocation: &crate::invocation::Invocation,
    entry: &FileEntry,
    first: bool,
) -> Result<(), CliError> {
    if entry.status == EntryStatus::Error {
        return Ok(());
    }
    if !first {
        write_stdout_line(invocation, format_args!(""))?;
    }
    write_stdout_line(
        invocation,
        format_args!("File name:           {}", terminal_safe(&entry.path)),
    )?;
    if let Some(format) = entry.format {
        write_stdout_line(
            invocation,
            format_args!("Format:              {}", format.as_str()),
        )?;
    }
    if let Some(endianness) = entry.endianness {
        write_stdout_line(
            invocation,
            format_args!("Endianness:          {}", endianness.as_str()),
        )?;
    }
    if let Some(compression) = entry.compression {
        write_stdout_line(
            invocation,
            format_args!("Compression:         {}", compression.as_str()),
        )?;
    }
    if let Some(file_size) = entry.file_size {
        write_stdout_line(
            invocation,
            format_args!("File size:           {file_size} bytes"),
        )?;
    }
    if let Some(sha256) = &entry.sha256 {
        write_stdout_line(invocation, format_args!("SHA256:              {sha256}"))?;
    }
    if let Some(packets) = entry.packets {
        write_stdout_line(invocation, format_args!("Packets:             {packets}"))?;
    }
    if let Some(captured_bytes) = entry.captured_bytes {
        write_stdout_line(
            invocation,
            format_args!("Captured bytes:      {captured_bytes}"),
        )?;
    }
    if let Some(original_bytes) = entry.original_bytes {
        write_stdout_line(
            invocation,
            format_args!("Original bytes:      {original_bytes}"),
        )?;
    }
    if let Some(first_ts) = entry.first_timestamp {
        write_stdout_line(invocation, format_args!("First timestamp:     {first_ts}"))?;
    }
    if let Some(last_ts) = entry.last_timestamp {
        write_stdout_line(invocation, format_args!("Last timestamp:      {last_ts}"))?;
    }
    if let Some(duration) = entry.duration {
        write_stdout_line(
            invocation,
            format_args!("Duration:            {}", duration_text(duration)),
        )?;
    }
    if let Some(average) = entry.average_packet_size {
        write_stdout_line(
            invocation,
            format_args!("Average packet size: {average:.2} bytes"),
        )?;
    }
    if let Some(rate) = entry.packets_per_second {
        write_stdout_line(
            invocation,
            format_args!("Packet rate:         {rate:.2} packets/s"),
        )?;
    }
    if let Some(rate) = entry.bytes_per_second {
        write_stdout_line(
            invocation,
            format_args!("Byte rate:           {rate:.2} bytes/s"),
        )?;
    }
    if let Some(strict) = entry.strict_time_order {
        write_stdout_line(
            invocation,
            format_args!("Strict time order:   {}", yes_no(strict)),
        )?;
    }
    if let Some(fcs) = entry.declares_fcs {
        write_stdout_line(
            invocation,
            format_args!("Declared FCS:        {}", yes_no(fcs)),
        )?;
    }
    if let Some(packet_comments) = entry.packet_comments
        && packet_comments > 0
    {
        write_stdout_line(
            invocation,
            format_args!("Packet comments:     {packet_comments}"),
        )?;
    }
    for section in &entry.sections {
        render_section(invocation, section)?;
    }
    for interface in &entry.interfaces {
        render_interface(invocation, interface)?;
    }
    Ok(())
}

fn render_section(
    invocation: &crate::invocation::Invocation,
    section: &Section,
) -> Result<(), CliError> {
    write_stdout_line(
        invocation,
        format_args!(
            "Section {}:           version {}.{}, endianness {}",
            section.index,
            section.version_major,
            section.version_minor,
            section.endianness.as_str(),
        ),
    )?;
    if let Some(hardware) = &section.hardware {
        write_stdout_line(
            invocation,
            format_args!("  Hardware:          {}", terminal_safe(hardware)),
        )?;
    }
    if let Some(os) = &section.os {
        write_stdout_line(
            invocation,
            format_args!("  OS:                {}", terminal_safe(os)),
        )?;
    }
    if let Some(app) = &section.user_application {
        write_stdout_line(
            invocation,
            format_args!("  Application:       {}", terminal_safe(app)),
        )?;
    }
    for comment in &section.comments {
        write_stdout_line(
            invocation,
            format_args!("  Comment:           {}", terminal_safe(comment)),
        )?;
    }
    for option in &section.options {
        render_option(invocation, option)?;
    }
    Ok(())
}

fn render_interface(
    invocation: &crate::invocation::Invocation,
    interface: &Interface,
) -> Result<(), CliError> {
    match (interface.section, interface.local_id) {
        (Some(section), Some(local_id)) => write_stdout_line(
            invocation,
            format_args!(
                "Interface {}:         section {section}, local {local_id}, link-type {}, snaplen {}, ts-resolution {}",
                interface.global_id,
                interface.link_type,
                interface.snap_length,
                interface.timestamp_resolution,
            ),
        )?,
        _ => write_stdout_line(
            invocation,
            format_args!(
                "Interface {}:         link-type {}, snaplen {}, ts-resolution {}",
                interface.global_id,
                interface.link_type,
                interface.snap_length,
                interface.timestamp_resolution,
            ),
        )?,
    }
    if let Some(name) = &interface.name {
        write_stdout_line(
            invocation,
            format_args!("  Name:              {}", terminal_safe(name)),
        )?;
    }
    if let Some(description) = &interface.description {
        write_stdout_line(
            invocation,
            format_args!("  Description:       {}", terminal_safe(description)),
        )?;
    }
    if let Some(os) = &interface.os {
        write_stdout_line(
            invocation,
            format_args!("  OS:                {}", terminal_safe(os)),
        )?;
    }
    if let Some(hardware) = &interface.hardware {
        write_stdout_line(
            invocation,
            format_args!("  Hardware:          {}", terminal_safe(hardware)),
        )?;
    }
    if let Some(speed) = interface.speed_bps {
        write_stdout_line(invocation, format_args!("  Speed:             {speed} bps"))?;
    }
    if let Some(fcs) = interface.fcs_length_bits {
        write_stdout_line(invocation, format_args!("  FCS length:        {fcs} bits"))?;
    }
    for comment in &interface.comments {
        write_stdout_line(
            invocation,
            format_args!("  Comment:           {}", terminal_safe(comment)),
        )?;
    }
    for option in &interface.options {
        render_option(invocation, option)?;
    }
    Ok(())
}

fn render_option(
    invocation: &crate::invocation::Invocation,
    option: &PcapNgOption,
) -> Result<(), CliError> {
    let label = match &option.name {
        Some(name) => format!("{} ({})", terminal_safe(name), option.code),
        None => format!("code {}", option.code),
    };
    let value = match (&option.value, &option.value_hex) {
        (Some(text), _) => terminal_safe(text),
        (None, Some(hex)) => format!("0x{}", terminal_safe(hex)),
        (None, None) => String::new(),
    };
    write_stdout_line(
        invocation,
        format_args!("  Option:            {label} = {value}"),
    )
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}
