// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Presentation metadata layered over command-owned argument definitions.

use super::{Command, Entry};

const SHORT_HELP_HIDDEN: &[&str] = &[
    "tls-port",
    "ip-idle-expiry-ms",
    "tcp-idle-expiry-ms",
    "quic-idle-expiry-ms",
    "ip-overlap",
    "snap-length",
    "capture-buffer-bytes",
    "traceroute-strategy",
    "traceroute-port",
    "traceroute-first-hop",
    "traceroute-attempts",
];

const SHORT_HELP_BOUNDS: &[&str] = &["max-frames", "timeout-ms", "max-duration-ms", "rate"];

fn heading(name: &str) -> &'static str {
    if matches!(name, "allow" | "dry-run") || name.starts_with("allow-") || name.contains("policy")
    {
        "Policy"
    } else if matches!(
        name,
        "packet"
            | "packet-file"
            | "hex"
            | "file"
            | "input"
            | "path"
            | "directory"
            | "name"
            | "targets"
            | "targets-file"
            | "server"
            | "query"
            | "interface"
    ) {
        "Input"
    } else if name.starts_with("discovery") || name == "unresponsive-hosts" {
        "Discovery"
    } else if name.starts_with("identify") || name.starts_with("reverse-dns") {
        "Identification"
    } else if name.contains("window")
        || name.contains("backoff")
        || matches!(
            name,
            "adaptive"
                | "host-timeout-ms"
                | "min-timeout-ms"
                | "max-timeout-ms"
                | "rate"
                | "max-in-flight"
        )
    {
        "Scheduling"
    } else if matches!(
        name,
        "filter"
            | "decode-as"
            | "tls-port"
            | "field"
            | "stream"
            | "table"
            | "frames"
            | "frame"
            | "every"
            | "link-type"
            | "family"
    ) || name.starts_with("exclude")
    {
        "Selection and decoding"
    } else if name.starts_with("max-")
        || name.contains("-max-")
        || name.ends_with("timeout-ms")
        || name == "count"
    {
        "Limits"
    } else if matches!(
        name,
        "tree" | "dissect" | "output-file" | "write" | "compression"
    ) || name.starts_with("output-")
    {
        "Output"
    } else {
        "Operation"
    }
}

fn show_in_short_help(arg: &clap::Arg, name: &str, section: &str) -> bool {
    if arg.is_positional() || arg.is_required_set() {
        return true;
    }
    if SHORT_HELP_HIDDEN.contains(&name) {
        return false;
    }
    if SHORT_HELP_BOUNDS.contains(&name) {
        return true;
    }
    matches!(
        section,
        "Input" | "Selection and decoding" | "Operation" | "Output" | "Policy"
    )
}

pub(super) fn leaf(command: clap::Command, entry: &Entry) -> clap::Command {
    let examples = command
        .get_after_long_help()
        .map(ToString::to_string)
        .unwrap_or_default();
    let short_examples = short_examples(&examples);
    let formats = Command::ALL
        .iter()
        .find(|command| command.as_str() == entry.identifier)
        .map(|command| {
            command
                .formats()
                .iter()
                .map(|format| format.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_else(|| "text".to_owned());
    let full = format!(
        "{examples}\n\nSupported output formats: {formats}.\nUse -v/--verbose for retained evidence and technical details in text output.\nCommand: packetcraftr {}.",
        entry.path()
    );
    let short = format!(
        "{}\n\nUse --help for all options, defaults, formats, and prerequisites.",
        short_examples.map_or_else(
            || format!("Example:\n  packetcraftr {} --help", entry.path()),
            |examples| format!("Examples:\n{examples}")
        )
    );
    let mut order = 0;
    command
        .mut_args(|arg| {
            if arg.is_global_set() {
                return arg;
            }
            let name = arg.get_long().unwrap_or_else(|| arg.get_id().as_str());
            let section = heading(name);
            let section_order = match section {
                "Input" => 1,
                "Selection and decoding" => 2,
                "Operation" => 3,
                "Discovery" => 4,
                "Identification" => 5,
                "Scheduling" => 6,
                "Output" => 7,
                "Limits" => 8,
                "Policy" => 9,
                _ => 10,
            };
            order += 1;
            let visible = show_in_short_help(&arg, name, section);
            arg.help_heading(section)
                .display_order(section_order * 1000 + order)
                .hide_short_help(!visible)
        })
        .after_help(short)
        .after_long_help(full)
}

fn short_examples(help: &str) -> Option<String> {
    let (_, examples) = help
        .split_once("Examples:")
        .or_else(|| help.split_once("Example:"))?;
    let examples = examples
        .trim_start_matches(['\r', '\n'])
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .take(3)
        .map(|line| format!("  {}", line.trim_start()))
        .collect::<Vec<_>>()
        .join("\n");
    (!examples.is_empty()).then_some(examples)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use clap::CommandFactory;

    use super::*;

    fn rendered_short_option_flags(rendered: &str) -> BTreeSet<String> {
        let options = rendered
            .split_once("Examples:\n")
            .or_else(|| rendered.split_once("Example:\n"))
            .map_or(rendered, |(head, _)| head);
        let mut flags = BTreeSet::new();
        for line in options.lines() {
            let trimmed = line.trim_start();
            if trimmed.len() == line.len() {
                continue;
            }
            let after_short = trimmed
                .strip_prefix('-')
                .and_then(|rest| rest.get(1..))
                .and_then(|rest| rest.strip_prefix(", "))
                .unwrap_or(trimmed);
            if let Some(rest) = after_short.strip_prefix("--") {
                let name: String = rest
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
                    .collect();
                if !name.is_empty() {
                    flags.insert(format!("--{name}"));
                }
            }
        }
        flags
    }

    fn rendered_example_lines(rendered: &str) -> Vec<&str> {
        rendered
            .split_once("Examples:\n")
            .or_else(|| rendered.split_once("Example:\n"))
            .map(|(_, tail)| {
                tail.lines()
                    .take_while(|line| !line.trim().is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn example_long_flags(lines: &[&str]) -> BTreeSet<String> {
        let mut flags = BTreeSet::new();
        for line in lines {
            for token in line.split_whitespace() {
                let token = token.trim_matches(|ch| matches!(ch, '\'' | '"' | ',' | '.'));
                let Some(rest) = token.strip_prefix("--") else {
                    continue;
                };
                if rest.is_empty() {
                    continue;
                }
                let name = rest.split_once('=').map_or(rest, |(name, _)| name);
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
                {
                    flags.insert(format!("--{name}"));
                }
            }
        }
        flags
    }

    #[test]
    fn short_help_preserves_examples() {
        assert_eq!(
            short_examples("About.\n\nExample: packetcraftr packet build --help").as_deref(),
            Some("  packetcraftr packet build --help")
        );
        assert_eq!(
            short_examples("Examples:\n  one\n  two\n\nDetails").as_deref(),
            Some("  one\n  two")
        );
    }

    #[test]
    fn read_help_groups_frame_selection_options() {
        let mut command = crate::app::cli::Cli::command();
        command.build();
        let mut read = command
            .find_subcommand("files")
            .and_then(|files| files.find_subcommand("read"))
            .expect("files read is registered")
            .clone();
        let rendered =
            anstream::adapter::strip_str(&read.render_long_help().to_string()).to_string();
        let section = rendered
            .split_once("Selection and decoding:\n")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\nGlobal options:"))
            .map(|(section, _)| section)
            .expect("read help renders a selection section before the global options");
        assert!(section.contains("--frames <RANGES>"));
        assert!(section.contains("--every <N>"));
    }

    #[test]
    fn short_help_surfaces_all_example_flags_and_preserves_indentation() {
        let mut root = crate::app::cli::Cli::command();
        root.build();

        let mut leaf_count = 0;
        let mut decode_as_commands = 0;

        for group in root
            .get_subcommands()
            .filter(|subcommand| subcommand.get_name() != "help")
        {
            for leaf in group
                .get_subcommands()
                .filter(|subcommand| subcommand.get_name() != "help")
            {
                leaf_count += 1;
                let path = format!("{} {}", group.get_name(), leaf.get_name());
                let mut leaf = leaf.clone();
                let rendered =
                    anstream::adapter::strip_str(&leaf.render_help().to_string()).to_string();
                let short_flags = rendered_short_option_flags(&rendered);
                let example_lines = rendered_example_lines(&rendered);

                assert!(
                    !example_lines.is_empty(),
                    "{path} short help rendered no example lines"
                );
                for line in &example_lines {
                    assert!(
                        line.starts_with("  "),
                        "{path} short help example line is missing two-space indentation: {line:?}"
                    );
                }

                let missing: Vec<String> = example_long_flags(&example_lines)
                    .into_iter()
                    .filter(|flag| flag != "--help" && !short_flags.contains(flag))
                    .collect();
                assert!(
                    missing.is_empty(),
                    "{path} short help Examples reference hidden flags: {missing:?}"
                );

                assert!(
                    !short_flags.contains("--tls-port"),
                    "{path} short help should hide --tls-port"
                );

                if leaf
                    .get_arguments()
                    .any(|arg| arg.get_long() == Some("decode-as"))
                {
                    decode_as_commands += 1;
                    assert!(
                        short_flags.contains("--decode-as"),
                        "{path} short help should show --decode-as"
                    );
                    let selection = rendered
                        .split_once("Selection and decoding:\n")
                        .map(|(_, tail)| tail)
                        .and_then(|tail| tail.split_once("\n\n"))
                        .map(|(section, _)| section)
                        .unwrap_or_default();
                    assert!(
                        selection.contains("--decode-as"),
                        "{path} short help should group --decode-as under Selection and decoding"
                    );
                }
            }
        }

        assert_eq!(leaf_count, super::super::INVENTORY.len());
        assert!(decode_as_commands > 0);
    }

    #[test]
    fn short_help_surfaces_core_options_for_quic_and_scan() {
        let mut root = crate::app::cli::Cli::command();
        root.build();

        let mut quic = root
            .find_subcommand("analyze")
            .and_then(|group| group.find_subcommand("quic"))
            .expect("analyze quic is registered")
            .clone();
        let quic_short = anstream::adapter::strip_str(&quic.render_help().to_string()).to_string();
        let quic_flags = rendered_short_option_flags(&quic_short);
        for flag in ["--keylog", "--include-data", "--write", "--decode-as"] {
            assert!(
                quic_flags.contains(flag),
                "analyze quic -h should show {flag}"
            );
        }
        assert!(!quic_flags.contains("--tls-port"));
        let quic_output = quic_short
            .split_once("Output:\n")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n\n"))
            .map(|(section, _)| section)
            .unwrap_or_default();
        assert!(quic_output.contains("--write"));

        let mut scan = root
            .find_subcommand("network")
            .and_then(|group| group.find_subcommand("scan"))
            .expect("network scan is registered")
            .clone();
        let scan_short = anstream::adapter::strip_str(&scan.render_help().to_string()).to_string();
        let scan_flags = rendered_short_option_flags(&scan_short);
        assert!(scan_flags.contains("--ports"));
        assert!(!scan_flags.contains("--max-manifest-bytes"));
        assert!(!scan_flags.contains("--discovery"));
        assert!(!scan_flags.contains("--reverse-dns"));
        assert!(!scan_flags.contains("--adaptive"));
    }
}
