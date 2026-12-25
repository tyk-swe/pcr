// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Presentation metadata layered over command-owned argument definitions.

use super::{ANALYZE_CATEGORIES, Entry, INVENTORY, NETWORK_CATEGORIES};
use crate::output::contract::FormatValueParser;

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
    } else if name.contains("backoff")
        || matches!(
            name,
            "adaptive"
                | "min-window"
                | "initial-window"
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

pub(super) fn group(command: clap::Command, group: &str) -> clap::Command {
    let categories = match group {
        "analyze" => ANALYZE_CATEGORIES,
        "network" => NETWORK_CATEGORIES,
        _ => return command,
    };
    let width = INVENTORY
        .iter()
        .filter(|entry| entry.group == group)
        .map(|entry| entry.name.len())
        .max()
        .unwrap_or(0);
    let sections = categories
        .iter()
        .map(|category| {
            let rows = INVENTORY
                .iter()
                .filter(|entry| entry.group == group && entry.category == Some(*category))
                .map(|entry| {
                    let about = command
                        .find_subcommand(entry.name)
                        .and_then(clap::Command::get_about)
                        .map(ToString::to_string)
                        .unwrap_or_default();
                    format!("\n  {:<width$}  {about}", entry.name)
                })
                .collect::<String>();
            format!("{}:{rows}", category.heading())
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    let template = format!(
        "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{sections}\n\nOptions:\n{{options}}{{after-help}}"
    );
    command
        .help_template(template)
        .after_help(format!(
            "Run `packetcraftr {group} <command> --help` for command options, or --help for all global options."
        ))
        .after_long_help(format!(
            "Run `packetcraftr {group} <command> --help` for command-specific options, formats, and examples."
        ))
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

pub(super) fn leaf(
    command: clap::Command,
    entry: &Entry,
    output_arg: Option<&clap::Arg>,
) -> clap::Command {
    let examples = command
        .get_after_long_help()
        .map(ToString::to_string)
        .unwrap_or_default();
    let short_examples = short_examples(&examples);
    let formats = entry
        .formats
        .iter()
        .map(|format| format.as_str())
        .collect::<Vec<_>>()
        .join(", ");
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
    let command = command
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
        .after_long_help(full);
    match output_arg {
        Some(arg) => command.arg(
            arg.clone()
                .value_parser(FormatValueParser::new(entry.formats)),
        ),
        None => command,
    }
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
        options
            .lines()
            .filter(|line| line.starts_with(' '))
            .filter_map(|line| {
                let trimmed = line.trim_start();
                let after_short = trimmed
                    .strip_prefix('-')
                    .and_then(|rest| rest.get(1..))
                    .and_then(|rest| rest.strip_prefix(", "))
                    .unwrap_or(trimmed);
                let name: String = after_short
                    .strip_prefix("--")?
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
                    .collect();
                (!name.is_empty()).then(|| format!("--{name}"))
            })
            .collect()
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
        lines
            .iter()
            .flat_map(|line| line.split_whitespace())
            .filter_map(|token| {
                let rest = token
                    .trim_matches(|ch| matches!(ch, '\'' | '"' | ',' | '.'))
                    .strip_prefix("--")?;
                let name = rest.split_once('=').map_or(rest, |(name, _)| name);
                (!name.is_empty()
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'))
                .then(|| format!("--{name}"))
            })
            .collect()
    }

    fn section<'a>(rendered: &'a str, heading: &str) -> &'a str {
        rendered
            .split_once(&format!("{heading}:\n"))
            .and_then(|(_, tail)| tail.split_once("\n\n"))
            .map_or("", |(section, _)| section)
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

    fn rendered_group_help(group: &str, long: bool) -> String {
        let mut command = crate::app::cli::Cli::command();
        command.build();
        let mut subcommand = command
            .find_subcommand(group)
            .unwrap_or_else(|| panic!("{group} group is registered"))
            .clone();
        let raw = if long {
            subcommand.render_long_help().to_string()
        } else {
            subcommand.render_help().to_string()
        };
        anstream::adapter::strip_str(&raw).to_string()
    }

    fn section_commands(rendered: &str, heading: &str) -> Vec<String> {
        let (_, tail) = rendered
            .split_once(&format!("{heading}:\n"))
            .unwrap_or_else(|| panic!("missing heading `{heading}:` in:\n{rendered}"));
        tail.lines()
            .take_while(|line| !line.trim().is_empty())
            .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
            .collect()
    }

    fn assert_group_categories(group: &str, expected: &[(&str, &[&str])]) -> (String, String) {
        let long = rendered_group_help(group, true);
        let short = rendered_group_help(group, false);
        for rendered in [&long, &short] {
            assert!(
                !rendered.contains("\nCommands:\n"),
                "unexpected flat list:\n{rendered}"
            );
            assert!(
                rendered.contains("--force-binary-stdout") == (rendered == &long),
                "only long {group} help should list every global option:\n{rendered}"
            );
        }
        let positions: Vec<usize> = expected
            .iter()
            .map(|(heading, _)| {
                long.find(&format!("{heading}:\n"))
                    .unwrap_or_else(|| panic!("missing heading `{heading}`"))
            })
            .collect();
        assert!(
            positions.is_sorted(),
            "{group} headings out of order: {positions:?}"
        );
        for (heading, commands) in expected {
            assert_eq!(
                section_commands(&long, heading),
                *commands,
                "mismatch under `{heading}`"
            );
            assert_eq!(section_commands(&short, heading), *commands);
        }
        let listed: usize = expected.iter().map(|(_, commands)| commands.len()).sum();
        let visible = super::INVENTORY
            .iter()
            .filter(|entry| entry.group == group)
            .count();
        assert_eq!(
            listed, visible,
            "{group} categories must list every command"
        );
        (long, short)
    }

    #[test]
    fn analyze_help_groups_subcommands_into_workflow_categories_and_hides_scrub() {
        let (long, short) = assert_group_categories(
            "analyze",
            &[
                (
                    "Capture overview and comparison",
                    &[
                        "stats",
                        "inventory",
                        "expert",
                        "follow",
                        "capture-diff",
                        "capture-fidelity",
                        "verify-forwarding",
                        "tcp-vantage",
                    ],
                ),
                (
                    "Protocol inspection",
                    &["dns", "http", "http2", "http3", "messages", "quic", "tls"],
                ),
                (
                    "Security hunting",
                    &[
                        "hunt",
                        "beacons",
                        "dns-anomalies",
                        "first-hop",
                        "defender-view",
                    ],
                ),
                (
                    "Engagement governance",
                    &[
                        "report",
                        "journal-build",
                        "journal-verify",
                        "bundle-verify",
                        "retest-plan",
                        "findings-diff",
                        "scan-diff",
                    ],
                ),
            ],
        );
        assert!(!long.contains("\n  scrub "));
        assert!(!short.contains("\n  scrub "));
    }

    #[test]
    fn network_help_groups_subcommands_into_workflow_categories() {
        assert_group_categories(
            "network",
            &[
                (
                    "Passive inspection and readiness",
                    &["preflight", "interfaces", "routes", "plan"],
                ),
                (
                    "Live packet I/O",
                    &["capture", "send", "exchange", "replay"],
                ),
                (
                    "Active discovery and auditing",
                    &[
                        "scan",
                        "identify",
                        "identify-os",
                        "traceroute",
                        "dns",
                        "audit-http",
                        "audit-tls",
                    ],
                ),
                (
                    "Differential campaigns",
                    &[
                        "differential",
                        "differential-responder",
                        "differential-join",
                        "nat-mapping",
                    ],
                ),
            ],
        );
    }

    #[test]
    fn files_help_lists_scrub_alongside_capture_file_commands() {
        let long = rendered_group_help("files", true);
        let actual = section_commands(&long, "Commands");
        assert_eq!(
            actual,
            vec![
                "read", "info", "merge", "rewrite", "scrub", "export", "split", "dedup", "help"
            ]
        );
    }

    #[test]
    fn all_group_and_subcommand_about_strings_have_consistent_punctuation() {
        let mut root = crate::app::cli::Cli::command();
        root.build();
        for group in root
            .get_subcommands()
            .filter(|cmd| cmd.get_name() != "help")
        {
            let about = group
                .get_about()
                .map(ToString::to_string)
                .unwrap_or_default();
            assert!(
                !about.is_empty(),
                "group {} missing about",
                group.get_name()
            );
            assert!(
                about.starts_with(|c: char| c.is_ascii_uppercase()),
                "group {} about should start uppercase: {about:?}",
                group.get_name()
            );
            assert!(
                !about.ends_with('.'),
                "group {} about should not end with a period: {about:?}",
                group.get_name()
            );
            for leaf in group
                .get_subcommands()
                .filter(|cmd| cmd.get_name() != "help" && !cmd.is_hide_set())
            {
                let leaf_about = leaf
                    .get_about()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                assert!(
                    !leaf_about.is_empty(),
                    "{} {} missing about",
                    group.get_name(),
                    leaf.get_name()
                );
                assert!(
                    leaf_about.starts_with(|c: char| c.is_ascii_uppercase()),
                    "{} {} about should start uppercase: {leaf_about:?}",
                    group.get_name(),
                    leaf.get_name()
                );
                assert!(
                    !leaf_about.ends_with('.'),
                    "{} {} about should not end with a period: {leaf_about:?}",
                    group.get_name(),
                    leaf.get_name()
                );
            }
        }
    }

    #[test]
    fn short_help_surfaces_all_example_flags_and_preserves_indentation() {
        let mut root = crate::app::cli::Cli::command();
        root.build();

        let leaves: Vec<(String, clap::Command)> = root
            .get_subcommands()
            .filter(|group| group.get_name() != "help")
            .flat_map(|group| {
                group
                    .get_subcommands()
                    .filter(|leaf| leaf.get_name() != "help" && !leaf.is_hide_set())
                    .map(move |leaf| {
                        (
                            format!("{} {}", group.get_name(), leaf.get_name()),
                            leaf.clone(),
                        )
                    })
            })
            .collect();
        assert_eq!(leaves.len(), super::super::INVENTORY.len());

        let decode_as_commands = leaves
            .into_iter()
            .filter(|(path, leaf)| {
                let rendered =
                    anstream::adapter::strip_str(&leaf.clone().render_help().to_string())
                        .to_string();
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

                let has_decode_as = leaf
                    .get_arguments()
                    .any(|arg| arg.get_long() == Some("decode-as"));
                if has_decode_as {
                    assert!(
                        section(&rendered, "Selection and decoding").contains("--decode-as"),
                        "{path} short help should show --decode-as under Selection and decoding"
                    );
                }
                has_decode_as
            })
            .count();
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
        assert!(section(&quic_short, "Output").contains("--write"));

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
        assert!(!scan_flags.contains("--min-window"));
        assert!(!scan_flags.contains("--initial-window"));
    }

    #[test]
    fn leaf_help_narrows_output_possible_values_while_preserving_global_parsing() {
        use clap::FromArgMatches;

        let mut command = crate::app::cli::Cli::command();
        command.build();
        let root_output = command
            .get_arguments()
            .find(|arg| arg.get_id() == "format")
            .expect("root defines global --output");
        assert_eq!(root_output.get_possible_values().len(), 8);

        for entry in crate::commands::registry::INVENTORY {
            let leaf = command
                .find_subcommand(entry.group)
                .and_then(|group| group.find_subcommand(entry.name))
                .unwrap_or_else(|| panic!("{} is registered", entry.path()));
            let output_arg = leaf
                .get_arguments()
                .find(|arg| arg.get_id() == "format")
                .unwrap_or_else(|| panic!("{} inherits --output", entry.path()));
            let advertised: Vec<String> = output_arg
                .get_possible_values()
                .into_iter()
                .map(|value| value.get_name().to_owned())
                .collect();
            let expected: Vec<String> = entry
                .formats
                .iter()
                .map(|format| format.as_str().to_owned())
                .collect();
            assert_eq!(advertised, expected, "{}", entry.path());
        }

        for argv in [
            ["packetcraftr", "--output", "json", "network", "preflight"],
            ["packetcraftr", "network", "preflight", "--output", "json"],
            ["packetcraftr", "--output", "ndjson", "reference", "topics"],
            ["packetcraftr", "reference", "topics", "--output", "ndjson"],
        ] {
            let matches = crate::app::cli::Cli::command()
                .try_get_matches_from(argv)
                .unwrap_or_else(|error| panic!("{argv:?} should parse: {error}"));
            let parsed = crate::app::cli::Cli::from_arg_matches(&matches).unwrap();
            let expected = if argv.contains(&"ndjson") {
                crate::output::contract::Format::Ndjson
            } else {
                crate::output::contract::Format::Json
            };
            assert_eq!(parsed.format, expected, "{argv:?}");
        }
    }
}
