// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod help;

use clap::Subcommand;

use super::dispatch::Launch;
use super::{Generate, Spec, analyze, files, network, packet, reference};
use crate::command_catalog::command_catalog;
use crate::output::contract::{Command, Format};
use crate::resources::Settings;

macro_rules! commands {
    (@identifier $canonical:literal) => { $canonical };
    (@identifier $canonical:literal, $name:literal) => { $name };
    (@offline $arguments:ty) => { <$arguments as Generate>::OFFLINE };
    (@offline $arguments:ty, $name:literal) => { <$arguments as Spec>::OFFLINE };
    (@start $launch:ident, $arguments:ident, $variant:ident, $group:literal, $canonical:literal, [$($format:ident),+], $category:expr) => {
        $launch.generate(
            Entry {
                group: $group,
                name: $canonical,
                identifier: $canonical,
                category: $category,
                formats: &[$(Format::$format),+],
            },
            $arguments,
        )
    };
    (@start $launch:ident, $arguments:ident, $variant:ident, $group:literal, $canonical:literal, [$($format:ident),+], $category:expr, $name:literal) => {
        $launch.publish(Command::$variant, $arguments)
    };
    (@presets $arguments:ident, $preset:ident) => {{
        Settings::preset_defaults($preset, |settings| $arguments.resources(settings))
    }};
    (@presets $arguments:ident, $preset:ident, $name:literal) => {
        Settings::preset_defaults($preset, |settings| $arguments.resources(settings))
    };
    // Naming `$name` makes the item repeat once per published command only.
    (@published $name:literal, $item:expr) => { $item };
    (@category) => { None };
    (@category $category:ident) => { Some(Category::$category) };
    (
        $(
            $(#[$attribute:meta])*
            $variant:ident($arguments:ty) $(= $name:literal)? [$($format:ident),+]
                => ($group:literal, $canonical:literal $(, $category:ident)?),
        )*
    ) => {
        /// The parsed subcommand with its arguments.
        #[derive(Debug, Subcommand)]
        #[allow(
            clippy::large_enum_variant,
            reason = "never constructed: it only supplies clap's leaf definitions"
        )]
        enum LeafDefinitions {
            $(
                $(#[$attribute])*
                #[command(name = commands!(@identifier $canonical $(, $name)?))]
                $variant($arguments),
            )*
        }

        #[derive(Debug)]
        #[allow(
            clippy::large_enum_variant,
            reason = "parsed once per process, so boxing the largest arguments saves nothing"
        )]
        pub(crate) enum CommandLine {
            $( $variant($arguments), )*
        }

        impl CommandLine {
            fn from_leaf(name: &str, values: &clap::ArgMatches) -> Result<Self, clap::Error> {
                $(
                    if name == commands!(@identifier $canonical $(, $name)?) {
                        return <$arguments as clap::FromArgMatches>::from_arg_matches(values)
                            .map(Self::$variant);
                    }
                )*
                Err(clap::Error::new(clap::error::ErrorKind::InvalidSubcommand))
            }
            pub(crate) const fn offline(&self) -> bool {
                match self {
                    $( Self::$variant(_) => commands!(@offline $arguments $(, $name)?), )*
                }
            }

            pub(crate) fn preset_defaults(
                &self,
                preset: crate::resources::Preset,
            ) -> std::collections::BTreeMap<&'static str, &'static str> {
                match self {
                    $(
                        Self::$variant(arguments) => {
                            commands!(@presets arguments, preset $(, $name)?)
                        }
                    )*
                }
            }

            pub(crate) fn start(self, launch: Launch<'_>) -> std::process::ExitCode {
                match self {
                    $(
                        Self::$variant(arguments) => {
                            commands!(@start
                                launch,
                                arguments,
                                $variant,
                                $group,
                                $canonical,
                                [$($format),+],
                                commands!(@category $($category)?)
                                $(, $name)?
                            )
                        }
                    )*
                }
            }
        }

        /// Every published command's output-schema definitions, collected
        /// from the `PUBLISHED` rows beside each command's own types.
        #[allow(
            dead_code,
            reason = "consumed by the published_rows_cover_every_command_exactly guard test and scripts/check_output_schema.py"
        )]
        pub(crate) const PUBLISHED: &[&[crate::output::contract::PublishedType]] = &[
            $( $( commands!(@published $name, <$arguments as Spec>::PUBLISHED), )? )*
        ];

        pub(crate) const INVENTORY: &[Entry] = &[
            $(
                Entry {
                    group: $group,
                    name: $canonical,
                    identifier: commands!(@identifier $canonical $(, $name)?),
                    category: commands!(@category $($category)?),
                    formats: &[$(Format::$format),+],
                },
            )*
        ];
    };
}

command_catalog!(commands);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Category {
    AnalyzeOverview,
    AnalyzeProtocol,
    AnalyzeSecurity,
    AnalyzeGovernance,
    NetworkPassive,
    NetworkPacketIo,
    NetworkActive,
    NetworkDifferential,
}

impl Category {
    pub(crate) const fn heading(self) -> &'static str {
        match self {
            Self::AnalyzeOverview => "Capture overview and comparison",
            Self::AnalyzeProtocol => "Protocol inspection",
            Self::AnalyzeSecurity => "Security hunting",
            Self::AnalyzeGovernance => "Engagement governance",
            Self::NetworkPassive => "Passive inspection and readiness",
            Self::NetworkPacketIo => "Live packet I/O",
            Self::NetworkActive => "Active discovery and auditing",
            Self::NetworkDifferential => "Differential campaigns",
        }
    }

    #[cfg(test)]
    pub(crate) const fn group(self) -> &'static str {
        match self {
            Self::AnalyzeOverview
            | Self::AnalyzeProtocol
            | Self::AnalyzeSecurity
            | Self::AnalyzeGovernance => "analyze",
            Self::NetworkPassive
            | Self::NetworkPacketIo
            | Self::NetworkActive
            | Self::NetworkDifferential => "network",
        }
    }
}

pub(crate) const ANALYZE_CATEGORIES: &[Category] = &[
    Category::AnalyzeOverview,
    Category::AnalyzeProtocol,
    Category::AnalyzeSecurity,
    Category::AnalyzeGovernance,
];

pub(crate) const NETWORK_CATEGORIES: &[Category] = &[
    Category::NetworkPassive,
    Category::NetworkPacketIo,
    Category::NetworkActive,
    Category::NetworkDifferential,
];

/// Workflow placement and compact identifiers used in machine output.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry {
    pub(crate) group: &'static str,
    pub(crate) name: &'static str,
    pub(crate) identifier: &'static str,
    pub(crate) category: Option<Category>,
    pub(crate) formats: &'static [Format],
}

#[derive(Clone, Copy, Debug)]
struct Alias {
    group: &'static str,
    name: &'static str,
    target_identifier: &'static str,
}

const ALIASES: &[Alias] = &[Alias {
    group: "analyze",
    name: "scrub",
    target_identifier: "scrub",
}];

pub(crate) const GROUPS: &[(&str, &str)] = &[
    ("packet", "Construct, inspect, fragment, and fuzz packets"),
    (
        "files",
        "Read, combine, rewrite, scrub, and export capture files",
    ),
    ("analyze", "Analyze captured traffic and compare forwarding"),
    (
        "network",
        "Inspect the local network and run policy-gated live workflows",
    ),
    (
        "reference",
        "Browse protocols, syntax, and generated documentation",
    ),
];

impl Entry {
    pub(crate) fn path(self) -> String {
        format!("{} {}", self.group, self.name)
    }
}

pub(crate) fn entry(identifier: &str) -> Option<&'static Entry> {
    INVENTORY
        .iter()
        .find(|entry| entry.identifier == identifier)
}

pub(crate) fn resolve_identifier(group: &str, name: &str) -> Option<&'static str> {
    INVENTORY
        .iter()
        .find(|entry| entry.group == group && entry.name == name)
        .map(|entry| entry.identifier)
        .or_else(|| {
            ALIASES
                .iter()
                .find(|alias| alias.group == group && alias.name == name)
                .map(|alias| alias.target_identifier)
        })
}
impl clap::FromArgMatches for CommandLine {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        let (name, values) = matches
            .subcommand()
            .ok_or_else(|| clap::Error::new(clap::error::ErrorKind::MissingSubcommand))?;
        let (leaf, leaf_values) = values
            .subcommand()
            .ok_or_else(|| clap::Error::new(clap::error::ErrorKind::MissingSubcommand))?;
        let identifier = resolve_identifier(name, leaf)
            .ok_or_else(|| clap::Error::new(clap::error::ErrorKind::InvalidSubcommand))?;
        Self::from_leaf(identifier, leaf_values)
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Subcommand for CommandLine {
    fn augment_subcommands(command: clap::Command) -> clap::Command {
        let output_arg = command
            .get_arguments()
            .find(|arg| arg.get_id() == "format")
            .cloned();
        let leaves = LeafDefinitions::augment_subcommands(clap::Command::new("packetcraftr"));
        let mut command = command;
        for (group, about) in GROUPS {
            let mut workflow = clap::Command::new(*group)
                .about(*about)
                .subcommand_required(true)
                .arg_required_else_help(true);
            for entry in INVENTORY.iter().filter(|entry| entry.group == *group) {
                let leaf = leaves
                    .find_subcommand(entry.identifier)
                    .expect("registered command")
                    .clone();
                workflow = workflow.subcommand(help::leaf(
                    leaf.name(entry.name),
                    entry,
                    output_arg.as_ref(),
                ));
            }
            for alias in ALIASES.iter().filter(|alias| alias.group == *group) {
                let target = entry(alias.target_identifier).expect("registered alias target");
                let leaf = leaves
                    .find_subcommand(alias.target_identifier)
                    .expect("registered command")
                    .clone();
                workflow = workflow.subcommand(
                    help::leaf(leaf.name(alias.name), target, output_arg.as_ref()).hide(true),
                );
            }
            command = command.subcommand(help::group(workflow, group));
        }
        command
    }

    fn augment_subcommands_for_update(command: clap::Command) -> clap::Command {
        Self::augment_subcommands(command)
    }

    fn has_subcommand(name: &str) -> bool {
        GROUPS.iter().any(|(group, _)| *group == name)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ANALYZE_CATEGORIES, Command, INVENTORY, NETWORK_CATEGORIES, PUBLISHED, resolve_identifier,
    };
    use std::collections::BTreeSet;

    #[test]
    fn every_analyze_and_network_entry_has_matching_category() {
        for entry in INVENTORY {
            match entry.group {
                "analyze" | "network" => {
                    let category = entry
                        .category
                        .unwrap_or_else(|| panic!("{} lacks a workflow category", entry.path()));
                    assert_eq!(category.group(), entry.group, "{}", entry.path());
                }
                _ => assert_eq!(entry.category, None, "{}", entry.path()),
            }
        }
        for (group, categories) in [
            ("analyze", ANALYZE_CATEGORIES),
            ("network", NETWORK_CATEGORIES),
        ] {
            for category in categories {
                assert_eq!(category.group(), group);
                assert!(
                    INVENTORY
                        .iter()
                        .any(|entry| entry.group == group && entry.category == Some(*category)),
                    "category {} has no commands",
                    category.heading()
                );
            }
        }
    }

    #[test]
    fn resolve_identifier_handles_canonical_and_alias_paths() {
        assert_eq!(resolve_identifier("files", "scrub"), Some("scrub"));
        assert_eq!(resolve_identifier("analyze", "scrub"), Some("scrub"));
        assert_eq!(resolve_identifier("analyze", "dns"), Some("dns-read"));
        assert_eq!(resolve_identifier("network", "dns"), Some("dns"));
        assert_eq!(resolve_identifier("files", "nonexistent"), None);
    }

    #[test]
    fn published_rows_cover_every_command_exactly() {
        let rows: Vec<_> = PUBLISHED.iter().flat_map(|rows| rows.iter()).collect();
        let names: BTreeSet<&str> = Command::ALL
            .iter()
            .map(|command| command.as_str())
            .collect();
        let mut pairs = BTreeSet::new();
        for row in &rows {
            assert!(
                names.contains(row.command),
                "{} names unknown command {}",
                row.definition,
                row.command
            );
            assert!(
                pairs.insert((row.definition, row.command)),
                "duplicate published row {}/{}",
                row.definition,
                row.command
            );
        }
        for name in names {
            assert!(
                rows.iter().any(|row| row.command == name),
                "command {name} publishes no output-schema row"
            );
        }
    }

    #[test]
    fn only_reference_documentation_and_topics_use_generate() {
        let published: BTreeSet<&str> = Command::ALL
            .iter()
            .map(|command| command.as_str())
            .collect();
        let unpublished: BTreeSet<(&str, &str)> = INVENTORY
            .iter()
            .filter(|entry| !published.contains(entry.identifier))
            .map(|entry| (entry.group, entry.name))
            .collect();
        let expected = BTreeSet::from([("reference", "topics"), ("reference", "documentation")]);
        assert_eq!(
            unpublished, expected,
            "every non-reference operational command must implement Spec and declare output formats"
        );
    }
}
