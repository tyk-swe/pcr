// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::Path;

use super::{Directory, Staging, names};

pub(in crate::staged_output) fn same_destination(left: &Path, right: &Path) -> bool {
    left == right
        || (left.to_string_lossy().to_uppercase() == right.to_string_lossy().to_uppercase()
            && left.parent().is_some_and(case_insensitive))
}

fn case_insensitive(path: &Path) -> bool {
    let Ok(staged) = Directory::open(path).and_then(|directory| directory.stage(false)) else {
        return false;
    };
    let Staging::Named(named) = &staged.staging;
    names(
        &staged.directory.0,
        &named.entry.name.to_ascii_uppercase(),
        &staged.file,
    )
    .unwrap_or(false)
}
