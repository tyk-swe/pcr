// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::Path;

use super::{file_name, platform};

pub(super) fn same_destination(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    let (Some(parent), Some(left_name), Some(right_name)) =
        (left.parent(), left.file_name(), right.file_name())
    else {
        return false;
    };
    if right.parent() != Some(parent)
        || file_name(Path::new(left_name)) != Some(left_name)
        || file_name(Path::new(right_name)) != Some(right_name)
    {
        return false;
    }
    platform::names_alias(parent, left_name, right_name).unwrap_or(false)
}
