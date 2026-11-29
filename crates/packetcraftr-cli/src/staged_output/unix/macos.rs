// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rustix::fs::{AtFlags, Mode, OFlags};

use super::{Directory, Named, hidden_name, names};

pub(in crate::staged_output) fn names_alias(
    parent: &Path,
    left: &OsStr,
    right: &OsStr,
) -> io::Result<bool> {
    let directory = Directory::open(parent)?;
    let name = hidden_name()?;
    rustix::fs::mkdirat(&*directory.0, &name, Mode::RWXU)?;
    let probe = match rustix::fs::openat(
        &*directory.0,
        &name,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY,
        Mode::empty(),
    ) {
        Ok(probe) => Arc::new(probe),
        Err(error) => {
            let _ = rustix::fs::unlinkat(&*directory.0, &name, AtFlags::REMOVEDIR);
            return Err(error.into());
        }
    };
    let result = (|| {
        let file = File::from(rustix::fs::openat(
            &*probe,
            left,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        let _entry = Named::new(&probe, left.to_owned(), &file)?;
        match names(&probe, right, &file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            result => result,
        }
    })();
    if names(&directory.0, &name, &*probe).unwrap_or(false) {
        let _ = rustix::fs::unlinkat(&*directory.0, &name, AtFlags::REMOVEDIR);
    }
    result
}
