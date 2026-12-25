// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use packetcraftr_core::error::{Classification, Kind};

use crate::errors::CliError;
use crate::output::envelope::source_causes;

#[cfg(unix)]
mod platform {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    use rustix::fs::{AtFlags, Mode, OFlags, Stat};
    use rustix::io::Errno;

    use crate::cancellation::{StagedEntry, StagedRegistration};

    #[derive(Debug)]
    struct CompletedChunk {
        name: OsString,
        stat: Stat,
    }

    #[derive(Debug)]
    struct Cleanup {
        parent: Arc<OwnedFd>,
        staging: Arc<OwnedFd>,
        dir_name: OsString,
        dir_stat: Stat,
        entries: Mutex<Vec<OsString>>,
    }

    impl Cleanup {
        fn remove_entries(&self, blocking: bool) {
            let guard = if blocking {
                Some(self.entries.lock().unwrap_or_else(PoisonError::into_inner))
            } else {
                self.entries.try_lock().ok()
            };
            if let Some(entries) = guard {
                for name in entries.iter() {
                    let _ = rustix::fs::unlinkat(&*self.staging, name, AtFlags::empty());
                }
            }
            if let Ok(stat) =
                rustix::fs::statat(&*self.parent, &self.dir_name, AtFlags::SYMLINK_NOFOLLOW)
                && same_object(&stat, &self.dir_stat)
            {
                let _ = rustix::fs::unlinkat(&*self.parent, &self.dir_name, AtFlags::REMOVEDIR);
            }
        }
    }

    impl StagedEntry for Cleanup {
        fn remove(&self) {
            self.remove_entries(false);
        }
    }

    #[derive(Debug)]
    pub(super) struct Dir {
        parent_path: PathBuf,
        cleanup: Arc<Cleanup>,
        _registration: StagedRegistration,
        completed: Vec<CompletedChunk>,
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            self.cleanup.remove_entries(true);
        }
    }

    impl Dir {
        pub(super) fn open(parent_path: &Path) -> io::Result<Self> {
            #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
            let access = OFlags::PATH;
            #[cfg(target_os = "macos")]
            let access = OFlags::from_bits_retain(libc::O_SEARCH as u32);
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "macos"
            )))]
            let access = OFlags::RDONLY;

            let parent = Arc::new(rustix::fs::open(
                parent_path,
                access | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let dir_name: OsString = format!(
                ".packetcraftr-split-{:016x}.tmp",
                packetcraftr_netio::entropy::OsEntropy.u64()?
            )
            .into();
            rustix::fs::mkdirat(&*parent, &dir_name, Mode::RWXU)?;
            let staging = match rustix::fs::openat(
                &*parent,
                &dir_name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            ) {
                Ok(fd) => Arc::new(fd),
                Err(error) => {
                    let _ = rustix::fs::unlinkat(&*parent, &dir_name, AtFlags::REMOVEDIR);
                    return Err(error.into());
                }
            };
            let staged_stat = rustix::fs::fstat(&*staging)?;
            let parent_stat = rustix::fs::statat(&*parent, &dir_name, AtFlags::SYMLINK_NOFOLLOW)?;
            if !same_object(&staged_stat, &parent_stat) {
                return Err(io::Error::other(
                    "staging directory changed before it could be verified",
                ));
            }
            let cleanup = Arc::new(Cleanup {
                parent,
                staging,
                dir_name,
                dir_stat: staged_stat,
                entries: Mutex::new(Vec::new()),
            });
            let registration =
                StagedRegistration::new(Arc::clone(&cleanup) as Arc<dyn StagedEntry>);
            Ok(Self {
                parent_path: parent_path.to_owned(),
                cleanup,
                _registration: registration,
                completed: Vec::new(),
            })
        }

        pub(super) fn exists_in_parent(&self, name: &OsStr) -> io::Result<bool> {
            match rustix::fs::statat(&*self.cleanup.parent, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => Ok(true),
                Err(Errno::NOENT) => Ok(false),
                Err(error) => Err(error.into()),
            }
        }

        pub(super) fn create_chunk(&mut self, name: &OsStr) -> io::Result<File> {
            let flags =
                OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            let fd =
                rustix::fs::openat(&*self.cleanup.staging, name, flags, Mode::RUSR | Mode::WUSR)?;
            self.cleanup
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(name.to_owned());
            Ok(File::from(fd))
        }

        pub(super) fn finish_chunk(&mut self, name: OsString, file: File) -> io::Result<u64> {
            file.sync_all()?;
            let stat = rustix::fs::fstat(&file)?;
            let len = file.metadata()?.len();
            drop(file);
            self.completed.push(CompletedChunk { name, stat });
            Ok(len)
        }

        pub(super) fn publish(mut self) -> Result<Vec<String>, (io::Error, PathBuf, Vec<String>)> {
            let mut published = Vec::with_capacity(self.completed.len());
            let completed = std::mem::take(&mut self.completed);
            for chunk in completed {
                let destination = self.parent_path.join(&chunk.name);
                if let Err(error) = publish_entry(
                    &self.cleanup.staging,
                    &self.cleanup.parent,
                    &chunk.name,
                    &chunk.stat,
                ) {
                    return Err((error, destination, published));
                }
                published.push(destination.display().to_string());
            }
            Ok(published)
        }
    }

    fn publish_entry(
        staging: &OwnedFd,
        parent: &OwnedFd,
        name: &OsStr,
        expected: &Stat,
    ) -> io::Result<()> {
        let staged = rustix::fs::statat(staging, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if !same_object(&staged, expected) {
            return Err(io::Error::other(
                "staging entry no longer refers to the staged file",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        match rustix::fs::renameat_with(
            staging,
            name,
            parent,
            name,
            rustix::fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {}
            Err(errno)
                if [Errno::INVAL, Errno::NOSYS, Errno::OPNOTSUPP, Errno::NOTSUP]
                    .contains(&errno) =>
            {
                rustix::fs::linkat(staging, name, parent, name, AtFlags::empty())?;
                let _ = rustix::fs::unlinkat(staging, name, AtFlags::empty());
            }
            Err(errno) => return Err(errno.into()),
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            rustix::fs::linkat(staging, name, parent, name, AtFlags::empty())?;
            let _ = rustix::fs::unlinkat(staging, name, AtFlags::empty());
        }
        let landed = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if !same_object(&landed, expected) {
            let _ = rustix::fs::unlinkat(parent, name, AtFlags::empty());
            return Err(io::Error::other(
                "published entry is not the staged file and was removed",
            ));
        }
        Ok(())
    }

    fn same_object(left: &Stat, right: &Stat) -> bool {
        left.st_dev == right.st_dev && left.st_ino == right.st_ino
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    use crate::cancellation::{StagedEntry, StagedRegistration};

    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    #[derive(Debug)]
    struct Cleanup {
        staging_dir: PathBuf,
        entries: Mutex<Vec<OsString>>,
    }

    impl Cleanup {
        fn remove_entries(&self, blocking: bool) {
            let guard = if blocking {
                Some(self.entries.lock().unwrap_or_else(PoisonError::into_inner))
            } else {
                self.entries.try_lock().ok()
            };
            if let Some(entries) = guard {
                for name in entries.iter() {
                    let _ = std::fs::remove_file(self.staging_dir.join(name));
                }
            }
            let _ = std::fs::remove_dir(&self.staging_dir);
        }
    }

    impl StagedEntry for Cleanup {
        fn remove(&self) {
            self.remove_entries(false);
        }
    }

    #[derive(Debug)]
    pub(super) struct Dir {
        parent_path: PathBuf,
        _parent_handle: File,
        cleanup: Arc<Cleanup>,
        _registration: StagedRegistration,
        completed: Vec<OsString>,
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            self.cleanup.remove_entries(true);
        }
    }

    impl Dir {
        pub(super) fn open(parent_path: &Path) -> io::Result<Self> {
            let handle = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(parent_path)?;
            if !handle.metadata()?.is_dir() {
                return Err(io::Error::from(io::ErrorKind::NotADirectory));
            }
            let staging_dir = tempfile::Builder::new()
                .prefix(".packetcraftr-split-")
                .tempdir_in(parent_path)?
                .keep();
            let cleanup = Arc::new(Cleanup {
                staging_dir,
                entries: Mutex::new(Vec::new()),
            });
            let registration =
                StagedRegistration::new(Arc::clone(&cleanup) as Arc<dyn StagedEntry>);
            Ok(Self {
                parent_path: parent_path.to_owned(),
                _parent_handle: handle,
                cleanup,
                _registration: registration,
                completed: Vec::new(),
            })
        }

        pub(super) fn exists_in_parent(&self, name: &OsStr) -> io::Result<bool> {
            match std::fs::symlink_metadata(self.parent_path.join(name)) {
                Ok(_) => Ok(true),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error),
            }
        }

        pub(super) fn create_chunk(&mut self, name: &OsStr) -> io::Result<File> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(self.cleanup.staging_dir.join(name))?;
            self.cleanup
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(name.to_owned());
            Ok(file)
        }

        pub(super) fn finish_chunk(&mut self, name: OsString, file: File) -> io::Result<u64> {
            file.sync_all()?;
            let len = file.metadata()?.len();
            drop(file);
            self.completed.push(name);
            Ok(len)
        }

        pub(super) fn publish(mut self) -> Result<Vec<String>, (io::Error, PathBuf, Vec<String>)> {
            let mut published = Vec::with_capacity(self.completed.len());
            let completed = std::mem::take(&mut self.completed);
            for name in completed {
                let source = self.cleanup.staging_dir.join(&name);
                let destination = self.parent_path.join(&name);
                if let Err(error) = std::fs::hard_link(&source, &destination) {
                    return Err((error, destination, published));
                }
                let _ = std::fs::remove_file(&source);
                published.push(destination.display().to_string());
            }
            Ok(published)
        }
    }
}

const CLASSIFICATION: Classification = Classification::new(
    crate::code::IoOutputFile,
    Kind::Io,
    Some("choose a destination that does not exist inside a writable directory"),
);

#[derive(Debug)]
pub(super) struct SplitStaging {
    dir: platform::Dir,
    parent: PathBuf,
}

impl SplitStaging {
    pub(super) fn open(parent: &Path) -> Result<Self, CliError> {
        let dir = platform::Dir::open(parent).map_err(|source| output("open", parent, source))?;
        Ok(Self {
            dir,
            parent: parent.to_owned(),
        })
    }

    pub(super) fn stage_chunk(&mut self, name: &OsStr) -> Result<File, CliError> {
        let destination = self.parent.join(name);
        if self
            .dir
            .exists_in_parent(name)
            .map_err(|source| output("inspect", &destination, source))?
        {
            return Err(CliError::from_classification(
                CLASSIFICATION,
                format!(
                    "output destination {} already exists",
                    destination.display()
                ),
                Vec::new(),
            ));
        }
        self.dir
            .create_chunk(name)
            .map_err(|source| output("stage", &destination, source))
    }

    pub(super) fn finish_chunk(&mut self, name: OsString, file: File) -> Result<u64, CliError> {
        let destination = self.parent.join(&name);
        self.dir
            .finish_chunk(name, file)
            .map_err(|source| output("sync", &destination, source))
    }

    pub(super) fn publish(self) -> Result<Vec<String>, CliError> {
        self.dir
            .publish()
            .map_err(|(source, destination, published)| {
                let base = output("publish", &destination, source);
                let detail = if published.is_empty() {
                    "no split output was published".to_owned()
                } else {
                    format!(
                        "retained {} partially published split output(s): {}",
                        published.len(),
                        published.join(", "),
                    )
                };
                CliError::from_classification(
                    base.classification,
                    format!("{}; {detail}", base.message),
                    base.causes,
                )
            })
    }
}

fn output(action: &'static str, destination: &Path, source: io::Error) -> CliError {
    CliError::from_classification(
        CLASSIFICATION,
        format!("{action} output {}", destination.display()),
        source_causes(&source),
    )
}
