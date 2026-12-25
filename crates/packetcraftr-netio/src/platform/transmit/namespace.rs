// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use packetcraftr_core::error::Source;

use super::session::{Context, Reuse};
use crate::Error;
use crate::workers::ExecutionContext as NamespaceIdentity;

struct Namespace {
    _file: File,
    identity: NamespaceIdentity,
}

impl Namespace {
    fn capture(path: &Path) -> Result<Self, Error> {
        let file = File::open(path).map_err(namespace_error)?;
        let identity = NamespaceIdentity::of_metadata(&file.metadata().map_err(namespace_error)?);
        Ok(Self {
            _file: file,
            identity,
        })
    }

    fn verify(&self, path: &Path) -> Result<(), Error> {
        let current = std::fs::metadata(path).map_err(namespace_error)?;
        if NamespaceIdentity::of_metadata(&current) != self.identity {
            return Err(Error::Send {
                message: "transmission session namespace changed".to_owned(),
                source: None,
            });
        }
        Ok(())
    }
}

const THREAD_ROOT: &str = "/proc/thread-self";
const NETWORK_NAMESPACE: &str = "ns/net";
const USER_NAMESPACE: &str = "ns/user";
const STATUS: &str = "status";
const SECURITY_LABEL: &str = "attr/current";
const CREDENTIAL_FIELDS: [&str; 11] = [
    "Uid",
    "Gid",
    "Groups",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "NoNewPrivs",
    "Seccomp",
    "Seccomp_filters",
];

struct Snapshot {
    network_namespace_path: PathBuf,
    user_namespace_path: PathBuf,
    status_path: PathBuf,
    security_label_path: PathBuf,
    network_namespace: Namespace,
    user_namespace: Namespace,
    credentials: String,
    security_label: Vec<u8>,
    status_buf: Vec<u8>,
    credentials_buf: String,
    security_label_buf: Vec<u8>,
}

impl Snapshot {
    fn capture(root: &Path) -> Result<Self, Error> {
        let network_namespace_path = root.join(NETWORK_NAMESPACE);
        let user_namespace_path = root.join(USER_NAMESPACE);
        let status_path = root.join(STATUS);
        let security_label_path = root.join(SECURITY_LABEL);

        let network_namespace = Namespace::capture(&network_namespace_path)?;
        let user_namespace = Namespace::capture(&user_namespace_path)?;

        let mut status_buf = Vec::new();
        read_into(&status_path, &mut status_buf).map_err(credential_error)?;
        let status = std::str::from_utf8(&status_buf).map_err(|error| {
            credential_error(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        })?;
        let mut credentials = String::new();
        parse_credentials_into(status, &mut credentials)
            .ok_or_else(unverifiable_credentials_error)?;
        status_buf.reserve(256);

        let mut security_label = Vec::new();
        read_into(&security_label_path, &mut security_label).map_err(credential_error)?;

        let credentials_buf = String::with_capacity(credentials.len());
        let security_label_buf = Vec::with_capacity(security_label.len() + 64);

        Ok(Self {
            network_namespace_path,
            user_namespace_path,
            status_path,
            security_label_path,
            network_namespace,
            user_namespace,
            credentials,
            security_label,
            status_buf,
            credentials_buf,
            security_label_buf,
        })
    }

    fn verify(&mut self) -> Result<(), Error> {
        self.network_namespace
            .verify(&self.network_namespace_path)?;
        self.user_namespace.verify(&self.user_namespace_path)?;
        read_into(&self.status_path, &mut self.status_buf).map_err(credential_error)?;
        let status = std::str::from_utf8(&self.status_buf).map_err(|error| {
            credential_error(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        })?;
        parse_credentials_into(status, &mut self.credentials_buf)
            .ok_or_else(unverifiable_credentials_error)?;
        if self.credentials_buf != self.credentials {
            return Err(credentials_changed_error());
        }
        read_into(&self.security_label_path, &mut self.security_label_buf)
            .map_err(credential_error)?;
        if self.security_label_buf != self.security_label {
            return Err(credentials_changed_error());
        }
        Ok(())
    }
}

/// A session may retain a handle only while it holds a matching snapshot of the
/// creating context. Without a snapshot every send opens its own handle under
/// the credentials current at that moment, so no handle can outlive a change.
pub(super) struct ExecutionContext(Option<Snapshot>);

impl ExecutionContext {
    pub(super) fn capture() -> Self {
        Self::capture_at(Path::new(THREAD_ROOT))
    }

    pub(super) fn capture_at(root: &Path) -> Self {
        Self(Snapshot::capture(root).ok())
    }

    pub(super) fn verify(&mut self) -> Result<Reuse, Error> {
        let Some(snapshot) = &mut self.0 else {
            return Ok(Reuse::Unavailable);
        };
        snapshot.verify().map(|()| Reuse::Verified)
    }
}

impl Context for ExecutionContext {
    fn verify(&mut self) -> Result<Reuse, Error> {
        Self::verify(self)
    }
}

fn read_into(path: &Path, buf: &mut Vec<u8>) -> std::io::Result<()> {
    buf.clear();
    let mut file = File::open(path)?;
    let mut chunk = [0_u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(read) => buf.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn parse_credentials_into(status: &str, values: &mut String) -> Option<()> {
    values.clear();
    let seen = status
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let index = CREDENTIAL_FIELDS.iter().position(|field| *field == name)?;
            Some((index, value.trim()))
        })
        .try_fold(0_u16, |seen, (index, value)| {
            let bit = 1 << index;
            if seen & bit != 0 {
                return None;
            }
            values.push_str(CREDENTIAL_FIELDS[index]);
            values.push(':');
            values.push_str(value);
            values.push('\n');
            Some(seen | bit)
        })?;
    (seen == (1 << CREDENTIAL_FIELDS.len()) - 1).then_some(())
}

#[cfg(test)]
fn parse_credentials(status: &str) -> Option<String> {
    let mut values = String::new();
    parse_credentials_into(status, &mut values)?;
    Some(values)
}

fn namespace_error(source: std::io::Error) -> Error {
    Error::Send {
        message: "cannot verify the transmission session namespace".to_owned(),
        source: Some(Source::new(source)),
    }
}

fn credential_error(source: std::io::Error) -> Error {
    Error::Privilege {
        message: "cannot verify the transmission session credentials".to_owned(),
        source: Some(Source::new(source)),
    }
}

fn unverifiable_credentials_error() -> Error {
    Error::Privilege {
        message: "cannot verify the transmission session credentials".to_owned(),
        source: None,
    }
}

fn credentials_changed_error() -> Error {
    Error::Privilege {
        message: "transmission session credentials changed".to_owned(),
        source: None,
    }
}

#[cfg(test)]
pub(in crate::platform::transmit) mod tests {
    use super::*;

    fn status() -> String {
        CREDENTIAL_FIELDS
            .iter()
            .map(|field| format!("{field}:\t1\n"))
            .collect()
    }

    pub(in crate::platform::transmit) fn thread_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("ns")).unwrap();
        std::fs::create_dir_all(root.path().join("attr")).unwrap();
        std::fs::write(root.path().join(NETWORK_NAMESPACE), "").unwrap();
        std::fs::write(root.path().join(USER_NAMESPACE), "").unwrap();
        std::fs::write(root.path().join(SECURITY_LABEL), "label").unwrap();
        std::fs::write(root.path().join(STATUS), status()).unwrap();
        root
    }

    #[test]
    fn complete_context_permits_reuse() {
        let root = thread_root();
        assert!(matches!(
            ExecutionContext::capture_at(root.path()).verify(),
            Ok(Reuse::Verified)
        ));
    }

    #[test]
    fn repeated_verify_reuses_buffers_without_reallocating() {
        let root = thread_root();
        let mut context = ExecutionContext::capture_at(root.path());
        assert!(matches!(context.verify(), Ok(Reuse::Verified)));
        let snapshot = context.0.as_ref().unwrap();
        let status_ptr = snapshot.status_buf.as_ptr();
        let status_cap = snapshot.status_buf.capacity();
        let creds_ptr = snapshot.credentials_buf.as_ptr();
        let creds_cap = snapshot.credentials_buf.capacity();
        let label_ptr = snapshot.security_label_buf.as_ptr();
        let label_cap = snapshot.security_label_buf.capacity();

        for _ in 0..8 {
            assert!(matches!(context.verify(), Ok(Reuse::Verified)));
        }

        let snapshot = context.0.as_ref().unwrap();
        assert_eq!(snapshot.status_buf.as_ptr(), status_ptr);
        assert_eq!(snapshot.status_buf.capacity(), status_cap);
        assert_eq!(snapshot.credentials_buf.as_ptr(), creds_ptr);
        assert_eq!(snapshot.credentials_buf.capacity(), creds_cap);
        assert_eq!(snapshot.security_label_buf.as_ptr(), label_ptr);
        assert_eq!(snapshot.security_label_buf.capacity(), label_cap);
    }

    #[test]
    fn missing_metadata_disables_reuse_instead_of_failing() {
        let without_seccomp_filters = thread_root();
        std::fs::write(
            without_seccomp_filters.path().join(STATUS),
            status().replace("Seccomp_filters:\t1\n", ""),
        )
        .unwrap();
        let without_label = thread_root();
        std::fs::remove_file(without_label.path().join(SECURITY_LABEL)).unwrap();
        let without_namespace = thread_root();
        std::fs::remove_file(without_namespace.path().join(USER_NAMESPACE)).unwrap();

        for root in [without_seccomp_filters, without_label, without_namespace] {
            assert!(matches!(
                ExecutionContext::capture_at(root.path()).verify(),
                Ok(Reuse::Unavailable)
            ));
        }
    }

    #[test]
    fn captured_context_rejects_every_later_change() {
        let credential_changes = [
            (STATUS, status().replace("CapEff:\t1", "CapEff:\t0")),
            (STATUS, status().replace("Seccomp_filters:\t1\n", "")),
            (SECURITY_LABEL, "other".to_owned()),
        ];
        for (file, contents) in credential_changes {
            let root = thread_root();
            let mut context = ExecutionContext::capture_at(root.path());
            std::fs::write(root.path().join(file), contents).unwrap();
            assert!(matches!(context.verify(), Err(Error::Privilege { .. })));
        }

        for namespace in [NETWORK_NAMESPACE, USER_NAMESPACE] {
            let root = thread_root();
            let mut context = ExecutionContext::capture_at(root.path());
            let path = root.path().join(namespace);
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, "").unwrap();
            assert!(matches!(context.verify(), Err(Error::Send { .. })));
        }

        let root = thread_root();
        let mut context = ExecutionContext::capture_at(root.path());
        std::fs::remove_file(root.path().join(STATUS)).unwrap();
        assert!(matches!(context.verify(), Err(Error::Privilege { .. })));
    }

    #[test]
    fn credentials_detect_privilege_drops_and_omissions() {
        let status = status();
        let original = parse_credentials(&status).unwrap();
        let dropped = status.replace("CapEff:\t1", "CapEff:\t0");
        assert_ne!(parse_credentials(&dropped).unwrap(), original);
        assert!(parse_credentials(&status.replace("Uid:\t1\n", "")).is_none());
        assert!(parse_credentials(&format!("{status}CapEff:\t0\n")).is_none());
    }
}
