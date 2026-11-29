// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    ffi::{OsString, c_char},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    sync::{Arc, LazyLock},
};

use libloading::os::windows::{
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library,
};
use windows::{
    Win32::{
        Foundation::NO_ERROR,
        NetworkManagement::IpHelper::{GetIfEntry2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2},
        System::SystemInformation::GetSystemWindowsDirectoryW,
    },
    core::GUID,
};

use super::{
    abi::{
        NPCAP_DEPENDENCY, PCAP_CHAR_ENC_UTF_8, PCAP_ERROR_BUFFER_SIZE, PcapActivate, PcapBreakLoop,
        PcapClose, PcapCompile, PcapCreate, PcapDatalink, PcapFreeCode, PcapFreeTstampTypes,
        PcapGetError, PcapGetInteger, PcapInit, PcapListTstampTypes, PcapNextEx, PcapSendPacket,
        PcapSetFilter, PcapSetInteger, PcapSnapshot, PcapStats, PcapTstampTypeToStr,
    },
    error::{error_buffer_message, interface_conversion_error},
};
use crate::{Error, interface::Id as InterfaceId, platform::common::pcap_api::Diagnostic};
use packetcraftr_core::error::Source;

pub(in crate::platform) struct NpcapApi {
    // Keeps the DLL loaded while function pointers are used.
    pub(in crate::platform) _library: Library,
    pub(in crate::platform) pcap_create: PcapCreate,
    pub(in crate::platform) pcap_set_snaplen: PcapSetInteger,
    pub(in crate::platform) pcap_set_promisc: PcapSetInteger,
    pub(in crate::platform) pcap_set_timeout: PcapSetInteger,
    pub(in crate::platform) pcap_set_immediate_mode: PcapSetInteger,
    pub(in crate::platform) pcap_set_buffer_size: Option<PcapSetInteger>,
    pub(in crate::platform) pcap_set_tstamp_type: Option<PcapSetInteger>,
    pub(in crate::platform) pcap_set_tstamp_precision: Option<PcapSetInteger>,
    pub(in crate::platform) pcap_get_tstamp_precision: Option<PcapGetInteger>,
    pub(in crate::platform) pcap_list_tstamp_types: Option<PcapListTstampTypes>,
    pub(in crate::platform) pcap_free_tstamp_types: Option<PcapFreeTstampTypes>,
    pub(in crate::platform) pcap_tstamp_type_val_to_name: Option<PcapTstampTypeToStr>,
    pub(in crate::platform) pcap_tstamp_type_val_to_description: Option<PcapTstampTypeToStr>,
    pub(in crate::platform) pcap_activate: PcapActivate,
    pub(in crate::platform) pcap_datalink: PcapDatalink,
    pub(in crate::platform) pcap_snapshot: PcapSnapshot,
    pub(in crate::platform) pcap_compile: PcapCompile,
    pub(in crate::platform) pcap_setfilter: PcapSetFilter,
    pub(in crate::platform) pcap_freecode: PcapFreeCode,
    pub(in crate::platform) pcap_next_ex: PcapNextEx,
    pub(in crate::platform) pcap_sendpacket: PcapSendPacket,
    pub(in crate::platform) pcap_stats: PcapStats,
    pub(in crate::platform) pcap_breakloop: PcapBreakLoop,
    pub(in crate::platform) pcap_geterr: PcapGetError,
    pub(in crate::platform) pcap_close: PcapClose,
}

impl NpcapApi {
    #[expect(
        unsafe_code,
        reason = "Npcap is loaded at runtime and initialized through FFI"
    )]
    fn load() -> Result<Self, Error> {
        let path = npcap_library_path()?;
        // SAFETY: the path is obtained from the operating system rather than process environment,
        // and the flags restrict dependent DLL lookup to Npcap's directory plus System32.
        let library = unsafe {
            Library::load_with_flags(
                &path,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|error| Error::MissingDependency {
            dependency: NPCAP_DEPENDENCY,
            message: format!(
                "could not load {}; install Npcap 1.88 for all users and restart PacketcraftR",
                path.display()
            ),
            source: Some(Source::new(error)),
        })?;

        load_symbols!(&library, {
            pcap_init: PcapInit,
            pcap_create: PcapCreate,
            pcap_set_snaplen: PcapSetInteger,
            pcap_set_promisc: PcapSetInteger,
            pcap_set_timeout: PcapSetInteger,
            pcap_set_immediate_mode: PcapSetInteger,
            pcap_activate: PcapActivate,
            pcap_datalink: PcapDatalink,
            pcap_snapshot: PcapSnapshot,
            pcap_compile: PcapCompile,
            pcap_setfilter: PcapSetFilter,
            pcap_freecode: PcapFreeCode,
            pcap_next_ex: PcapNextEx,
            pcap_sendpacket: PcapSendPacket,
            pcap_stats: PcapStats,
            pcap_breakloop: PcapBreakLoop,
            pcap_geterr: PcapGetError,
            pcap_close: PcapClose,
        });
        load_optional_symbols!(&library, {
            pcap_set_buffer_size: PcapSetInteger,
            pcap_set_tstamp_type: PcapSetInteger,
            pcap_set_tstamp_precision: PcapSetInteger,
            pcap_get_tstamp_precision: PcapGetInteger,
            pcap_list_tstamp_types: PcapListTstampTypes,
            pcap_free_tstamp_types: PcapFreeTstampTypes,
            pcap_tstamp_type_val_to_name: PcapTstampTypeToStr,
            pcap_tstamp_type_val_to_description: PcapTstampTypeToStr,
        });

        let mut error_buffer = [0 as c_char; PCAP_ERROR_BUFFER_SIZE];
        // SAFETY: the writable error buffer has PCAP_ERRBUF_SIZE bytes.
        let initialization = unsafe { pcap_init(PCAP_CHAR_ENC_UTF_8, error_buffer.as_mut_ptr()) };
        if initialization != 0 {
            return Err(Error::MissingDependency {
                dependency: NPCAP_DEPENDENCY,
                message: "pcap_init rejected UTF-8 mode".to_owned(),
                source: Diagnostic::new(Some(initialization), error_buffer_message(&error_buffer))
                    .into_source(),
            });
        }

        Ok(Self {
            _library: library,
            pcap_create,
            pcap_set_snaplen,
            pcap_set_promisc,
            pcap_set_timeout,
            pcap_set_immediate_mode,
            pcap_set_buffer_size,
            pcap_set_tstamp_type,
            pcap_set_tstamp_precision,
            pcap_get_tstamp_precision,
            pcap_list_tstamp_types,
            pcap_free_tstamp_types,
            pcap_tstamp_type_val_to_name,
            pcap_tstamp_type_val_to_description,
            pcap_activate,
            pcap_datalink,
            pcap_snapshot,
            pcap_compile,
            pcap_setfilter,
            pcap_freecode,
            pcap_next_ex,
            pcap_sendpacket,
            pcap_stats,
            pcap_breakloop,
            pcap_geterr,
            pcap_close,
        })
    }
}

pub(in crate::platform) fn npcap_api() -> Result<Arc<NpcapApi>, Error> {
    static API: LazyLock<Result<Arc<NpcapApi>, Error>> =
        LazyLock::new(|| NpcapApi::load().map(Arc::new));
    API.clone()
}

#[expect(unsafe_code, reason = "interface lookup calls Win32 IP Helper FFI")]
pub(in crate::platform) fn npcap_device_name(interface: &InterfaceId) -> Result<String, Error> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: interface.index,
        ..Default::default()
    };
    // SAFETY: the initialized row is writable and its index selects the interface.
    let result = unsafe { GetIfEntry2(&mut row) };
    if result != NO_ERROR {
        return Err(interface_conversion_error(
            interface,
            "GetIfEntry2",
            result.0,
        ));
    }
    Ok(format_npcap_device(row.Type, row.InterfaceGuid))
}

fn format_npcap_device(interface_type: u32, guid: GUID) -> String {
    if interface_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return r"\Device\NPF_Loopback".to_owned();
    }
    format!(
        r"\Device\NPF_{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

#[expect(
    unsafe_code,
    reason = "resolves the Windows system directory via GetSystemWindowsDirectoryW FFI"
)]
fn npcap_library_path() -> Result<PathBuf, Error> {
    let mut windows_directory = vec![0_u16; 32_768];
    // SAFETY: the entire mutable UTF-16 buffer is provided to the system API.
    let length = unsafe { GetSystemWindowsDirectoryW(Some(&mut windows_directory)) } as usize;
    if length == 0 || length >= windows_directory.len() {
        return Err(Error::MissingDependency {
            dependency: NPCAP_DEPENDENCY,
            message: "Windows did not return a valid system directory for secure DLL lookup"
                .to_owned(),
            source: (length == 0).then(|| Source::new(std::io::Error::last_os_error())),
        });
    }
    windows_directory.truncate(length);
    let mut path = PathBuf::from(OsString::from_wide(&windows_directory));
    path.push("System32");
    path.push("Npcap");
    path.push("wpcap.dll");
    Ok(path)
}

macro_rules! load_symbols {
    ($library:expr, { $($symbol:ident : $signature:ty),* $(,)? }) => {
        $(
            // SAFETY: every symbol and signature is from the pinned Npcap SDK 1.16 pcap.h ABI.
            let $symbol = unsafe {
                load_symbol::<$signature>($library, concat!(stringify!($symbol), "\0").as_bytes())?
            };
        )*
    };
}
use load_symbols;

macro_rules! load_optional_symbols {
    ($library:expr, { $($symbol:ident : $signature:ty),* $(,)? }) => {
        $(
            // SAFETY: the pinned SDK signature applies.
            let $symbol = unsafe {
                load_symbol::<$signature>($library, concat!(stringify!($symbol), "\0").as_bytes())
                    .ok()
            };
        )*
    };
}
use load_optional_symbols;

#[expect(
    unsafe_code,
    reason = "resolves dynamically loaded Npcap symbols by ABI signature"
)]
unsafe fn load_symbol<T: Copy>(library: &Library, name: &'static [u8]) -> Result<T, Error> {
    // SAFETY: the caller supplies the exact SDK signature associated with this
    // NUL-terminated export name; the Library owner outlives T.
    unsafe { library.get::<T>(name) }
        .map(|symbol| *symbol)
        .map_err(|error| Error::MissingDependency {
            dependency: NPCAP_DEPENDENCY,
            message: format!(
                "required SDK 1.16 symbol {} is unavailable",
                String::from_utf8_lossy(name.split_last().map_or(name, |(_, head)| head))
            ),
            source: Some(Source::new(error)),
        })
}

#[cfg(test)]
mod tests {
    use super::{IF_TYPE_SOFTWARE_LOOPBACK, format_npcap_device};
    use windows::Win32::NetworkManagement::IpHelper::IF_TYPE_ETHERNET_CSMACD;
    use windows::core::GUID;

    #[test]
    fn npcap_uses_the_special_device_name_for_software_loopback() {
        let guid = GUID::from_u128(0x12345678_1234_5678_9abc_def012345678);
        assert_eq!(
            format_npcap_device(IF_TYPE_SOFTWARE_LOOPBACK, guid),
            r"\Device\NPF_Loopback"
        );
        assert_eq!(
            format_npcap_device(IF_TYPE_ETHERNET_CSMACD, guid),
            r"\Device\NPF_{12345678-1234-5678-9ABC-DEF012345678}"
        );
    }
}
