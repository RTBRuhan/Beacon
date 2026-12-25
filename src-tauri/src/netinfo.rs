//! Network type, addresses, firewall and account status. Read-only.

use std::net::Ipv4Addr;

use windows::core::GUID;
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserEnum, NetUserModalsGet, USER_MODALS_INFO_2, FILTER_NORMAL_ACCOUNT, MAX_PREFERRED_LENGTH, UF_ACCOUNTDISABLE, USER_INFO_20,
};
use windows::Win32::Networking::NetworkListManager::{
    INetwork, INetworkListManager, NetworkListManager, NLM_ENUM_NETWORK_CONNECTED, NLM_NETWORK_CATEGORY_PRIVATE,
    NLM_NETWORK_CATEGORY_PUBLIC,
};
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};

use crate::winutil::{init_com, sid_to_string, text_at, wide, win32_message};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Public,
    Private,
    Domain,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Network {
    pub name: String,
    pub category: Category,
    #[serde(skip)]
    adapters: Vec<GUID>,
}

fn describe(network: &INetwork) -> windows::core::Result<Network> {
    unsafe {
        let category = match network.GetCategory()? {
            NLM_NETWORK_CATEGORY_PUBLIC => Category::Public,
            NLM_NETWORK_CATEGORY_PRIVATE => Category::Private,
            _ => Category::Domain,
        };
        let mut adapters = Vec::new();
        let connections = network.GetNetworkConnections()?;
        loop {
            let mut next = [None];
            connections.Next(&mut next, None)?;
            let Some(connection) = next[0].take() else { break };
            adapters.push(connection.GetAdapterId()?);
        }
        Ok(Network { name: network.GetName()?.to_string(), category, adapters })
    }
}

/// The networks this PC is connected to right now.
pub fn networks() -> Result<Vec<Network>, String> {
    init_com();
    let read = || -> windows::core::Result<Vec<Network>> {
        unsafe {
            let manager: INetworkListManager = CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
            let list = manager.GetNetworks(NLM_ENUM_NETWORK_CONNECTED)?;
            let mut found = Vec::new();
            loop {
                let mut next = [None];
                list.Next(&mut next, None)?;
                let Some(network) = next[0].take() else { break };
                found.push(describe(&network)?);
            }
            Ok(found)
        }
    };
    read().map_err(|e| format!("Could not check the network type: {}", e.message()))
}

/// IPv4 addresses of this PC on networks that are not Public.
pub fn trusted_addresses(networks: &[Network]) -> Vec<Ipv4Addr> {
    let trusted: Vec<String> = networks
        .iter()
        .filter(|n| n.category != Category::Public)
        .flat_map(|n| n.adapters.iter().map(|id| format!("{{{id:?}}}")))
        .collect();
    adapter_addresses()
        .into_iter()
        .filter(|(adapter, _)| trusted.iter().any(|t| t.eq_ignore_ascii_case(adapter)))
        .map(|(_, address)| address)
        .collect()
}

fn adapter_addresses() -> Vec<(String, Ipv4Addr)> {
    const BUFFER_TOO_SMALL: u32 = 111;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    let mut buffer: Vec<u64>;
    loop {
        buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        match unsafe { GetAdaptersAddresses(u32::from(AF_INET.0), flags, None, Some(first), &mut size) } {
            0 => break,
            BUFFER_TOO_SMALL => continue,
            _ => return Vec::new(),
        }
    }
    let mut found = Vec::new();
    let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // The pointers below stay inside `buffer`, which outlives the loop.
    while let Some(current) = unsafe { adapter.as_ref() } {
        adapter = current.Next;
        if current.OperStatus != IfOperStatusUp {
            continue;
        }
        let name = unsafe { current.AdapterName.to_string() }.unwrap_or_default();
        let mut unicast = current.FirstUnicastAddress;
        while let Some(entry) = unsafe { unicast.as_ref() } {
            unicast = entry.Next;
            let Some(socket) = (unsafe { entry.Address.lpSockaddr.cast::<SOCKADDR_IN>().as_ref() }) else { continue };
            let address = Ipv4Addr::from(u32::from_be(unsafe { socket.sin_addr.S_un.S_addr }));
            if !address.is_loopback() && !address.is_link_local() {
                found.push((name.clone(), address));
            }
        }
    }
    found
}

fn machine_dword(key: &str, name: &str) -> Option<u32> {
    let (key, name) = (wide(key), wide(name));
    let mut value = 0u32;
    let mut size = 4u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            windows::core::PCWSTR(key.as_ptr()),
            windows::core::PCWSTR(name.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    (status.0 == 0).then_some(value)
}

/// The old SMB1 protocol is off when disabled by setting or when its driver is not installed.
pub fn smb1_off() -> bool {
    const DISABLED_SERVICE: u32 = 4;
    let setting = machine_dword(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
    let driver_start = machine_dword(r"SYSTEM\CurrentControlSet\Services\srv", "Start");
    setting == Some(0) || matches!(driver_start, None | Some(DISABLED_SERVICE))
}

#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub comment: String,
    pub rid: u32,
    pub disabled: bool,
}

pub fn local_users() -> Result<Vec<User>, String> {
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    let status = unsafe {
        NetUserEnum(None, 20, FILTER_NORMAL_ACCOUNT, &mut buffer, MAX_PREFERRED_LENGTH, &mut read, &mut total, None)
    };
    if status != 0 {
        return Err(format!("Could not list user accounts: {}", win32_message(status)));
    }
    let entries = unsafe { std::slice::from_raw_parts(buffer.cast::<USER_INFO_20>(), read as usize) };
    let users = entries
        .iter()
        .map(|u| unsafe {
            User {
                name: text_at(u.usri20_name),
                comment: text_at(u.usri20_comment),
                rid: u.usri20_user_id,
                disabled: (u.usri20_flags & UF_ACCOUNTDISABLE).0 != 0,
            }
        })
        .collect();
    unsafe { NetApiBufferFree(Some(buffer.cast())) };
    Ok(users)
}

/// The id that every local account id of this PC starts with.
pub fn machine_sid() -> Result<String, String> {
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let status = unsafe { NetUserModalsGet(None, 2, &mut buffer) };
    if status != 0 {
        return Err(format!("Could not read this PC's account id: {}", win32_message(status)));
    }
    let sid = sid_to_string(unsafe { (*buffer.cast::<USER_MODALS_INFO_2>()).usrmod2_domain_id });
    unsafe { NetApiBufferFree(Some(buffer.cast())) };
    sid
}

/// Windows' built-in Guest account (always relative id 501) is switched off.
pub fn builtin_guest_off(users: &[User]) -> bool {
    users.iter().filter(|u| u.rid == 501).all(|u| u.disabled)
}
