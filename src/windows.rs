//! WinBox 4-style MDI floating windows, flyout menu catalog, and CRUD dialogs.

use std::collections::BTreeMap;

use eframe::egui::{self, Align, Color32, CornerRadius, Layout, RichText, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use egui_plot::{Bar, BarChart, Legend, Line, Plot, PlotPoints};
use serde_json::{Value, json};

use crate::mndp::format_uptime;
use crate::telemetry::{
    TelemetryHistory, format_bps, format_bytes, format_packets, interface_counter,
    parse_numeric_prefix,
};
use crate::theme;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WinKind {
    Dashboard,
    Interfaces,
    Sfp(String),
    IpAddresses,
    IpRoutes,
    FirewallFilter,
    SystemUsers,
    SystemLicense,
    Log,
    Terminal,
    Ping,
    Traceroute,
    Torch,
    Backup,
    Security,
    /// Dynamic RouterOS REST table for any menu item in the WinBox 4 tree.
    Generic {
        title: String,
        endpoint: String,
        keys: Vec<&'static str>,
        headers: Vec<&'static str>,
        /// Print-only table (e.g. Neighbors, RoMON): no Remove or
        /// Enable/Disable buttons.
        read_only: bool,
    },
}

impl WinKind {
    pub fn generic(
        title: &str,
        endpoint: &str,
        keys: &'static [&'static str],
        headers: &'static [&'static str],
    ) -> Self {
        Self::Generic {
            title: title.to_string(),
            endpoint: endpoint.to_string(),
            keys: keys.to_vec(),
            headers: headers.to_vec(),
            read_only: false,
        }
    }

    /// Generic table whose rows cannot be removed or toggled
    /// (discovery/singleton/print-only menus).
    pub fn generic_read_only(
        title: &str,
        endpoint: &str,
        keys: &'static [&'static str],
        headers: &'static [&'static str],
    ) -> Self {
        let mut kind = Self::generic(title, endpoint, keys, headers);
        if let Self::Generic { read_only, .. } = &mut kind {
            *read_only = true;
        }
        kind
    }

    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Generic {
                read_only: true,
                ..
            }
        )
    }

    /// Whether this window gets Enable/Disable toolbar buttons for the
    /// selected row: generic tables only, never read-only ones, and only
    /// for endpoints where the server really implements the verbs (see
    /// `generic_toggle_supported`).
    pub fn supports_toggle(&self) -> bool {
        matches!(
            self,
            Self::Generic {
                endpoint,
                read_only: false,
                ..
            } if generic_toggle_supported(endpoint)
        )
    }

    pub fn scheduler() -> Self {
        Self::generic(
            "Scheduler",
            "/rest/system/scheduler",
            &[
                ".id",
                "name",
                "interval",
                "on-event",
                "run-count",
                "disabled",
                "comment",
            ],
            &[
                "ID",
                "Name",
                "Interval",
                "On Event",
                "Run Count",
                "Disabled",
                "Comment",
            ],
        )
    }

    pub fn scripts() -> Self {
        Self::generic(
            "Scripts",
            "/rest/system/script",
            &[".id", "name", "run-count", "comment", "source"],
            &["ID", "Name", "Run Count", "Comment", "Source"],
        )
    }

    pub fn title(&self) -> String {
        match self {
            Self::Dashboard => "System → Resources".into(),
            Self::Interfaces => "Interfaces".into(),
            Self::Sfp(iface) => format!("SFP DDM — {iface}"),
            Self::IpAddresses => "Address List".into(),
            Self::IpRoutes => "Route List".into(),
            Self::FirewallFilter => "Firewall".into(),
            Self::SystemUsers => "Users".into(),
            Self::SystemLicense => "License".into(),
            Self::Log => "Log".into(),
            Self::Terminal => "Terminal".into(),
            Self::Ping => "Ping".into(),
            Self::Traceroute => "Traceroute".into(),
            Self::Torch => "Torch".into(),
            Self::Backup => "Backup".into(),
            Self::Security => "Security CVE/KEV".into(),
            Self::Generic { title, .. } => title.clone(),
        }
    }

    pub fn id_str(&self) -> String {
        match self {
            Self::Sfp(iface) => format!("wb_sfp_{iface}"),
            Self::Generic { endpoint, .. } => format!("wb_gen_{endpoint}"),
            _ => format!("wb_{}", self.title()),
        }
    }

    pub fn default_size(&self) -> [f32; 2] {
        match self {
            Self::Dashboard => [640.0, 480.0],
            Self::Interfaces => [1080.0, 340.0],
            Self::Sfp(_) => [560.0, 350.0],
            Self::IpAddresses => [600.0, 310.0],
            Self::IpRoutes => [620.0, 310.0],
            Self::FirewallFilter => [690.0, 330.0],
            Self::SystemUsers => [520.0, 290.0],
            Self::SystemLicense => [510.0, 310.0],
            Self::Log => [700.0, 320.0],
            Self::Terminal => [650.0, 360.0],
            Self::Ping => [560.0, 340.0],
            Self::Traceroute => [560.0, 340.0],
            Self::Torch => [880.0, 430.0],
            Self::Backup => [560.0, 440.0],
            Self::Security => [780.0, 500.0],
            Self::Generic { .. } => [640.0, 320.0],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuGroup {
    Ip,
    Ipv6,
    Mpls,
    Routing,
    System,
    Tools,
}

impl MenuGroup {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ip => "IP",
            Self::Ipv6 => "IPv6",
            Self::Mpls => "MPLS",
            Self::Routing => "Routing",
            Self::System => "System",
            Self::Tools => "Tools",
        }
    }

    pub fn items(self) -> Vec<(&'static str, WinKind)> {
        match self {
            Self::Ip => vec![
                (
                    "ARP",
                    WinKind::generic(
                        "ARP List",
                        "/rest/ip/arp",
                        &[".id", "address", "mac-address", "interface", "comment"],
                        &["ID", "IP Address", "MAC Address", "Interface", "Comment"],
                    ),
                ),
                ("Addresses", WinKind::IpAddresses),
                (
                    "DHCP Client",
                    WinKind::generic(
                        "DHCP Client",
                        "/rest/ip/dhcp-client",
                        &[".id", "interface", "address", "status", "disabled"],
                        &["ID", "Interface", "Address", "Status", "Disabled"],
                    ),
                ),
                (
                    "DHCP Relay",
                    WinKind::generic(
                        "DHCP Relay",
                        "/rest/ip/dhcp-relay",
                        &[".id", "name", "interface", "dhcp-server", "disabled"],
                        &["ID", "Name", "Interface", "DHCP Server", "Disabled"],
                    ),
                ),
                (
                    "DHCP Server",
                    WinKind::generic(
                        "DHCP Server",
                        "/rest/ip/dhcp-server",
                        &[".id", "name", "interface", "address-pool", "disabled"],
                        &["ID", "Name", "Interface", "Pool", "Disabled"],
                    ),
                ),
                (
                    "DHCP Lease",
                    WinKind::generic(
                        "DHCP Server Leases",
                        "/rest/ip/dhcp-server/lease",
                        &[
                            ".id",
                            "address",
                            "mac-address",
                            "host-name",
                            "server",
                            "status",
                            "dynamic",
                        ],
                        &[
                            "ID",
                            "Address",
                            "MAC Address",
                            "Host Name",
                            "Server",
                            "Status",
                            "Dynamic",
                        ],
                    ),
                ),
                (
                    "DHCP Network",
                    WinKind::generic(
                        "DHCP Server Networks",
                        "/rest/ip/dhcp-server/network",
                        &[".id", "address", "gateway", "dns-server"],
                        &["ID", "Address", "Gateway", "DNS Server"],
                    ),
                ),
                (
                    "DHCP Option",
                    WinKind::generic(
                        "DHCP Options",
                        "/rest/ip/dhcp-server/option",
                        &[".id", "name", "code", "value", "force", "comment"],
                        &["ID", "Name", "Code", "Value", "Force", "Comment"],
                    ),
                ),
                (
                    "DHCP Option Sets",
                    WinKind::generic(
                        "DHCP Option Sets",
                        "/rest/ip/dhcp-server/option/sets",
                        &[".id", "name", "options", "comment"],
                        &["ID", "Name", "Options", "Comment"],
                    ),
                ),
                (
                    "DNS",
                    WinKind::generic(
                        "DNS Static",
                        "/rest/ip/dns/static",
                        &[".id", "name", "address", "type", "ttl"],
                        &["ID", "Name", "Address", "Type", "TTL"],
                    ),
                ),
                (
                    "DNS Settings",
                    WinKind::generic_read_only(
                        "DNS Settings",
                        "/rest/ip/dns",
                        &["servers", "allow-remote-requests"],
                        &["Servers", "Allow Remote Requests"],
                    ),
                ),
                (
                    "DNS Adlist",
                    WinKind::generic(
                        "DNS Adlist",
                        "/rest/ip/dns/adlist",
                        &[
                            ".id",
                            "url",
                            "file",
                            "ssl-verify",
                            "name-count",
                            "match-count",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "URL",
                            "File",
                            "SSL Verify",
                            "Name Count",
                            "Match Count",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "DNS Cache",
                    WinKind::generic_read_only(
                        "DNS Cache",
                        "/rest/ip/dns/cache",
                        &[".id", "name", "type", "data", "ttl", "static", "negative"],
                        &["ID", "Name", "Type", "Data", "TTL", "Static", "Negative"],
                    ),
                ),
                ("Firewall", WinKind::FirewallFilter),
                (
                    "NAT",
                    WinKind::generic(
                        "Firewall NAT",
                        "/rest/ip/firewall/nat",
                        &[
                            ".id",
                            "chain",
                            "action",
                            "protocol",
                            "src-address",
                            "dst-address",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Chain",
                            "Action",
                            "Protocol",
                            "Src. Address",
                            "Dst. Address",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Connections",
                    WinKind::generic_read_only(
                        "Firewall Connections",
                        "/rest/ip/firewall/connection",
                        &["protocol", "src-address", "dst-address", "state", "timeout"],
                        &[
                            "Protocol",
                            "Src. Address",
                            "Dst. Address",
                            "State",
                            "Timeout",
                        ],
                    ),
                ),
                (
                    "Mangle",
                    WinKind::generic(
                        "Firewall Mangle",
                        "/rest/ip/firewall/mangle",
                        &[
                            ".id",
                            "chain",
                            "action",
                            "protocol",
                            "src-address",
                            "dst-address",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Chain",
                            "Action",
                            "Protocol",
                            "Src. Address",
                            "Dst. Address",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Raw",
                    WinKind::generic(
                        "Firewall Raw",
                        "/rest/ip/firewall/raw",
                        &[
                            ".id",
                            "chain",
                            "action",
                            "protocol",
                            "src-address",
                            "dst-address",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Chain",
                            "Action",
                            "Protocol",
                            "Src. Address",
                            "Dst. Address",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Address List",
                    WinKind::generic(
                        "Firewall Address List",
                        "/rest/ip/firewall/address-list",
                        &[".id", "list", "address", "timeout", "comment"],
                        &["ID", "List", "Address", "Timeout", "Comment"],
                    ),
                ),
                (
                    "Hotspot",
                    WinKind::generic(
                        "Hotspot Servers",
                        "/rest/ip/hotspot",
                        &[".id", "name", "interface", "address-pool", "profile"],
                        &["ID", "Name", "Interface", "Pool", "Profile"],
                    ),
                ),
                (
                    "Hotspot User",
                    WinKind::generic(
                        "Hotspot Users",
                        "/rest/ip/hotspot/user",
                        &[
                            ".id",
                            "name",
                            "server",
                            "profile",
                            "address",
                            "mac-address",
                            "uptime",
                            "limit-uptime",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Server",
                            "Profile",
                            "Address",
                            "MAC Address",
                            "Uptime",
                            "Limit Uptime",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "Hotspot Active",
                    WinKind::generic(
                        "Hotspot Active",
                        "/rest/ip/hotspot/active",
                        &[
                            ".id",
                            "user",
                            "address",
                            "mac-address",
                            "server",
                            "login-by",
                            "radius",
                        ],
                        &[
                            "ID",
                            "User",
                            "Address",
                            "MAC Address",
                            "Server",
                            "Login By",
                            "RADIUS",
                        ],
                    ),
                ),
                (
                    "Hotspot Host",
                    WinKind::generic(
                        "Hotspot Hosts",
                        "/rest/ip/hotspot/hosts",
                        &[
                            ".id",
                            "mac-address",
                            "address",
                            "to-address",
                            "server",
                            "authorized",
                            "bypassed",
                        ],
                        &[
                            "ID",
                            "MAC Address",
                            "Address",
                            "To Address",
                            "Server",
                            "Authorized",
                            "Bypassed",
                        ],
                    ),
                ),
                (
                    "Hotspot Profile",
                    WinKind::generic(
                        "Hotspot Server Profiles",
                        "/rest/ip/hotspot/profile",
                        &[
                            ".id",
                            "name",
                            "hotspot-address",
                            "dns-name",
                            "login-by",
                            "use-radius",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Hotspot Address",
                            "DNS Name",
                            "Login By",
                            "Use RADIUS",
                        ],
                    ),
                ),
                (
                    "Hotspot User Profile",
                    WinKind::generic(
                        "Hotspot User Profiles",
                        "/rest/ip/hotspot/user/profile",
                        &[
                            ".id",
                            "name",
                            "shared-users",
                            "rate-limit",
                            "session-timeout",
                            "idle-timeout",
                            "keepalive-timeout",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Shared Users",
                            "Rate Limit",
                            "Session Timeout",
                            "Idle Timeout",
                            "Keepalive Timeout",
                        ],
                    ),
                ),
                (
                    "IPsec Profile",
                    WinKind::generic(
                        "IPsec Profiles",
                        "/rest/ip/ipsec/profile",
                        &[".id", "name", "enc-algorithm", "hash-algorithm", "dh-group"],
                        &["ID", "Name", "Enc. Algorithm", "Hash Algorithm", "DH Group"],
                    ),
                ),
                (
                    "IPsec Mode Config",
                    WinKind::generic(
                        "IPsec Mode Configs",
                        "/rest/ip/ipsec/mode-config",
                        &[
                            ".id",
                            "name",
                            "responder",
                            "address",
                            "address-prefix-length",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Responder",
                            "Address",
                            "Address Prefix Length",
                        ],
                    ),
                ),
                (
                    "IPsec",
                    WinKind::generic(
                        "IPsec Peers",
                        "/rest/ip/ipsec/peer",
                        &[".id", "name", "address", "profile", "disabled"],
                        &["ID", "Name", "Address", "Profile", "Disabled"],
                    ),
                ),
                (
                    "IPsec Policy",
                    WinKind::generic(
                        "IPsec Policies",
                        "/rest/ip/ipsec/policy",
                        &[
                            ".id",
                            "peer",
                            "src-address",
                            "dst-address",
                            "proposal",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "Peer",
                            "Src. Address",
                            "Dst. Address",
                            "Proposal",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "IPsec Proposal",
                    WinKind::generic(
                        "IPsec Proposals",
                        "/rest/ip/ipsec/proposal",
                        &[
                            ".id",
                            "name",
                            "enc-algorithms",
                            "auth-algorithms",
                            "pfs-group",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Encryption",
                            "Authentication",
                            "PFS Group",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "Neighbors",
                    WinKind::generic_read_only(
                        "Neighbors",
                        "/rest/ip/neighbor",
                        &["interface", "address", "mac-address", "identity", "version"],
                        &["Interface", "IP Address", "MAC", "Identity", "Version"],
                    ),
                ),
                (
                    "Pool",
                    WinKind::generic(
                        "IP Pool",
                        "/rest/ip/pool",
                        &[
                            ".id",
                            "name",
                            "ranges",
                            "next-pool",
                            "used",
                            "total",
                            "available",
                            "conflicts",
                            "free-ranges",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Ranges",
                            "Next Pool",
                            "Used",
                            "Total",
                            "Available",
                            "Conflicts",
                            "Free Ranges",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Pool Used",
                    WinKind::generic_read_only(
                        "IP Pool Used",
                        "/rest/ip/pool/used",
                        &[
                            ".id",
                            "pool",
                            "address",
                            "service",
                            "interface",
                            "user",
                            "mac-address",
                            "conflict",
                            "owner",
                            "info",
                        ],
                        &[
                            "ID",
                            "Pool",
                            "Address",
                            "Service",
                            "Interface",
                            "User",
                            "MAC Address",
                            "Conflict",
                            "Owner",
                            "Info",
                        ],
                    ),
                ),
                (
                    "Pool Inventory",
                    WinKind::generic_read_only(
                        "IP Pool Inventory",
                        "/rest/ip/pool/inventory",
                        &[
                            ".id",
                            "pool",
                            "total",
                            "used",
                            "free",
                            "conflicts",
                            "free-ranges",
                        ],
                        &[
                            "ID",
                            "Pool",
                            "Total",
                            "Used",
                            "Free",
                            "Conflicts",
                            "Free Ranges",
                        ],
                    ),
                ),
                ("Routes", WinKind::IpRoutes),
                (
                    "SNMP",
                    WinKind::generic(
                        "SNMP Communities",
                        "/rest/snmp/community",
                        &[
                            ".id",
                            "name",
                            "addresses",
                            "security",
                            "read-access",
                            "write-access",
                            "disabled",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Addresses",
                            "Security",
                            "Read",
                            "Write",
                            "Disabled",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "SNMP Settings",
                    WinKind::generic_read_only(
                        "SNMP Settings",
                        "/rest/snmp",
                        &[
                            "enabled",
                            "contact",
                            "location",
                            "engine-id",
                            "trap-target",
                            "trap-community",
                            "trap-version",
                        ],
                        &[
                            "Enabled",
                            "Contact",
                            "Location",
                            "Engine ID",
                            "Trap Target",
                            "Trap Community",
                            "Trap Version",
                        ],
                    ),
                ),
                (
                    "Services",
                    WinKind::generic(
                        "IP Services",
                        "/rest/ip/service",
                        &[".id", "name", "port", "address", "disabled"],
                        &["ID", "Name", "Port", "Available From", "Disabled"],
                    ),
                ),
                (
                    "VRF",
                    WinKind::generic(
                        "VRF List",
                        "/rest/ip/vrf",
                        &[".id", "name", "interfaces", "comment"],
                        &["ID", "Name", "Interfaces", "Comment"],
                    ),
                ),
                (
                    "Layer7 Protocol",
                    WinKind::generic(
                        "Layer7 Protocols",
                        "/rest/ip/firewall/layer7-protocol",
                        &[".id", "name", "regexp", "comment"],
                        &["ID", "Name", "Regexp", "Comment"],
                    ),
                ),
            ],
            Self::Ipv6 => vec![
                (
                    "Addresses",
                    WinKind::generic(
                        "IPv6 Address List",
                        "/rest/ipv6/address",
                        &[".id", "address", "interface", "disabled", "comment"],
                        &["ID", "Address", "Interface", "Disabled", "Comment"],
                    ),
                ),
                (
                    "Routes",
                    WinKind::generic(
                        "IPv6 Route List",
                        "/rest/ipv6/route",
                        &[".id", "dst-address", "gateway", "distance"],
                        &["ID", "Dst. Address", "Gateway", "Dist"],
                    ),
                ),
                (
                    "Firewall",
                    WinKind::generic(
                        "IPv6 Firewall",
                        "/rest/ipv6/firewall/filter",
                        &[".id", "chain", "action", "protocol", "comment"],
                        &["ID", "Chain", "Action", "Protocol", "Comment"],
                    ),
                ),
                (
                    "NAT",
                    WinKind::generic(
                        "IPv6 Firewall NAT",
                        "/rest/ipv6/firewall/nat",
                        &[
                            ".id",
                            "chain",
                            "action",
                            "protocol",
                            "src-address",
                            "dst-address",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Chain",
                            "Action",
                            "Protocol",
                            "Src. Address",
                            "Dst. Address",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Mangle",
                    WinKind::generic(
                        "IPv6 Firewall Mangle",
                        "/rest/ipv6/firewall/mangle",
                        &[
                            ".id",
                            "chain",
                            "action",
                            "protocol",
                            "src-address",
                            "dst-address",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Chain",
                            "Action",
                            "Protocol",
                            "Src. Address",
                            "Dst. Address",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Raw",
                    WinKind::generic(
                        "IPv6 Firewall Raw",
                        "/rest/ipv6/firewall/raw",
                        &[
                            ".id",
                            "chain",
                            "action",
                            "protocol",
                            "src-address",
                            "dst-address",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Chain",
                            "Action",
                            "Protocol",
                            "Src. Address",
                            "Dst. Address",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Address List",
                    WinKind::generic(
                        "IPv6 Firewall Address List",
                        "/rest/ipv6/firewall/address-list",
                        &[".id", "list", "address", "timeout", "disabled", "comment"],
                        &["ID", "List", "Address", "Timeout", "Disabled", "Comment"],
                    ),
                ),
                (
                    "ND",
                    WinKind::generic(
                        "IPv6 ND",
                        "/rest/ipv6/nd",
                        &[".id", "interface", "ra-interval", "disabled"],
                        &["ID", "Interface", "RA Interval", "Disabled"],
                    ),
                ),
                (
                    "ND Prefix",
                    WinKind::generic(
                        "IPv6 ND Prefix",
                        "/rest/ipv6/nd/prefix",
                        &[
                            ".id",
                            "interface",
                            "prefix",
                            "autonomous",
                            "on-link",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "Interface",
                            "Prefix",
                            "Autonomous",
                            "On-Link",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "DHCP Server",
                    WinKind::generic(
                        "IPv6 DHCP Server",
                        "/rest/ipv6/dhcp-server",
                        &[
                            ".id",
                            "name",
                            "interface",
                            "address-pool",
                            "lease-time",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Interface",
                            "Address Pool",
                            "Lease Time",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "Pool",
                    WinKind::generic(
                        "IPv6 Pool",
                        "/rest/ipv6/pool",
                        &[".id", "name", "prefix", "prefix-length", "comment"],
                        &["ID", "Name", "Prefix", "Prefix Length", "Comment"],
                    ),
                ),
                (
                    "Neighbor",
                    WinKind::generic_read_only(
                        "IPv6 Neighbors",
                        "/rest/ipv6/neighbor",
                        &["address", "interface", "mac-address", "status"],
                        &["Address", "Interface", "MAC Address", "Status"],
                    ),
                ),
                (
                    "Settings",
                    WinKind::generic_read_only(
                        "IPv6 Settings",
                        "/rest/ipv6/settings",
                        &["forward", "accept-router-advertisements", "disable-ipv6"],
                        &["Forward", "Accept Router Advertisements", "Disable IPv6"],
                    ),
                ),
            ],
            Self::Mpls => vec![
                (
                    "LDP",
                    WinKind::generic(
                        "MPLS LDP",
                        "/rest/generic/mpls/ldp",
                        &[".id", "enabled", "lsr-id", "transport-addresses"],
                        &["ID", "Enabled", "LSR ID", "Transport"],
                    ),
                ),
                (
                    "Interfaces",
                    WinKind::generic(
                        "MPLS Interfaces",
                        "/rest/generic/mpls/interface",
                        &[".id", "interface", "mpls-mtu", "disabled"],
                        &["ID", "Interface", "MPLS MTU", "Disabled"],
                    ),
                ),
            ],
            Self::Routing => vec![
                (
                    "BGP",
                    WinKind::generic(
                        "BGP Connections",
                        "/rest/generic/routing/bgp/connection",
                        &[".id", "name", "remote.address", "remote.as", "local.role"],
                        &["ID", "Name", "Remote Address", "Remote AS", "Role"],
                    ),
                ),
                (
                    "BGP Session",
                    WinKind::generic_read_only(
                        "BGP Sessions",
                        "/rest/routing/bgp/session",
                        &[
                            ".id",
                            "name",
                            "remote.address",
                            "remote.as",
                            "local.as",
                            "state",
                            "uptime",
                            "prefix-count",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Remote Address",
                            "Remote AS",
                            "Local AS",
                            "State",
                            "Uptime",
                            "Prefixes",
                        ],
                    ),
                ),
                (
                    "OSPF",
                    WinKind::generic(
                        "OSPF Instances",
                        "/rest/generic/routing/ospf/instance",
                        &[".id", "name", "router-id", "version", "disabled"],
                        &["ID", "Name", "Router ID", "Version", "Disabled"],
                    ),
                ),
                (
                    "OSPF Area",
                    WinKind::generic(
                        "OSPF Areas",
                        "/rest/routing/ospf/area",
                        &[".id", "name", "area-id", "instance", "disabled"],
                        &["ID", "Name", "Area ID", "Instance", "Disabled"],
                    ),
                ),
                (
                    "OSPF Interface Template",
                    WinKind::generic(
                        "OSPF Interface Templates",
                        "/rest/routing/ospf/interface-template",
                        &[
                            ".id",
                            "area",
                            "networks",
                            "interfaces",
                            "passive",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "Area",
                            "Networks",
                            "Interfaces",
                            "Passive",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "OSPF Neighbor",
                    WinKind::generic_read_only(
                        "OSPF Neighbors",
                        "/rest/routing/ospf/neighbor",
                        &[
                            "router-id",
                            "address",
                            "interface",
                            "state",
                            "priority",
                            "dead-time-ms",
                        ],
                        &[
                            "Router ID",
                            "Address",
                            "Interface",
                            "State",
                            "Priority",
                            "Dead Time (ms)",
                        ],
                    ),
                ),
                (
                    "Filters",
                    WinKind::generic(
                        "Routing Filters",
                        "/rest/generic/routing/filter/rule",
                        &[".id", "chain", "rule", "comment"],
                        &["ID", "Chain", "Rule", "Comment"],
                    ),
                ),
                (
                    "Tables",
                    WinKind::generic(
                        "Routing Tables",
                        "/rest/generic/routing/table",
                        &[".id", "name", "fib", "disabled"],
                        &["ID", "Name", "FIB", "Disabled"],
                    ),
                ),
                (
                    "Rules",
                    WinKind::generic(
                        "Routing Rules",
                        "/rest/routing/rule",
                        &[
                            ".id",
                            "src-address",
                            "dst-address",
                            "interface",
                            "action",
                            "table",
                            "disabled",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Src. Address",
                            "Dst. Address",
                            "Interface",
                            "Action",
                            "Table",
                            "Disabled",
                            "Comment",
                        ],
                    ),
                ),
            ],
            Self::System => vec![
                ("Backup", WinKind::Backup),
                (
                    "Identity",
                    WinKind::generic_read_only(
                        "Identity",
                        "/rest/system/identity",
                        &["name"],
                        &["Name"],
                    ),
                ),
                (
                    "Clock",
                    WinKind::generic_read_only(
                        "Clock",
                        "/rest/system/clock",
                        &[
                            "time",
                            "date",
                            "time-zone-autodetect",
                            "time-zone-name",
                            "gmt-offset",
                            "dst-active",
                        ],
                        &[
                            "Time",
                            "Date",
                            "TZ Autodetect",
                            "Time Zone",
                            "GMT Offset",
                            "DST Active",
                        ],
                    ),
                ),
                (
                    "NTP Client",
                    WinKind::generic_read_only(
                        "NTP Client",
                        "/rest/system/ntp/client",
                        &[
                            "enabled",
                            "mode",
                            "servers",
                            "status",
                            "synced-server",
                            "system-offset",
                        ],
                        &[
                            "Enabled",
                            "Mode",
                            "Servers",
                            "Status",
                            "Synced Server",
                            "System Offset",
                        ],
                    ),
                ),
                (
                    "NTP Server",
                    WinKind::generic_read_only(
                        "NTP Server",
                        "/rest/system/ntp/server",
                        &["enabled", "broadcast", "multicast", "manycast", "vrf"],
                        &["Enabled", "Broadcast", "Multicast", "Manycast", "VRF"],
                    ),
                ),
                (
                    "Certificate",
                    WinKind::generic(
                        "Certificate",
                        "/rest/certificate",
                        &[
                            ".id",
                            "name",
                            "common-name",
                            "key-size",
                            "days-valid",
                            "ca",
                            "signed",
                            "trusted",
                            "fingerprint",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Common Name",
                            "Key Size",
                            "Days Valid",
                            "CA",
                            "Signed",
                            "Trusted",
                            "Fingerprint",
                        ],
                    ),
                ),
                ("License (MIT)", WinKind::SystemLicense),
                (
                    "Logging",
                    WinKind::generic(
                        "Logging Rules",
                        "/rest/system/logging",
                        &[".id", "topics", "action", "prefix", "disabled"],
                        &["ID", "Topics", "Action", "Prefix", "Disabled"],
                    ),
                ),
                (
                    "Logging Action",
                    WinKind::generic(
                        "Logging Actions",
                        "/rest/system/logging/action",
                        &[
                            ".id",
                            "name",
                            "target",
                            "memory-lines",
                            "remote",
                            "remote-port",
                            "comment",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Target",
                            "Memory Lines",
                            "Remote",
                            "Remote Port",
                            "Comment",
                        ],
                    ),
                ),
                (
                    "Packages",
                    WinKind::generic(
                        "Package List",
                        "/rest/system/package",
                        &[".id", "name", "version", "disabled"],
                        &["ID", "Name", "Version", "Disabled"],
                    ),
                ),
                ("Resources", WinKind::Dashboard),
                ("Scheduler", WinKind::scheduler()),
                ("Scripts", WinKind::scripts()),
                ("Security CVE/KEV", WinKind::Security),
                ("Users", WinKind::SystemUsers),
                (
                    "User Groups",
                    WinKind::generic(
                        "User Groups",
                        "/rest/user/group",
                        &[".id", "name", "policy", "comment"],
                        &["ID", "Name", "Policy", "Comment"],
                    ),
                ),
            ],
            Self::Tools => vec![
                ("Ping", WinKind::Ping),
                ("Traceroute", WinKind::Traceroute),
                ("Torch", WinKind::Torch),
                (
                    "Netwatch",
                    WinKind::generic(
                        "Netwatch",
                        "/rest/tool/netwatch",
                        &[".id", "host", "type", "status", "comment"],
                        &["ID", "Host", "Type", "Status", "Comment"],
                    ),
                ),
                (
                    "Traffic Monitor",
                    WinKind::generic(
                        "Traffic Monitor",
                        "/rest/tool/traffic-monitor",
                        &[
                            ".id",
                            "name",
                            "interface",
                            "traffic",
                            "threshold",
                            "trigger",
                            "on-event",
                            "disabled",
                        ],
                        &[
                            "ID",
                            "Name",
                            "Interface",
                            "Traffic",
                            "Threshold",
                            "Trigger",
                            "On Event",
                            "Disabled",
                        ],
                    ),
                ),
                (
                    "RoMON",
                    WinKind::generic_read_only(
                        "RoMON Neighbors",
                        "/rest/tool/romon/discover",
                        &["id", "cost", "hops", "path"],
                        &["RoMON ID", "Cost", "Hops", "Path"],
                    ),
                ),
                (
                    "ASN Address List",
                    WinKind::generic(
                        "ASN Address List Jobs",
                        "/rest/tool/asn-address-list",
                        &[
                            ".id",
                            "list",
                            "asn",
                            "source",
                            "family",
                            "update-interval",
                            "disabled",
                            "comment",
                            "owner",
                            "last-status",
                            "last-source",
                            "last-fetch-time",
                            "prefix-count",
                            "last-error",
                            "next-update",
                            "failures",
                        ],
                        &[
                            "ID",
                            "List",
                            "ASN",
                            "Source",
                            "Family",
                            "Update Interval",
                            "Disabled",
                            "Comment",
                            "Owner",
                            "Last Status",
                            "Last Source",
                            "Last Fetch",
                            "Prefixes",
                            "Last Error",
                            "Next Update",
                            "Failures",
                        ],
                    ),
                ),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CveFilter {
    All,
    KevOnly,
    Critical,
    High,
    Other,
}

#[derive(Debug, Clone)]
pub enum CrudModal {
    IpAddress {
        address: String,
        interface: String,
        comment: String,
    },
    Route {
        dst: String,
        gateway: String,
        distance: String,
        comment: String,
    },
    FirewallRule {
        chain: String,
        action: String,
        protocol: String,
        dst_port: String,
        comment: String,
    },
    User {
        name: String,
        group: String,
        password: String,
    },
    /// Singleton edit: POST /rest/system/identity (set, no .id).
    Identity { name: String },
    /// Singleton edit: POST /rest/ip/dns (set, no .id).
    DnsSettings {
        servers: String,
        allow_remote_requests: bool,
    },
    Script {
        name: String,
        source: String,
        comment: String,
    },
    Scheduler {
        name: String,
        interval: String,
        on_event: String,
        start_time: String,
        comment: String,
    },
}

impl CrudModal {
    pub fn title(&self) -> &'static str {
        match self {
            Self::IpAddress { .. } => "New Address",
            Self::Route { .. } => "New Route",
            Self::FirewallRule { .. } => "New Firewall Filter Rule",
            Self::User { .. } => "New User",
            Self::Identity { .. } => "Edit Identity",
            Self::DnsSettings { .. } => "Edit DNS Settings",
            Self::Script { .. } => "New Script",
            Self::Scheduler { .. } => "New Scheduler",
        }
    }
}

/// A generic-table row waiting for disable confirmation.
#[derive(Debug, Clone)]
pub struct PendingDisableItem {
    pub title: String,
    pub endpoint: String,
    pub id: String,
    pub refresh: WinKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupOp {
    Save,
    Verify,
    Load,
}

impl BackupOp {
    pub fn verb(self) -> &'static str {
        match self {
            Self::Save => "save",
            Self::Verify => "verify",
            Self::Load => "load",
        }
    }
}

/// One backup request from the Backup window. Deliberately not `Debug`:
/// it carries the backup password, which must never end up in a log line
/// or on screen. Only the file name is ever shown back to the user.
pub struct BackupRequest {
    pub op: BackupOp,
    pub name: String,
    pub password: String,
}

/// State of the Backup window. The password lives here only until the
/// request is dispatched, then the app clears it; it is never stored.
#[derive(Default)]
pub struct BackupState {
    pub name: String,
    pub password: String,
    pub selected: String,
    pub confirm_text: String,
    pub confirming_load: bool,
    pub output: String,
}

/// Normalize a user-typed backup name to the file name the router will
/// use, or `None` when the name is not acceptable. The server appends
/// `.backup` itself and joins the name onto its files directory without
/// sanitizing it, so Desk only accepts a flat file name: ASCII letters,
/// digits, `.`, `-` and `_`, no leading dot or dash, no `..`, at most
/// 64 characters before the extension.
pub fn backup_file_name(input: &str) -> Option<String> {
    let base = input.trim().strip_suffix(".backup").unwrap_or(input.trim());
    if base.is_empty()
        || base.len() > 64
        || base.starts_with(['.', '-'])
        || base.ends_with('.')
        || base.contains("..")
        || !base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    Some(format!("{base}.backup"))
}

/// Build the `/system backup …` command for `POST /rest/exec`, the only
/// route that reaches the save/verify/load verbs. Returns `None` for an
/// invalid file name or a password containing control characters. The
/// password is quoted with `\` and `"` escaped, which the server
/// tokenizer reads back exactly; an empty password is omitted so the
/// server uses its device key. The returned command contains the
/// password: callers must send it, never display or log it.
pub fn backup_command(op: BackupOp, name: &str, password: &str) -> Option<String> {
    let file = backup_file_name(name)?;
    if password.len() > 256 || password.chars().any(char::is_control) {
        return None;
    }
    let mut cmd = format!("/system backup {} name={file}", op.verb());
    if !password.is_empty() {
        let escaped = password.replace('\\', "\\\\").replace('"', "\\\"");
        cmd.push_str(&format!(" password=\"{escaped}\""));
    }
    Some(cmd)
}

/// The `.backup` entries from a `/rest/file` listing, as (name, size).
/// Names the strict validator would reject are left out, so Verify and
/// Load can only ever target a flat backup file name.
pub fn backup_files(rows: &[Value]) -> Vec<(String, String)> {
    rows.iter()
        .filter_map(|row| {
            let name = json_str(row, "name");
            if json_str(row, "type") != "backup" && !name.ends_with(".backup") {
                return None;
            }
            let file = backup_file_name(&name)?;
            (file == name).then(|| (name, json_str(row, "size")))
        })
        .collect()
}

/// Load is armed only when the user typed the selected file name back
/// exactly; anything else (including an empty selection) stays disarmed.
pub fn load_confirmed(selected: &str, typed: &str) -> bool {
    !selected.is_empty() && typed.trim() == selected
}

pub enum WinAction {
    Refresh(WinKind),
    OpenSfp(String),
    /// Ask for confirmation before disabling an interface (anti-lockout).
    RequestDisableInterface(String),
    CancelDisableInterface,
    SetInterfaceDisabled {
        name: String,
        disabled: bool,
    },
    OpenModal(CrudModal),
    /// Ask for confirmation before disabling the selected generic row.
    RequestDisableItem(PendingDisableItem),
    CancelDisableItem,
    SetItemDisabled {
        endpoint: String,
        id: String,
        disabled: bool,
        refresh: WinKind,
    },
    DeleteItem {
        endpoint: String,
        ok_msg: String,
        refresh: WinKind,
    },
    SubmitModal(CrudModal),
    CloseModal,
    RunTerminal(String),
    RunPing {
        target: String,
        count: u32,
        size: u32,
        interface: String,
    },
    RunTraceroute {
        target: String,
        max_hops: u32,
        interface: String,
    },
    RunTorch {
        command: String,
        interface: String,
        duration: u32,
    },
    RunBackup(BackupRequest),
    RunCveScan,
}

#[derive(Default)]
pub struct RouterData {
    pub overview: Option<Value>,
    pub license: Option<Value>,
    pub ip_addresses: Vec<Value>,
    pub routes: Vec<Value>,
    pub firewall_rules: Vec<Value>,
    pub users: Vec<Value>,
    pub logs: Vec<Value>,
    pub security: Option<Value>,
    pub generic_tables: BTreeMap<String, Vec<Value>>,
    pub backup_files: Vec<Value>,
    pub sfp_map: BTreeMap<String, (BTreeMap<String, String>, String)>,
}

impl RouterData {
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

pub struct UiScratch<'a> {
    pub telemetry: &'a TelemetryHistory,
    pub chart_iface: &'a mut String,
    pub table_filters: &'a mut BTreeMap<String, String>,
    pub selected_ids: &'a mut BTreeMap<String, String>,
    pub term_input: &'a mut String,
    pub term_history: &'a [(String, String, bool)],
    pub ping_target: &'a mut String,
    pub ping_count: &'a mut u32,
    pub ping_size: &'a mut u32,
    pub ping_interface: &'a mut String,
    pub ping_output: &'a str,
    pub traceroute_target: &'a mut String,
    pub traceroute_max_hops: &'a mut u32,
    pub traceroute_interface: &'a mut String,
    pub traceroute_output: &'a str,
    pub torch_interface: &'a mut String,
    pub torch_duration: &'a mut u32,
    pub torch_protocol: &'a mut String,
    pub torch_port: &'a mut String,
    pub torch_src: &'a mut String,
    pub torch_dst: &'a mut String,
    pub torch_rows: &'a [Value],
    pub torch_status: &'a str,
    pub backup: &'a mut BackupState,
    pub cve_filter: &'a mut CveFilter,
    pub cve_layer: &'a mut String,
    pub busy: bool,
}

pub fn json_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

pub fn metric_card(ui: &mut Ui, label: &str, value: &str, value_color: Color32) {
    egui::Frame::new()
        .fill(theme::BG)
        .stroke(Stroke::new(1.0_f32, theme::BORDER))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(9.0)
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(theme::MUTED).size(11.0));
            ui.label(RichText::new(value).color(value_color).strong().size(15.5));
        });
}

#[allow(clippy::too_many_arguments)]
fn winbox_toolbar(
    ui: &mut Ui,
    kind: &WinKind,
    add_modal: Option<CrudModal>,
    delete_base: Option<&str>,
    selected_id: Option<&str>,
    toggle_base: Option<&str>,
    selected_disabled: Option<bool>,
    filter_val: Option<&mut String>,
    out: &mut Vec<WinAction>,
) {
    ui.horizontal(|ui| {
        if let Some(m) = add_modal {
            let label = match m {
                CrudModal::Identity { .. } | CrudModal::DnsSettings { .. } => "✎ Edit",
                _ => "+ New",
            };
            if ui
                .button(RichText::new(label).color(theme::ORANGE).strong())
                .clicked()
            {
                out.push(WinAction::OpenModal(m));
            }
        }
        if let Some(base) = delete_base {
            let can_del = selected_id.is_some_and(|s| !s.is_empty());
            if ui
                .add_enabled(can_del, egui::Button::new("× Remove"))
                .clicked()
                && let Some(id) = selected_id
            {
                out.push(WinAction::DeleteItem {
                    endpoint: format!("{base}/{id}"),
                    ok_msg: format!("Removed {id}."),
                    refresh: kind.clone(),
                });
            }
        }
        if let Some(base) = toggle_base {
            let has_sel = selected_id.is_some_and(|s| !s.is_empty());
            if ui
                .add_enabled(
                    has_sel && selected_disabled != Some(false),
                    egui::Button::new("Enable"),
                )
                .on_hover_text("Enable the selected item")
                .clicked()
                && let Some(id) = selected_id
            {
                out.push(WinAction::SetItemDisabled {
                    endpoint: base.to_string(),
                    id: id.to_string(),
                    disabled: false,
                    refresh: kind.clone(),
                });
            }
            if ui
                .add_enabled(
                    has_sel && selected_disabled != Some(true),
                    egui::Button::new("Disable"),
                )
                .on_hover_text("Disable the selected item (asks for confirmation)")
                .clicked()
                && let Some(id) = selected_id
            {
                out.push(WinAction::RequestDisableItem(PendingDisableItem {
                    title: kind.title(),
                    endpoint: base.to_string(),
                    id: id.to_string(),
                    refresh: kind.clone(),
                }));
            }
        }
        if ui.button("↻").on_hover_text("Refresh").clicked() {
            out.push(WinAction::Refresh(kind.clone()));
        }
        if let Some(f) = filter_val {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(f)
                        .hint_text("Filter...")
                        .desired_width(140.0),
                );
            });
        }
    });
    ui.separator();
}

pub fn render_window_body(
    ui: &mut Ui,
    kind: &WinKind,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    match kind {
        WinKind::Dashboard => render_dashboard(ui, data, scratch),
        WinKind::Interfaces => render_interfaces(ui, data, scratch, out),
        WinKind::Sfp(iface) => render_sfp(ui, iface, data, out),
        WinKind::IpAddresses => render_simple_table(
            ui,
            kind,
            &data.ip_addresses,
            &[".id", "address", "network", "interface", "comment"],
            &["ID", "Address", "Network", "Interface", "Comment"],
            Some(CrudModal::IpAddress {
                address: String::new(),
                interface: "ether1".into(),
                comment: String::new(),
            }),
            Some("/rest/ip/address"),
            scratch,
            out,
        ),
        WinKind::IpRoutes => render_simple_table(
            ui,
            kind,
            &data.routes,
            &[".id", "dst-address", "gateway", "distance", "comment"],
            &["ID", "Dst. Address", "Gateway", "Dist", "Comment"],
            Some(CrudModal::Route {
                dst: "0.0.0.0/0".into(),
                gateway: String::new(),
                distance: "1".into(),
                comment: String::new(),
            }),
            Some("/rest/ip/route"),
            scratch,
            out,
        ),
        WinKind::FirewallFilter => render_simple_table(
            ui,
            kind,
            &data.firewall_rules,
            &[".id", "chain", "action", "protocol", "dst-port", "comment"],
            &["ID", "Chain", "Action", "Proto", "Dst Port", "Comment"],
            Some(CrudModal::FirewallRule {
                chain: "input".into(),
                action: "accept".into(),
                protocol: "tcp".into(),
                dst_port: String::new(),
                comment: String::new(),
            }),
            Some("/rest/ip/firewall/filter"),
            scratch,
            out,
        ),
        WinKind::SystemUsers => render_simple_table(
            ui,
            kind,
            &data.users,
            &[".id", "name", "group", "disabled"],
            &["ID", "Name", "Group", "Disabled"],
            Some(CrudModal::User {
                name: String::new(),
                group: "read".into(),
                password: String::new(),
            }),
            Some("/rest/user"),
            scratch,
            out,
        ),
        WinKind::SystemLicense => render_license(ui, data, out),
        WinKind::Log => render_log(ui, data, scratch, out),
        WinKind::Terminal => render_terminal(ui, scratch, out),
        WinKind::Ping => render_ping(ui, data, scratch, out),
        WinKind::Traceroute => render_traceroute(ui, data, scratch, out),
        WinKind::Torch => render_torch(ui, data, scratch, out),
        WinKind::Backup => render_backup(ui, data, scratch, out),
        WinKind::Security => render_security(ui, data, scratch, out),
        WinKind::Generic {
            endpoint,
            keys,
            headers,
            ..
        } => {
            let rows = data
                .generic_tables
                .get(endpoint)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let add_modal = match endpoint.as_str() {
                "/rest/system/script" => Some(CrudModal::Script {
                    name: String::new(),
                    source: String::new(),
                    comment: String::new(),
                }),
                "/rest/system/scheduler" => Some(CrudModal::Scheduler {
                    name: String::new(),
                    interval: "1d".into(),
                    on_event: String::new(),
                    start_time: "startup".into(),
                    comment: String::new(),
                }),
                _ => None,
            };
            render_simple_table(
                ui,
                kind,
                rows,
                keys,
                headers,
                add_modal.or_else(|| singleton_edit_modal(kind, rows)),
                (!kind.is_read_only()).then_some(endpoint.as_str()),
                scratch,
                out,
            );
            if endpoint == "/rest/system/script" {
                render_script_source_preview(ui, kind, rows, scratch);
            }
        }
    }
}

/// Read-only view of the selected script's source. There is deliberately
/// no Run button: script execution is not reachable through the REST API
/// (see the pull request description).
fn render_script_source_preview(
    ui: &mut Ui,
    kind: &WinKind,
    rows: &[Value],
    scratch: &UiScratch<'_>,
) {
    let selected = scratch.selected_ids.get(&kind.id_str());
    let row = selected.and_then(|id| rows.iter().find(|r| json_str(r, ".id") == *id));
    ui.separator();
    match row {
        Some(r) => {
            ui.label(
                RichText::new(format!("Source — {}", json_str(r, "name")))
                    .color(theme::MUTED)
                    .size(11.0),
            );
            let mut source = json_str(r, "source");
            ui.add(
                egui::TextEdit::multiline(&mut source)
                    .code_editor()
                    .desired_rows(6)
                    .desired_width(f32::INFINITY)
                    .interactive(false),
            );
        }
        None => {
            ui.colored_label(theme::MUTED, "Select a script to view its source.");
        }
    }
}

/// Edit dialog for the singleton menus that support it, prefilled from
/// the loaded singleton row. Other read-only tables get no Edit button,
/// and neither does a singleton whose row has not loaded yet.
fn singleton_edit_modal(kind: &WinKind, rows: &[Value]) -> Option<CrudModal> {
    if !kind.is_read_only() {
        return None;
    }
    let WinKind::Generic { endpoint, .. } = kind else {
        return None;
    };
    let row = rows.first()?;
    match endpoint.as_str() {
        "/rest/system/identity" => Some(CrudModal::Identity {
            name: json_str(row, "name"),
        }),
        "/rest/ip/dns" => Some(CrudModal::DnsSettings {
            servers: json_str(row, "servers"),
            allow_remote_requests: json_str(row, "allow-remote-requests") == "yes",
        }),
        _ => None,
    }
}

fn render_dashboard(ui: &mut Ui, data: &RouterData, scratch: &mut UiScratch<'_>) {
    let Some(ov) = &data.overview else {
        ui.colored_label(theme::MUTED, "Memuat data...");
        return;
    };
    let res = ov.get("resources");
    let uptime = res
        .and_then(|r| r.get("uptime_secs"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_kib = res
        .and_then(|r| r.get("total_memory_kib"))
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let free_kib = res
        .and_then(|r| r.get("free_memory_kib"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let used_kib = total_kib.saturating_sub(free_kib);
    let used_ratio = used_kib as f32 / total_kib.max(1) as f32;
    let cpu_count = res
        .and_then(|r| r.get("cpu_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let kernel = res
        .and_then(|r| r.get("kernel"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let arch = res
        .and_then(|r| r.get("architecture"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let iface_names: Vec<String> = ov
        .get("interfaces")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.get("name").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    ui.columns(4, |cols| {
        metric_card(
            &mut cols[0],
            "Uptime",
            &format_uptime(uptime as u32),
            theme::CREAM,
        );
        metric_card(
            &mut cols[1],
            "CPU / Arch",
            &format!("{cpu_count}c ({arch})"),
            theme::CREAM,
        );
        metric_card(
            &mut cols[2],
            "RAM Used",
            &format!("{:.1}%", used_ratio * 100.0),
            if used_ratio > 0.85 {
                theme::ERR_RED
            } else {
                theme::ORANGE
            },
        );
        metric_card(
            &mut cols[3],
            "Interfaces",
            &format!("{}", iface_names.len()),
            theme::CREAM,
        );
    });
    ui.add_space(5.0);
    ui.add(
        egui::ProgressBar::new(used_ratio)
            .text(format!(
                "{:.1} / {:.1} MiB · Free {:.1} MiB · Linux {kernel}",
                used_kib as f64 / 1024.0,
                total_kib as f64 / 1024.0,
                free_kib as f64 / 1024.0
            ))
            .fill(if used_ratio > 0.85 {
                theme::ERR_RED
            } else {
                theme::ORANGE
            }),
    );
    ui.add_space(5.0);
    let mem_pts: PlotPoints = scratch
        .telemetry
        .mem_pct
        .iter()
        .map(|&(t, y)| [t, y])
        .collect();
    Plot::new("wb_mem_plot")
        .height(125.0)
        .include_y(0.0)
        .include_y(100.0)
        .allow_drag(false)
        .allow_zoom(false)
        .show(ui, |plot_ui| {
            plot_ui.line(
                Line::new(mem_pts)
                    .name("RAM %")
                    .color(theme::ORANGE)
                    .width(2.0_f32)
                    .fill(0.0_f32),
            );
        });
    ui.add_space(5.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Traffic").color(theme::ORANGE).strong());
        egui::ComboBox::from_id_salt("wb_chart_iface")
            .selected_text(if scratch.chart_iface.is_empty() {
                "-"
            } else {
                scratch.chart_iface.as_str()
            })
            .show_ui(ui, |ui| {
                for name in &iface_names {
                    ui.selectable_value(scratch.chart_iface, name.clone(), name);
                }
            });
        let (rx_bps, tx_bps) = scratch.telemetry.latest_iface_bps(scratch.chart_iface);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(format!("TX {}", format_bps(tx_bps)))
                    .color(theme::ORANGE)
                    .monospace()
                    .size(11.5),
            );
            ui.label(
                RichText::new(format!("RX {}", format_bps(rx_bps)))
                    .color(theme::RX_CYAN)
                    .monospace()
                    .size(11.5),
            );
        });
    });
    let (rx_pts, tx_pts): (Vec<[f64; 2]>, Vec<[f64; 2]>) = scratch
        .telemetry
        .interfaces
        .get(scratch.chart_iface.as_str())
        .map(|s| {
            (
                s.points
                    .iter()
                    .map(|&(t, rx, _)| [t, rx / 1_000_000.0])
                    .collect(),
                s.points
                    .iter()
                    .map(|&(t, _, tx)| [t, tx / 1_000_000.0])
                    .collect(),
            )
        })
        .unwrap_or_default();
    Plot::new("wb_traffic_plot")
        .height(140.0)
        .include_y(0.0)
        .legend(Legend::default())
        .allow_drag(false)
        .allow_zoom(false)
        .show(ui, |plot_ui| {
            plot_ui.line(
                Line::new(PlotPoints::from(rx_pts))
                    .name("RX (Mbps)")
                    .color(theme::RX_CYAN)
                    .width(2.0_f32),
            );
            plot_ui.line(
                Line::new(PlotPoints::from(tx_pts))
                    .name("TX (Mbps)")
                    .color(theme::ORANGE)
                    .width(2.0_f32),
            );
        });
}

fn render_interfaces(
    ui: &mut Ui,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    let fkey = WinKind::Interfaces.id_str();
    let filter_entry = scratch.table_filters.entry(fkey).or_default();
    winbox_toolbar(
        ui,
        &WinKind::Interfaces,
        None,
        None,
        None,
        None,
        None,
        Some(filter_entry),
        out,
    );
    let q = filter_entry.to_ascii_lowercase();

    let ifaces = data
        .overview
        .as_ref()
        .and_then(|v| v.get("interfaces"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::auto().at_least(95.0))
        .column(Column::auto().at_least(65.0))
        .column(Column::auto().at_least(50.0))
        .column(Column::auto().at_least(115.0))
        .column(Column::auto().at_least(50.0))
        .column(Column::auto().at_least(80.0))
        .column(Column::auto().at_least(80.0))
        .column(Column::auto().at_least(95.0))
        .column(Column::auto().at_least(95.0))
        .column(Column::auto().at_least(75.0))
        .column(Column::auto().at_least(75.0))
        .column(Column::auto().at_least(80.0))
        .column(Column::auto().at_least(80.0))
        .column(Column::remainder().at_least(150.0))
        .header(22.0, |mut h| {
            for t in [
                "Name",
                "Type",
                "MTU",
                "MAC",
                "State",
                "RX",
                "TX",
                "RX Packets",
                "TX Packets",
                "RX Drop",
                "TX Drop",
                "RX Error",
                "TX Error",
                "Actions",
            ] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|mut b| {
            for i in ifaces {
                let name = json_str(&i, "name");
                if !q.is_empty() && !name.to_ascii_lowercase().contains(&q) {
                    continue;
                }
                let (rx_bps, tx_bps) = scratch.telemetry.latest_iface_bps(&name);
                let running = i.get("running").and_then(Value::as_bool).unwrap_or(false);
                let disabled = i.get("disabled").and_then(Value::as_bool).unwrap_or(false);
                let rx_b = i.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0);
                let tx_b = i.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0);
                // Packet counters are optional so older servers that do not
                // send them show "-" instead of a fabricated zero.
                let rx_p = i.get("rx_packets").and_then(Value::as_u64);
                let tx_p = i.get("tx_packets").and_then(Value::as_u64);
                b.row(21.0, |mut row| {
                    row.col(|ui| {
                        ui.label(&name).on_hover_text(format!(
                            "Total RX: {} / TX: {}",
                            format_bytes(rx_b),
                            format_bytes(tx_b)
                        ));
                    });
                    row.col(|ui| {
                        ui.label(json_str(&i, "type"));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(&i, "mtu"));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(&i, "mac"));
                    });
                    row.col(|ui| {
                        if disabled {
                            ui.colored_label(theme::MUTED, "X");
                        } else if running {
                            ui.colored_label(theme::OK_GREEN, "R");
                        } else {
                            ui.colored_label(theme::WARN_AMBER, "down");
                        }
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(format_bps(rx_bps))
                                .color(theme::RX_CYAN)
                                .monospace()
                                .size(11.5),
                        );
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(format_bps(tx_bps))
                                .color(theme::ORANGE)
                                .monospace()
                                .size(11.5),
                        );
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(rx_p.map(format_packets).unwrap_or_else(|| "-".into()))
                                .color(theme::RX_CYAN)
                                .monospace()
                                .size(11.5),
                        );
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(tx_p.map(format_packets).unwrap_or_else(|| "-".into()))
                                .color(theme::ORANGE)
                                .monospace()
                                .size(11.5),
                        );
                    });
                    // Cumulative drop/error counters from the overview
                    // payload. A missing field shows "-"; a non-zero drop
                    // is amber and a non-zero error is red so a bad cable
                    // or port stands out without reading every number.
                    for (key, warn) in [
                        ("rx_drops", theme::WARN_AMBER),
                        ("tx_drops", theme::WARN_AMBER),
                        ("rx_errors", theme::ERR_RED),
                        ("tx_errors", theme::ERR_RED),
                    ] {
                        let counter = interface_counter(&i, key);
                        row.col(|ui| {
                            let (text, color) = match counter {
                                Some(0) => ("0".to_string(), theme::MUTED),
                                Some(n) => (format_packets(n), warn),
                                None => ("-".to_string(), theme::MUTED),
                            };
                            ui.label(RichText::new(text).color(color).monospace().size(11.5));
                        });
                    }
                    row.col(|ui| {
                        ui.horizontal(|ui| {
                            if ui.small_button("DDM").clicked() {
                                out.push(WinAction::OpenSfp(name.clone()));
                            }
                            if !name.is_empty() {
                                if disabled {
                                    if ui
                                        .small_button("Enable")
                                        .on_hover_text("Enable this interface")
                                        .clicked()
                                    {
                                        out.push(WinAction::SetInterfaceDisabled {
                                            name: name.clone(),
                                            disabled: false,
                                        });
                                    }
                                } else if ui
                                    .small_button("Disable")
                                    .on_hover_text("Disable this interface (asks for confirmation)")
                                    .clicked()
                                {
                                    out.push(WinAction::RequestDisableInterface(name.clone()));
                                }
                            }
                        });
                    });
                });
            }
        });
}

fn render_sfp(ui: &mut Ui, iface: &str, data: &RouterData, out: &mut Vec<WinAction>) {
    ui.horizontal(|ui| {
        if ui.button("↻ Refresh DDM").clicked() {
            out.push(WinAction::OpenSfp(iface.to_string()));
        }
    });
    ui.separator();

    let Some((kv, raw)) = data.sfp_map.get(iface) else {
        ui.colored_label(theme::MUTED, "Memuat data SFP DDM...");
        return;
    };

    if kv.contains_key("sfp-temperature")
        || kv.contains_key("sfp-rx-power")
        || kv.contains_key("sfp-tx-power")
    {
        let temp = kv.get("sfp-temperature").map(String::as_str).unwrap_or("-");
        let volt = kv
            .get("sfp-supply-voltage")
            .map(String::as_str)
            .unwrap_or("-");
        let bias = kv
            .get("sfp-tx-bias-current")
            .map(String::as_str)
            .unwrap_or("-");
        let txp = kv.get("sfp-tx-power").map(String::as_str).unwrap_or("-");
        let rxp = kv.get("sfp-rx-power").map(String::as_str).unwrap_or("-");

        let temp_col = match parse_numeric_prefix(temp) {
            Some(t) if t >= 70.0 => theme::ERR_RED,
            Some(t) if t >= 55.0 => theme::WARN_AMBER,
            Some(_) => theme::OK_GREEN,
            None => theme::CREAM,
        };
        let rx_col = match parse_numeric_prefix(rxp) {
            Some(p) if p <= -20.0 => theme::ERR_RED,
            Some(p) if p <= -14.0 => theme::WARN_AMBER,
            Some(_) => theme::OK_GREEN,
            None => theme::CREAM,
        };
        ui.columns(5, |cols| {
            metric_card(&mut cols[0], "Temp", temp, temp_col);
            metric_card(&mut cols[1], "Volt", volt, theme::CREAM);
            metric_card(&mut cols[2], "Bias", bias, theme::CREAM);
            metric_card(&mut cols[3], "TX", txp, theme::ORANGE);
            metric_card(&mut cols[4], "RX", rxp, rx_col);
        });
        ui.add_space(6.0);
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        if kv.is_empty() {
            ui.monospace(raw);
        } else {
            egui::Grid::new(format!("sfp_kv_{iface}"))
                .num_columns(2)
                .striped(true)
                .spacing([14.0, 3.0])
                .show(ui, |ui| {
                    for (k, v) in kv {
                        ui.label(RichText::new(k).color(theme::MUTED).monospace());
                        ui.monospace(v);
                        ui.end_row();
                    }
                });
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_simple_table(
    ui: &mut Ui,
    kind: &WinKind,
    rows: &[Value],
    keys: &[&str],
    headers: &[&str],
    add_modal: Option<CrudModal>,
    delete_base: Option<&str>,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    let fkey = kind.id_str();
    let sel_id = scratch.selected_ids.get(&fkey).cloned();
    let toggle_base = match kind {
        WinKind::Generic { endpoint, .. } if kind.supports_toggle() => Some(endpoint.as_str()),
        _ => None,
    };
    let selected_disabled = sel_id.as_deref().and_then(|sel| {
        rows.iter()
            .find(|r| json_str(r, ".id") == sel)
            .and_then(row_disabled)
    });
    let filter_entry = scratch.table_filters.entry(fkey.clone()).or_default();
    winbox_toolbar(
        ui,
        kind,
        add_modal,
        delete_base,
        sel_id.as_deref(),
        toggle_base,
        selected_disabled,
        Some(filter_entry),
        out,
    );
    let q = filter_entry.to_ascii_lowercase();

    let mut tb = TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click());
    for (idx, _) in headers.iter().enumerate() {
        if idx + 1 == headers.len() {
            tb = tb.column(Column::remainder().at_least(80.0));
        } else {
            tb = tb.column(Column::auto().at_least(68.0));
        }
    }

    let mut new_sel = sel_id;
    tb.header(22.0, |mut h| {
        for title in headers {
            h.col(|ui| {
                ui.strong(*title);
            });
        }
    })
    .body(|mut b| {
        for r in rows {
            if !q.is_empty()
                && !keys
                    .iter()
                    .any(|k| json_str(r, k).to_ascii_lowercase().contains(&q))
            {
                continue;
            }
            let id = json_str(r, ".id");
            let is_selected = !id.is_empty() && new_sel.as_deref() == Some(id.as_str());
            b.row(21.0, |mut row| {
                row.set_selected(is_selected);
                for (i, k) in keys.iter().enumerate() {
                    row.col(|ui| {
                        let val = json_str(r, k);
                        if i == 0 || *k == "address" || *k == "mac-address" || *k == "dst-address" {
                            ui.monospace(val);
                        } else {
                            ui.label(val);
                        }
                    });
                }
                if row.response().clicked() && !id.is_empty() {
                    new_sel = Some(id);
                }
            });
        }
    });

    if let Some(id) = new_sel {
        scratch.selected_ids.insert(fkey, id);
    }
}

fn render_log(
    ui: &mut Ui,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    let fkey = WinKind::Log.id_str();
    let filter_entry = scratch.table_filters.entry(fkey).or_default();
    winbox_toolbar(
        ui,
        &WinKind::Log,
        None,
        None,
        None,
        None,
        None,
        Some(filter_entry),
        out,
    );
    let q = filter_entry.to_ascii_lowercase();

    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::auto().at_least(85.0))
        .column(Column::auto().at_least(115.0))
        .column(Column::remainder())
        .header(22.0, |mut h| {
            for t in ["Time", "Topics", "Message"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|mut b| {
            for l in &data.logs {
                let t = json_str(l, "topics");
                let m = json_str(l, "message");
                if !q.is_empty()
                    && !t.to_ascii_lowercase().contains(&q)
                    && !m.to_ascii_lowercase().contains(&q)
                {
                    continue;
                }
                b.row(20.0, |mut row| {
                    row.col(|ui| {
                        ui.monospace(json_str(l, "time"));
                    });
                    row.col(|ui| {
                        ui.monospace(t);
                    });
                    row.col(|ui| {
                        ui.label(m);
                    });
                });
            }
        });
}

fn render_terminal(ui: &mut Ui, scratch: &mut UiScratch<'_>, out: &mut Vec<WinAction>) {
    egui::ScrollArea::vertical()
        .max_height((ui.available_height() - 36.0).max(120.0))
        .stick_to_bottom(true)
        .show(ui, |ui| {
            if scratch.term_history.is_empty() {
                ui.label(
                    RichText::new(
                        "OpenROS-Rust Terminal — ketik perintah lalu Enter\n\
                         Contoh: /system resource print, /interface print, /system license print",
                    )
                    .color(theme::RX_CYAN)
                    .monospace(),
                );
            }
            for (cmd, text, is_err) in scratch.term_history {
                ui.label(
                    RichText::new(format!("> {cmd}"))
                        .color(theme::ORANGE)
                        .monospace(),
                );
                ui.label(
                    RichText::new(text)
                        .color(if *is_err {
                            theme::ERR_RED
                        } else {
                            theme::CREAM
                        })
                        .monospace(),
                );
            }
        });
    ui.separator();
    ui.horizontal(|ui| {
        let resp = ui.add(
            egui::TextEdit::singleline(scratch.term_input)
                .hint_text("Perintah RouterOS...")
                .font(egui::TextStyle::Monospace)
                .desired_width((ui.available_width() - 56.0).max(120.0)),
        );
        let run = ui.button("Run").clicked();
        if (run || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))))
            && !scratch.term_input.trim().is_empty()
        {
            out.push(WinAction::RunTerminal(
                scratch.term_input.trim().to_string(),
            ));
            scratch.term_input.clear();
            resp.request_focus();
        }
    });
}

/// A ping/traceroute target is interpolated into an exec command string,
/// so only accept a plain IP address or host name: no whitespace, `=`,
/// quotes, or other shell/RouterOS metacharacters, and never a leading
/// `-` (which the ping/traceroute binary would read as an option).
pub fn valid_tool_target(target: &str) -> bool {
    let target = target.trim();
    !target.is_empty()
        && target.len() <= 253
        && target
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// Interface names come from the overview dropdown, never free text, but
/// validate again before interpolation for the same reason as the target.
fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/'))
}

/// Build the exec command for ping. The engine clamps count to 1..=20
/// and size to 16..=1472; clamp here too so the UI and server agree.
/// Returns `None` for an invalid target or interface name.
pub fn ping_command(target: &str, count: u32, size: u32, interface: &str) -> Option<String> {
    if !valid_tool_target(target) {
        return None;
    }
    let mut cmd = format!(
        "/tool ping count={} size={}",
        count.clamp(1, 20),
        size.clamp(16, 1472)
    );
    let interface = interface.trim();
    if !interface.is_empty() {
        if !valid_interface_name(interface) {
            return None;
        }
        cmd.push_str(&format!(" interface={interface}"));
    }
    cmd.push_str(&format!(" address={}", target.trim()));
    Some(cmd)
}

/// Build the exec command for traceroute. The engine clamps max-hops to
/// 1..=30. Returns `None` for an invalid target or interface name.
pub fn traceroute_command(target: &str, max_hops: u32, interface: &str) -> Option<String> {
    if !valid_tool_target(target) {
        return None;
    }
    let mut cmd = format!("/tool traceroute max-hops={}", max_hops.clamp(1, 30));
    let interface = interface.trim();
    if !interface.is_empty() {
        if !valid_interface_name(interface) {
            return None;
        }
        cmd.push_str(&format!(" interface={interface}"));
    }
    cmd.push_str(&format!(" address={}", target.trim()));
    Some(cmd)
}

fn interface_names(data: &RouterData) -> Vec<String> {
    data.overview
        .as_ref()
        .and_then(|v| v.get("interfaces"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.get("name").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn interface_picker(ui: &mut Ui, id: &str, data: &RouterData, selected: &mut String) {
    ui.label("Interface:");
    egui::ComboBox::from_id_salt(id)
        .selected_text(if selected.is_empty() {
            "(default)"
        } else {
            selected.as_str()
        })
        .show_ui(ui, |ui| {
            ui.selectable_value(selected, String::new(), "(default)");
            for name in interface_names(data) {
                ui.selectable_value(selected, name.clone(), name);
            }
        });
}

fn render_ping(
    ui: &mut Ui,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    ui.horizontal(|ui| {
        ui.label("Ping To:");
        ui.add(
            egui::TextEdit::singleline(scratch.ping_target)
                .hint_text("1.1.1.1")
                .desired_width(180.0),
        );
        ui.label("Count:");
        ui.add(egui::DragValue::new(scratch.ping_count).range(1..=20));
        ui.label("Size:");
        ui.add(egui::DragValue::new(scratch.ping_size).range(16..=1472));
    });
    ui.horizontal(|ui| {
        interface_picker(ui, "wb_ping_interface", data, scratch.ping_interface);
        let valid = valid_tool_target(scratch.ping_target);
        if ui
            .add_enabled(!scratch.busy && valid, egui::Button::new("Start"))
            .clicked()
        {
            out.push(WinAction::RunPing {
                target: scratch.ping_target.trim().to_string(),
                count: *scratch.ping_count,
                size: *scratch.ping_size,
                interface: scratch.ping_interface.clone(),
            });
        }
        if !scratch.ping_target.trim().is_empty() && !valid {
            ui.colored_label(theme::ERR_RED, "Target harus IP/host tanpa spasi.");
        }
    });
    ui.separator();
    egui::ScrollArea::vertical().show(ui, |ui| {
        if scratch.ping_output.is_empty() {
            ui.colored_label(theme::MUTED, "Masukkan IP/host lalu klik Start.");
        } else {
            ui.monospace(scratch.ping_output);
        }
    });
}

fn render_traceroute(
    ui: &mut Ui,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    ui.horizontal(|ui| {
        ui.label("Traceroute To:");
        ui.add(
            egui::TextEdit::singleline(scratch.traceroute_target)
                .hint_text("1.1.1.1")
                .desired_width(180.0),
        );
        ui.label("Max Hops:");
        ui.add(egui::DragValue::new(scratch.traceroute_max_hops).range(1..=30));
    });
    ui.horizontal(|ui| {
        interface_picker(
            ui,
            "wb_traceroute_interface",
            data,
            scratch.traceroute_interface,
        );
        let valid = valid_tool_target(scratch.traceroute_target);
        if ui
            .add_enabled(!scratch.busy && valid, egui::Button::new("Start"))
            .clicked()
        {
            out.push(WinAction::RunTraceroute {
                target: scratch.traceroute_target.trim().to_string(),
                max_hops: *scratch.traceroute_max_hops,
                interface: scratch.traceroute_interface.clone(),
            });
        }
        if !scratch.traceroute_target.trim().is_empty() && !valid {
            ui.colored_label(theme::ERR_RED, "Target harus IP/host tanpa spasi.");
        }
    });
    ui.separator();
    egui::ScrollArea::vertical().show(ui, |ui| {
        if scratch.traceroute_output.is_empty() {
            ui.colored_label(theme::MUTED, "Masukkan IP/host lalu klik Start.");
        } else {
            ui.monospace(scratch.traceroute_output);
        }
    });
}

/// Interface names come from the overview dropdown, never free text, but
/// they are interpolated into an exec command string, so validate again:
/// no whitespace, `=`, quotes, brackets, or other metacharacters.
/// `<pppoe-...>` style dynamic names stay allowed.
fn valid_torch_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '<')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | '<' | '>'))
}

/// Optional src/dst filter: `[!]IP[/prefix]` for IPv4 or IPv6. The engine
/// silently ignores a filter it cannot parse, so reject anything that is
/// not exactly that shape instead of sending a filter that does nothing.
/// A non-inverted `/0` matches everything and is likewise ignored by the
/// engine, so it is rejected too.
fn valid_torch_address_filter(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() {
        return true;
    }
    let (inverted, body) = match raw.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    let (ip, prefix) = match body.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (body, None),
    };
    let max_prefix = if ip.parse::<std::net::Ipv4Addr>().is_ok() {
        32
    } else if ip.parse::<std::net::Ipv6Addr>().is_ok() {
        128
    } else {
        return false;
    };
    match prefix {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>()
                    .is_ok_and(|p| p <= max_prefix && (p > 0 || inverted))
        }
    }
}

/// Optional port filter: empty, or a plain decimal port 1..=65535.
fn valid_torch_port(raw: &str) -> bool {
    let raw = raw.trim();
    raw.is_empty()
        || (raw.bytes().all(|b| b.is_ascii_digit())
            && raw.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p)))
}

const TORCH_PROTOCOLS: &[&str] = &[
    "any", "tcp", "udp", "icmp", "icmpv6", "gre", "esp", "ospf", "igmp",
];

/// Build the exec command for torch. The engine clamps duration to
/// 1..=10 seconds; clamp here too so the UI and server agree. Filters
/// left empty (or protocol "any") are omitted. Returns `None` for an
/// invalid interface, protocol, port, or address filter.
#[allow(clippy::too_many_arguments)]
pub fn torch_command(
    interface: &str,
    duration: u32,
    protocol: &str,
    port: &str,
    src: &str,
    dst: &str,
) -> Option<String> {
    let interface = interface.trim();
    if !valid_torch_interface(interface) {
        return None;
    }
    let protocol = protocol.trim().to_ascii_lowercase();
    if !TORCH_PROTOCOLS.contains(&protocol.as_str()) {
        return None;
    }
    if !valid_torch_port(port)
        || !valid_torch_address_filter(src)
        || !valid_torch_address_filter(dst)
    {
        return None;
    }
    let mut cmd = format!(
        "/tool torch interface={interface} duration={}",
        duration.clamp(1, 10)
    );
    if protocol != "any" {
        cmd.push_str(&format!(" protocol={protocol}"));
    }
    let port = port.trim();
    if !port.is_empty() {
        cmd.push_str(&format!(" port={port}"));
    }
    let src = src.trim();
    if !src.is_empty() {
        cmd.push_str(&format!(" src-address={src}"));
    }
    let dst = dst.trim();
    if !dst.is_empty() {
        cmd.push_str(&format!(" dst-address={dst}"));
    }
    Some(cmd)
}

fn render_torch(
    ui: &mut Ui,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    let iface_names: Vec<String> = data
        .overview
        .as_ref()
        .and_then(|v| v.get("interfaces"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.get("name").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if scratch.torch_interface.is_empty()
        && let Some(first) = iface_names
            .iter()
            .find(|n| n.as_str() == "ether1")
            .or_else(|| iface_names.first())
    {
        *scratch.torch_interface = first.clone();
    }

    ui.horizontal(|ui| {
        ui.label("Interface:");
        egui::ComboBox::from_id_salt("wb_torch_iface")
            .selected_text(if scratch.torch_interface.is_empty() {
                "(none)"
            } else {
                scratch.torch_interface.as_str()
            })
            .show_ui(ui, |ui| {
                for name in &iface_names {
                    ui.selectable_value(scratch.torch_interface, name.clone(), name);
                }
            });
        ui.label("Duration (s):");
        ui.add(egui::DragValue::new(scratch.torch_duration).range(1..=10));
        ui.label("Protocol:");
        egui::ComboBox::from_id_salt("wb_torch_proto")
            .selected_text(scratch.torch_protocol.as_str())
            .show_ui(ui, |ui| {
                for proto in TORCH_PROTOCOLS {
                    ui.selectable_value(scratch.torch_protocol, (*proto).to_string(), *proto);
                }
            });
        ui.label("Port:");
        ui.add(
            egui::TextEdit::singleline(scratch.torch_port)
                .hint_text("any")
                .desired_width(56.0),
        );
    });
    ui.horizontal(|ui| {
        ui.label("Src. Address:");
        ui.add(
            egui::TextEdit::singleline(scratch.torch_src)
                .hint_text("any")
                .desired_width(170.0),
        );
        ui.label("Dst. Address:");
        ui.add(
            egui::TextEdit::singleline(scratch.torch_dst)
                .hint_text("any")
                .desired_width(170.0),
        );
        let command = torch_command(
            scratch.torch_interface,
            *scratch.torch_duration,
            scratch.torch_protocol,
            scratch.torch_port,
            scratch.torch_src,
            scratch.torch_dst,
        );
        if ui
            .add_enabled(
                !scratch.busy && command.is_some(),
                egui::Button::new("Start"),
            )
            .clicked()
            && let Some(command) = command
        {
            out.push(WinAction::RunTorch {
                command,
                interface: scratch.torch_interface.clone(),
                duration: (*scratch.torch_duration).clamp(1, 10),
            });
        }
    });
    if iface_names.is_empty() {
        ui.colored_label(
            theme::MUTED,
            "Daftar interface belum termuat; tunggu overview atau klik Refresh.",
        );
    } else if !valid_torch_port(scratch.torch_port) {
        ui.colored_label(theme::WARN_AMBER, "Port harus 1-65535 atau kosong.");
    } else if !valid_torch_address_filter(scratch.torch_src)
        || !valid_torch_address_filter(scratch.torch_dst)
    {
        ui.colored_label(
            theme::WARN_AMBER,
            "Filter alamat harus IP atau IP/prefix (boleh diawali !) atau kosong.",
        );
    } else if !scratch.torch_status.is_empty() {
        ui.colored_label(theme::MUTED, scratch.torch_status);
    }
    ui.separator();

    if scratch.torch_rows.is_empty() {
        ui.colored_label(
            theme::MUTED,
            "Pilih interface lalu klik Start; sampling berjalan selama duration.",
        );
        return;
    }
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::auto().at_least(72.0))
        .column(Column::auto().at_least(56.0))
        .column(Column::auto().at_least(150.0))
        .column(Column::auto().at_least(150.0))
        .column(Column::auto().at_least(46.0))
        .column(Column::auto().at_least(46.0))
        .column(Column::auto().at_least(82.0))
        .column(Column::auto().at_least(82.0))
        .column(Column::auto().at_least(58.0))
        .column(Column::remainder().at_least(58.0))
        .header(22.0, |mut h| {
            for t in [
                "MAC Proto",
                "Proto",
                "Src. Address",
                "Dst. Address",
                "VLAN",
                "DSCP",
                "TX",
                "RX",
                "TX pps",
                "RX pps",
            ] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|mut b| {
            for r in scratch.torch_rows {
                b.row(21.0, |mut row| {
                    row.col(|ui| {
                        ui.label(json_str(r, "mac-protocol"));
                    });
                    row.col(|ui| {
                        ui.label(json_str(r, "protocol"));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(r, "src-address"));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(r, "dst-address"));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(r, "vlan"));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(r, "dscp"));
                    });
                    row.col(|ui| {
                        ui.label(format_bps(json_str(r, "tx").parse::<f64>().unwrap_or(0.0)));
                    });
                    row.col(|ui| {
                        ui.label(format_bps(json_str(r, "rx").parse::<f64>().unwrap_or(0.0)));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(r, "tx-packets"));
                    });
                    row.col(|ui| {
                        ui.monospace(json_str(r, "rx-packets"));
                    });
                });
            }
        });
}

fn render_backup(
    ui: &mut Ui,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    winbox_toolbar(
        ui,
        &WinKind::Backup,
        None,
        None,
        None,
        None,
        None,
        None,
        out,
    );
    let files = backup_files(&data.backup_files);
    let state = &mut *scratch.backup;

    ui.label(RichText::new("Save backup").strong());
    egui::Grid::new("wb_backup_grid")
        .num_columns(2)
        .spacing([10.0, 5.0])
        .show(ui, |ui| {
            ui.label("Name:");
            ui.add(
                egui::TextEdit::singleline(&mut state.name)
                    .hint_text("backup-name")
                    .desired_width(220.0),
            );
            ui.end_row();
            ui.label("Password:");
            ui.add(
                egui::TextEdit::singleline(&mut state.password)
                    .password(true)
                    .hint_text("optional")
                    .desired_width(220.0),
            );
            ui.end_row();
        });
    ui.colored_label(
        theme::MUTED,
        "Without a password the backup can only be restored on this \
         device. With a password it can be restored on another device. \
         The same password field is used for Verify and Load below.",
    );
    let save_file = backup_file_name(&state.name);
    if !state.name.trim().is_empty() && save_file.is_none() {
        ui.colored_label(
            theme::ERR_RED,
            "Use letters, digits, '.', '-' or '_' only, without a path.",
        );
    }
    if let Some(file) = &save_file
        && files.iter().any(|(name, _)| name == file)
    {
        ui.colored_label(
            theme::ORANGE,
            format!("{file} already exists and will be overwritten."),
        );
    }
    if ui
        .add_enabled(
            !scratch.busy && save_file.is_some(),
            egui::Button::new("Save"),
        )
        .clicked()
        && let Some(file) = save_file
    {
        out.push(WinAction::RunBackup(BackupRequest {
            op: BackupOp::Save,
            name: file,
            password: state.password.clone(),
        }));
    }

    ui.separator();
    ui.label(RichText::new("Backup files on the router").strong());
    if files.is_empty() {
        ui.colored_label(
            theme::MUTED,
            "No .backup files found. Save one above, then refresh.",
        );
    } else {
        egui::ScrollArea::vertical()
            .max_height(130.0)
            .show(ui, |ui| {
                for (name, size) in &files {
                    let label = if size.is_empty() {
                        name.clone()
                    } else {
                        format!("{name}  ({size} bytes)")
                    };
                    if ui
                        .selectable_label(state.selected == *name, label)
                        .clicked()
                    {
                        state.selected = name.clone();
                        state.confirming_load = false;
                        state.confirm_text.clear();
                    }
                }
            });
    }
    let selected_ok = files.iter().any(|(name, _)| name == &state.selected);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!scratch.busy && selected_ok, egui::Button::new("Verify"))
            .clicked()
        {
            out.push(WinAction::RunBackup(BackupRequest {
                op: BackupOp::Verify,
                name: state.selected.clone(),
                password: state.password.clone(),
            }));
        }
        if ui
            .add_enabled(!scratch.busy && selected_ok, egui::Button::new("Load…"))
            .clicked()
        {
            state.confirming_load = true;
            state.confirm_text.clear();
        }
    });

    if state.confirming_load && selected_ok {
        ui.separator();
        ui.colored_label(
            theme::ERR_RED,
            format!(
                "Loading {} replaces the entire current configuration \
                 and cannot be undone. Save a backup of the current \
                 configuration first if you may need it back.",
                state.selected
            ),
        );
        ui.horizontal(|ui| {
            ui.label("Type the file name to confirm:");
            ui.add(egui::TextEdit::singleline(&mut state.confirm_text).desired_width(220.0));
        });
        ui.horizontal(|ui| {
            if ui.button("Cancel").clicked() {
                state.confirming_load = false;
                state.confirm_text.clear();
            }
            let armed = load_confirmed(&state.selected, &state.confirm_text);
            if ui
                .add_enabled(
                    !scratch.busy && armed,
                    egui::Button::new(RichText::new("Load backup").color(theme::ERR_RED).strong()),
                )
                .clicked()
            {
                out.push(WinAction::RunBackup(BackupRequest {
                    op: BackupOp::Load,
                    name: state.selected.clone(),
                    password: state.password.clone(),
                }));
                state.confirming_load = false;
                state.confirm_text.clear();
            }
        });
    }

    if !state.output.is_empty() {
        ui.separator();
        egui::ScrollArea::vertical()
            .max_height(90.0)
            .show(ui, |ui| {
                ui.monospace(&state.output);
            });
    }
}

fn render_license(ui: &mut Ui, data: &RouterData, out: &mut Vec<WinAction>) {
    winbox_toolbar(
        ui,
        &WinKind::SystemLicense,
        None,
        None,
        None,
        None,
        None,
        None,
        out,
    );
    let Some(lic) = &data.license else {
        ui.colored_label(theme::MUTED, "Memuat informasi lisensi...");
        return;
    };
    egui::Grid::new("wb_lic_grid")
        .num_columns(2)
        .striped(true)
        .spacing([14.0, 5.0])
        .show(ui, |ui| {
            for (label, key) in [
                ("Product", "product"),
                ("Version", "version"),
                ("Software ID", "software-id"),
                ("License", "license"),
                ("Copyright", "copyright"),
                ("Upstream Ref", "upstream-reference"),
                ("License File", "license-file"),
                ("Notices", "third-party-notices"),
                ("Notice", "notice"),
            ] {
                ui.label(RichText::new(label).color(theme::ORANGE).strong());
                ui.monospace(json_str(lic, key));
                ui.end_row();
            }
        });
}

fn render_security(
    ui: &mut Ui,
    data: &RouterData,
    scratch: &mut UiScratch<'_>,
    out: &mut Vec<WinAction>,
) {
    ui.horizontal(|ui| {
        if ui.button("↻ Refresh").clicked() {
            out.push(WinAction::Refresh(WinKind::Security));
        }
        if ui
            .add_enabled(
                !scratch.busy,
                egui::Button::new(RichText::new("Run Live Scan").color(theme::BG).strong())
                    .fill(theme::ORANGE),
            )
            .clicked()
        {
            out.push(WinAction::RunCveScan);
        }
    });
    ui.separator();

    let Some(sec) = &data.security else {
        ui.colored_label(theme::MUTED, "Belum ada data audit. Klik 'Run Live Scan'.");
        return;
    };

    let sbom_total = sec
        .pointer("/sbom_summary/total")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let kev_count = sec
        .pointer("/summary/kev_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let crit_count = sec
        .pointer("/summary/critical_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let high_count = sec
        .pointer("/summary/high_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_findings = sec
        .pointer("/summary/total_findings")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let other_count = total_findings.saturating_sub(crit_count + high_count);

    ui.columns(4, |cols| {
        metric_card(&mut cols[0], "SBOM", &format!("{sbom_total}"), theme::CREAM);
        metric_card(
            &mut cols[1],
            "CISA KEV",
            &format!("{kev_count}"),
            if kev_count > 0 {
                theme::ERR_RED
            } else {
                theme::OK_GREEN
            },
        );
        metric_card(
            &mut cols[2],
            "Critical",
            &format!("{crit_count}"),
            if crit_count > 0 {
                theme::ERR_RED
            } else {
                theme::OK_GREEN
            },
        );
        metric_card(
            &mut cols[3],
            "High",
            &format!("{high_count}"),
            if high_count > 0 {
                theme::WARN_AMBER
            } else {
                theme::OK_GREEN
            },
        );
    });
    ui.add_space(6.0);
    let bars = vec![
        Bar::new(0.0, kev_count as f64)
            .name("KEV")
            .fill(theme::ERR_RED),
        Bar::new(1.0, crit_count as f64)
            .name("Critical")
            .fill(Color32::from_rgb(0xDC, 0x26, 0x26)),
        Bar::new(2.0, high_count as f64)
            .name("High")
            .fill(theme::ORANGE),
        Bar::new(3.0, other_count as f64)
            .name("Other")
            .fill(theme::RX_CYAN),
    ];
    Plot::new("wb_cve_bars")
        .height(105.0)
        .allow_drag(false)
        .allow_zoom(false)
        .legend(Legend::default())
        .show(ui, |plot_ui| {
            plot_ui.bar_chart(BarChart::new(bars).width(0.55));
        });

    let fkey = WinKind::Security.id_str();
    let search = scratch.table_filters.entry(fkey).or_default();
    ui.horizontal(|ui| {
        ui.selectable_value(scratch.cve_filter, CveFilter::All, "All");
        ui.selectable_value(scratch.cve_filter, CveFilter::KevOnly, "KEV");
        ui.selectable_value(scratch.cve_filter, CveFilter::Critical, "CRIT");
        ui.selectable_value(scratch.cve_filter, CveFilter::High, "HIGH");
        ui.selectable_value(scratch.cve_filter, CveFilter::Other, "Other");
        egui::ComboBox::from_id_salt("wb_cve_layer")
            .selected_text(scratch.cve_layer.as_str())
            .show_ui(ui, |ui| {
                for l in ["all", "kernel", "system", "rust"] {
                    ui.selectable_value(scratch.cve_layer, l.to_string(), l);
                }
            });
        ui.add(
            egui::TextEdit::singleline(search)
                .hint_text("Search CVE...")
                .desired_width(140.0),
        );
    });
    let q = search.to_ascii_lowercase();
    let findings: Vec<Value> = sec
        .get("findings")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|f| {
                    let is_kev = f.get("is_kev").and_then(Value::as_bool).unwrap_or(false);
                    let sev = json_str(f, "severity").to_ascii_uppercase();
                    let layer = json_str(f, "layer").to_ascii_lowercase();
                    let ok_sev = match *scratch.cve_filter {
                        CveFilter::All => true,
                        CveFilter::KevOnly => is_kev,
                        CveFilter::Critical => sev == "CRITICAL",
                        CveFilter::High => sev == "HIGH",
                        CveFilter::Other => sev != "CRITICAL" && sev != "HIGH",
                    };
                    let ok_layer = scratch.cve_layer == "all" || layer == *scratch.cve_layer;
                    let ok_q = q.is_empty()
                        || json_str(f, "cve").to_ascii_lowercase().contains(&q)
                        || json_str(f, "component").to_ascii_lowercase().contains(&q)
                        || json_str(f, "summary").to_ascii_lowercase().contains(&q);
                    ok_sev && ok_layer && ok_q
                })
                .take(200)
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::auto().at_least(42.0))
        .column(Column::auto().at_least(65.0))
        .column(Column::auto().at_least(120.0))
        .column(Column::auto().at_least(105.0))
        .column(Column::auto().at_least(60.0))
        .column(Column::remainder())
        .header(22.0, |mut h| {
            for t in ["KEV", "Sev", "CVE", "Component", "Layer", "Summary"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|mut b| {
            for f in findings {
                let is_kev = f.get("is_kev").and_then(Value::as_bool).unwrap_or(false);
                let sev = json_str(&f, "severity");
                let id = {
                    let c = json_str(&f, "cve");
                    if c.is_empty() { json_str(&f, "id") } else { c }
                };
                let url = json_str(&f, "url");
                b.row(21.0, |mut row| {
                    row.col(|ui| {
                        ui.colored_label(
                            if is_kev { theme::ERR_RED } else { theme::MUTED },
                            if is_kev { "KEV" } else { "no" },
                        );
                    });
                    row.col(|ui| {
                        ui.label(&sev);
                    });
                    row.col(|ui| {
                        if url.starts_with("https://") || url.starts_with("http://") {
                            ui.hyperlink_to(RichText::new(&id).monospace(), &url);
                        } else {
                            ui.monospace(&id);
                        }
                    });
                    row.col(|ui| {
                        ui.label(json_str(&f, "component"));
                    });
                    row.col(|ui| {
                        ui.label(json_str(&f, "layer"));
                    });
                    row.col(|ui| {
                        ui.label(json_str(&f, "summary"));
                    });
                });
            }
        });
}

pub fn render_crud_modal(ctx: &egui::Context, modal: &mut CrudModal, out: &mut Vec<WinAction>) {
    egui::Window::new(modal.title())
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let wide = matches!(
                modal,
                CrudModal::Script { .. } | CrudModal::Scheduler { .. }
            );
            ui.set_min_width(if wide { 520.0 } else { 340.0 });
            egui::Grid::new("crud_modal_grid")
                .num_columns(2)
                .spacing([12.0, 7.0])
                .show(ui, |ui| match modal {
                    CrudModal::IpAddress {
                        address,
                        interface,
                        comment,
                    } => {
                        ui.label("Address:");
                        ui.add(egui::TextEdit::singleline(address).hint_text("10.0.0.1/24"));
                        ui.end_row();
                        ui.label("Interface:");
                        ui.text_edit_singleline(interface);
                        ui.end_row();
                        ui.label("Comment:");
                        ui.text_edit_singleline(comment);
                        ui.end_row();
                    }
                    CrudModal::Route {
                        dst,
                        gateway,
                        distance,
                        comment,
                    } => {
                        ui.label("Dst. Address:");
                        ui.text_edit_singleline(dst);
                        ui.end_row();
                        ui.label("Gateway:");
                        ui.text_edit_singleline(gateway);
                        ui.end_row();
                        ui.label("Distance:");
                        ui.text_edit_singleline(distance);
                        ui.end_row();
                        ui.label("Comment:");
                        ui.text_edit_singleline(comment);
                        ui.end_row();
                    }
                    CrudModal::FirewallRule {
                        chain,
                        action,
                        protocol,
                        dst_port,
                        comment,
                    } => {
                        ui.label("Chain:");
                        ui.text_edit_singleline(chain);
                        ui.end_row();
                        ui.label("Action:");
                        ui.text_edit_singleline(action);
                        ui.end_row();
                        ui.label("Protocol:");
                        ui.text_edit_singleline(protocol);
                        ui.end_row();
                        ui.label("Dst. Port:");
                        ui.text_edit_singleline(dst_port);
                        ui.end_row();
                        ui.label("Comment:");
                        ui.text_edit_singleline(comment);
                        ui.end_row();
                    }
                    CrudModal::User {
                        name,
                        group,
                        password,
                    } => {
                        ui.label("Name:");
                        ui.text_edit_singleline(name);
                        ui.end_row();
                        ui.label("Group:");
                        ui.text_edit_singleline(group);
                        ui.end_row();
                        ui.label("Password:");
                        ui.add(egui::TextEdit::singleline(password).password(true));
                        ui.end_row();
                    }
                    CrudModal::Identity { name } => {
                        ui.label("Name:");
                        ui.text_edit_singleline(name);
                        ui.end_row();
                    }
                    CrudModal::DnsSettings {
                        servers,
                        allow_remote_requests,
                    } => {
                        ui.label("Servers:");
                        ui.add(egui::TextEdit::singleline(servers).hint_text("1.1.1.1,8.8.8.8"));
                        ui.end_row();
                        ui.label("Allow Remote Requests:");
                        ui.checkbox(allow_remote_requests, "");
                        ui.end_row();
                    }
                    CrudModal::Script {
                        name,
                        source,
                        comment,
                    } => {
                        ui.label("Name:");
                        ui.add(
                            egui::TextEdit::singleline(name)
                                .hint_text("my-script")
                                .desired_width(420.0),
                        );
                        ui.end_row();
                        ui.label("Source:");
                        ui.add(
                            egui::TextEdit::multiline(source)
                                .code_editor()
                                .desired_rows(10)
                                .desired_width(420.0),
                        );
                        ui.end_row();
                        ui.label("Comment:");
                        ui.add(egui::TextEdit::singleline(comment).desired_width(420.0));
                        ui.end_row();
                    }
                    CrudModal::Scheduler {
                        name,
                        interval,
                        on_event,
                        start_time,
                        comment,
                    } => {
                        ui.label("Name:");
                        ui.add(
                            egui::TextEdit::singleline(name)
                                .hint_text("my-schedule")
                                .desired_width(420.0),
                        );
                        ui.end_row();
                        ui.label("Interval:");
                        ui.add(
                            egui::TextEdit::singleline(interval)
                                .hint_text("1d, 1h30m, 00:30:00")
                                .desired_width(420.0),
                        );
                        ui.end_row();
                        ui.label("Start Time:");
                        ui.add(
                            egui::TextEdit::singleline(start_time)
                                .hint_text("startup or 03:00:00")
                                .desired_width(420.0),
                        );
                        ui.end_row();
                        ui.label("On Event:");
                        ui.add(
                            egui::TextEdit::multiline(on_event)
                                .code_editor()
                                .desired_rows(6)
                                .desired_width(420.0),
                        );
                        ui.end_row();
                        ui.label("Comment:");
                        ui.add(egui::TextEdit::singleline(comment).desired_width(420.0));
                        ui.end_row();
                    }
                });
            if let Some(err) = modal_error(modal) {
                ui.add_space(6.0);
                ui.colored_label(Color32::from_rgb(220, 90, 90), err);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let can_apply =
                    !matches!(modal, CrudModal::Identity { name } if name.trim().is_empty());
                if ui
                    .add_enabled(
                        can_apply && modal_error(modal).is_none(),
                        egui::Button::new(RichText::new("Apply / OK").color(theme::BG).strong()),
                    )
                    .clicked()
                {
                    out.push(WinAction::SubmitModal(modal.clone()));
                }
                if ui.button("Cancel").clicked() {
                    out.push(WinAction::CloseModal);
                }
            });
        });
}

/// REST method for a modal submit: PUT adds a row, POST without a
/// suffix sets a singleton (`<menu> set`, no `.id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalMethod {
    Put,
    Post,
}

pub fn modal_to_request(
    modal: &CrudModal,
) -> (ModalMethod, &'static str, Value, WinKind, &'static str) {
    match modal {
        CrudModal::IpAddress {
            address,
            interface,
            comment,
        } => (
            ModalMethod::Put,
            "/rest/ip/address",
            json!({
                "address": address.trim(),
                "interface": interface.trim(),
                "comment": comment.trim(),
            }),
            WinKind::IpAddresses,
            "IP address added.",
        ),
        CrudModal::Route {
            dst,
            gateway,
            distance,
            comment,
        } => (
            ModalMethod::Put,
            "/rest/ip/route",
            json!({
                "dst-address": dst.trim(),
                "gateway": gateway.trim(),
                "distance": distance.trim(),
                "comment": comment.trim(),
            }),
            WinKind::IpRoutes,
            "Route added.",
        ),
        CrudModal::FirewallRule {
            chain,
            action,
            protocol,
            dst_port,
            comment,
        } => (
            ModalMethod::Put,
            "/rest/ip/firewall/filter",
            json!({
                "chain": chain.trim(),
                "action": action.trim(),
                "protocol": protocol.trim(),
                "dst-port": dst_port.trim(),
                "comment": comment.trim(),
            }),
            WinKind::FirewallFilter,
            "Firewall rule added.",
        ),
        CrudModal::User {
            name,
            group,
            password,
        } => (
            ModalMethod::Put,
            "/rest/user",
            json!({
                "name": name.trim(),
                "group": group.trim(),
                "password": password,
            }),
            WinKind::SystemUsers,
            "User created.",
        ),
        CrudModal::Identity { name } => (
            ModalMethod::Post,
            "/rest/system/identity",
            json!({ "name": name.trim() }),
            WinKind::generic_read_only("Identity", "/rest/system/identity", &["name"], &["Name"]),
            "Identity updated.",
        ),
        CrudModal::DnsSettings {
            servers,
            allow_remote_requests,
        } => (
            ModalMethod::Post,
            "/rest/ip/dns",
            json!({
                "servers": servers.trim(),
                "allow-remote-requests": if *allow_remote_requests { "yes" } else { "no" },
            }),
            WinKind::generic_read_only(
                "DNS Settings",
                "/rest/ip/dns",
                &["servers", "allow-remote-requests"],
                &["Servers", "Allow Remote Requests"],
            ),
            "DNS settings updated.",
        ),
        CrudModal::Script {
            name,
            source,
            comment,
        } => {
            let mut body = json!({
                "name": name.trim(),
                // Source is sent verbatim (only trailing blank lines are
                // trimmed); JSON encoding carries quotes/braces safely, so
                // no command string is ever built from it here.
                "source": source.trim_end(),
            });
            if !comment.trim().is_empty() {
                body["comment"] = json!(comment.trim());
            }
            (
                ModalMethod::Put,
                "/rest/system/script",
                body,
                WinKind::scripts(),
                "Script added.",
            )
        }
        CrudModal::Scheduler {
            name,
            interval,
            on_event,
            start_time,
            comment,
        } => {
            let mut body = json!({
                "name": name.trim(),
                "interval": interval.trim(),
                "on-event": on_event.trim_end(),
            });
            if !start_time.trim().is_empty() {
                body["start-time"] = json!(start_time.trim());
            }
            if !comment.trim().is_empty() {
                body["comment"] = json!(comment.trim());
            }
            (
                ModalMethod::Put,
                "/rest/system/scheduler",
                body,
                WinKind::scheduler(),
                "Scheduler entry added.",
            )
        }
    }
}

/// Client-side validation for the script/scheduler dialogs. Other dialogs
/// keep their existing behaviour (the server validates). Bodies are JSON,
/// never a command string, so this guards shape and required fields rather
/// than shell-style injection; control characters are still rejected so a
/// pasted NUL/escape cannot reach the router.
pub fn modal_error(modal: &CrudModal) -> Option<String> {
    fn valid_name(name: &str) -> bool {
        let n = name.trim();
        !n.is_empty()
            && n.chars().count() <= 64
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    }
    fn valid_code(code: &str) -> bool {
        !code.trim().is_empty()
            && code
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
    }
    match modal {
        CrudModal::Script { name, source, .. } => {
            if !valid_name(name) {
                Some("Name is required (letters, digits, - _ . only, no spaces).".into())
            } else if !valid_code(source) {
                Some("Source is required.".into())
            } else {
                None
            }
        }
        CrudModal::Scheduler {
            name,
            interval,
            on_event,
            start_time,
            ..
        } => {
            if !valid_name(name) {
                Some("Name is required (letters, digits, - _ . only, no spaces).".into())
            } else if !valid_interval(interval) {
                Some("Interval must look like 1d, 1h30m, 00:30:00, or seconds.".into())
            } else if !valid_start_time(start_time) {
                Some("Start Time must be empty, startup, or HH:MM:SS.".into())
            } else if !valid_code(on_event) {
                Some("On Event is required.".into())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Mirrors the server interval grammar (`1w2d3h4m5s`, `HH:MM:SS`, plain
/// seconds, at most ten years) so an invalid interval is caught here
/// instead of round-tripping to an error.
fn valid_interval(raw: &str) -> bool {
    const MAX_SECS: u64 = 315_360_000;
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() == 3 {
        let parsed: Option<Vec<u64>> = parts.iter().map(|p| p.parse().ok()).collect();
        return match parsed.as_deref() {
            Some([h, m, sec]) => *m < 60 && *sec < 60 && h * 3600 + m * 60 + sec <= MAX_SECS,
            _ => false,
        };
    }
    if let Ok(plain) = s.parse::<u64>() {
        return plain <= MAX_SECS;
    }
    let mut total: u64 = 0;
    let mut num: Option<u64> = None;
    for ch in s.chars() {
        if let Some(d) = ch.to_digit(10) {
            num = Some(
                num.unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(u64::from(d)),
            );
        } else {
            let mult = match ch {
                'w' => 604_800,
                'd' => 86_400,
                'h' => 3_600,
                'm' => 60,
                's' => 1,
                _ => return false,
            };
            let Some(n) = num.take() else { return false };
            total = total.saturating_add(n.saturating_mul(mult));
            if total > MAX_SECS {
                return false;
            }
        }
    }
    if let Some(n) = num {
        total = total.saturating_add(n);
    }
    total <= MAX_SECS
}

fn valid_start_time(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s == "startup" {
        return true;
    }
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 3 {
        return false;
    }
    let parsed: Option<Vec<u64>> = parts.iter().map(|p| p.parse().ok()).collect();
    matches!(parsed.as_deref(), Some([h, m, sec]) if *h < 24 && *m < 60 && *sec < 60)
}

/// Confirmation dialog shown before an interface is disabled. Disabling
/// the interface the session runs over cuts off access to the router, so
/// this is never a single click.
pub fn render_disable_interface_confirm(ctx: &egui::Context, name: &str, out: &mut Vec<WinAction>) {
    egui::Window::new("Disable Interface")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(360.0);
            ui.label(
                RichText::new(format!("Disable interface {name}?"))
                    .strong()
                    .size(14.0),
            );
            ui.add_space(6.0);
            ui.label(
                "If this is the interface you are connected through, you will \
                 lose access to the router until it is re-enabled from another \
                 interface or locally.",
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    out.push(WinAction::CancelDisableInterface);
                }
                if ui
                    .button(RichText::new("Disable").color(theme::ERR_RED).strong())
                    .clicked()
                {
                    out.push(WinAction::SetInterfaceDisabled {
                        name: name.to_string(),
                        disabled: true,
                    });
                }
            });
        });
}

/// REST request for interface enable/disable. The overview payload has no
/// `.id` for interfaces, so the interface name is sent as `.id`; the
/// server resolves it against the interface list by name.
pub fn interface_toggle_request(name: &str, disabled: bool) -> (&'static str, Value, String) {
    let (path, verb) = if disabled {
        ("/rest/interface/disable", "disabled")
    } else {
        ("/rest/interface/enable", "enabled")
    };
    (
        path,
        json!({ ".id": name }),
        format!("Interface {name} {verb}."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modal_to_request_maps_add_endpoints_and_bodies() {
        let (method, path, body, refresh, _) = modal_to_request(&CrudModal::IpAddress {
            address: " 10.0.0.1/24 ".into(),
            interface: "ether1".into(),
            comment: "lan".into(),
        });
        assert_eq!(method, ModalMethod::Put);
        assert_eq!(path, "/rest/ip/address");
        assert_eq!(body["address"], "10.0.0.1/24");
        assert_eq!(body["interface"], "ether1");
        assert!(matches!(refresh, WinKind::IpAddresses));

        let (method, path, body, refresh, _) = modal_to_request(&CrudModal::Route {
            dst: "0.0.0.0/0".into(),
            gateway: "192.168.1.1".into(),
            distance: "1".into(),
            comment: String::new(),
        });
        assert_eq!(method, ModalMethod::Put);
        assert_eq!(path, "/rest/ip/route");
        assert_eq!(body["dst-address"], "0.0.0.0/0");
        assert_eq!(body["gateway"], "192.168.1.1");
        assert!(matches!(refresh, WinKind::IpRoutes));

        let (method, path, body, refresh, _) = modal_to_request(&CrudModal::FirewallRule {
            chain: "input".into(),
            action: "accept".into(),
            protocol: "tcp".into(),
            dst_port: "8291".into(),
            comment: String::new(),
        });
        assert_eq!(method, ModalMethod::Put);
        assert_eq!(path, "/rest/ip/firewall/filter");
        assert_eq!(body["chain"], "input");
        assert_eq!(body["dst-port"], "8291");
        assert!(matches!(refresh, WinKind::FirewallFilter));

        let (method, path, body, refresh, _) = modal_to_request(&CrudModal::User {
            name: "operator".into(),
            group: "read".into(),
            password: "secret".into(),
        });
        assert_eq!(method, ModalMethod::Put);
        assert_eq!(path, "/rest/user");
        assert_eq!(body["name"], "operator");
        assert_eq!(body["group"], "read");
        assert!(matches!(refresh, WinKind::SystemUsers));
    }

    #[test]
    fn add_modals_use_put_singletons_use_post() {
        let (method, path, _, _, _) = modal_to_request(&CrudModal::IpAddress {
            address: "10.0.0.1/24".into(),
            interface: "ether1".into(),
            comment: String::new(),
        });
        assert_eq!(method, ModalMethod::Put);
        assert_eq!(path, "/rest/ip/address");

        let (method, path, body, refresh, _) = modal_to_request(&CrudModal::Identity {
            name: "  router-1 ".into(),
        });
        assert_eq!(method, ModalMethod::Post);
        assert_eq!(path, "/rest/system/identity");
        assert_eq!(body["name"], "router-1");
        assert!(refresh.is_read_only());

        let (method, path, body, refresh, _) = modal_to_request(&CrudModal::DnsSettings {
            servers: " 1.1.1.1,8.8.8.8 ".into(),
            allow_remote_requests: true,
        });
        assert_eq!(method, ModalMethod::Post);
        assert_eq!(path, "/rest/ip/dns");
        assert_eq!(body["servers"], "1.1.1.1,8.8.8.8");
        assert_eq!(body["allow-remote-requests"], "yes");
        assert!(refresh.is_read_only());

        let (_, _, body, _, _) = modal_to_request(&CrudModal::DnsSettings {
            servers: String::new(),
            allow_remote_requests: false,
        });
        assert_eq!(body["allow-remote-requests"], "no");
    }

    #[test]
    fn singleton_edit_modal_prefills_and_whitelists() {
        let identity = menu_item(MenuGroup::System, "Identity");
        assert!(identity.is_read_only());
        let rows = vec![json!({ "name": "router-1" })];
        assert!(matches!(
            singleton_edit_modal(&identity, &rows),
            Some(CrudModal::Identity { name }) if name == "router-1"
        ));
        // Row not loaded yet: no Edit button, so nothing can be blanked.
        assert!(singleton_edit_modal(&identity, &[]).is_none());

        let dns = menu_item(MenuGroup::Ip, "DNS Settings");
        assert!(dns.is_read_only());
        let rows = vec![json!({
            "servers": "1.1.1.1,8.8.8.8",
            "allow-remote-requests": "yes",
        })];
        assert!(matches!(
            singleton_edit_modal(&dns, &rows),
            Some(CrudModal::DnsSettings {
                servers,
                allow_remote_requests: true,
            }) if servers == "1.1.1.1,8.8.8.8"
        ));

        // Other read-only tables and writable tables get no Edit dialog.
        let other = WinKind::generic_read_only("Clock", "/rest/system/clock", &["time"], &["Time"]);
        assert!(singleton_edit_modal(&other, &rows).is_none());
        let writable = menu_item(MenuGroup::Ip, "DNS");
        assert!(!writable.is_read_only());
        assert!(singleton_edit_modal(&writable, &rows).is_none());
    }
    fn menu_item(group: MenuGroup, label: &str) -> WinKind {
        group
            .items()
            .into_iter()
            .find(|(name, _)| *name == label)
            .map(|(_, kind)| kind)
            .unwrap_or_else(|| panic!("menu item {label} not found"))
    }

    fn ip_item(label: &str) -> WinKind {
        menu_item(MenuGroup::Ip, label)
    }

    fn generic_keys(kind: &WinKind) -> Vec<&'static str> {
        match kind {
            WinKind::Generic { keys, headers, .. } => {
                assert_eq!(keys.len(), headers.len(), "keys/headers must align");
                keys.clone()
            }
            other => panic!("expected generic table, got {other:?}"),
        }
    }

    #[test]
    fn asn_job_menu_shows_status_columns() {
        let kind = MenuGroup::Tools
            .items()
            .into_iter()
            .find(|(name, _)| *name == "ASN Address List")
            .map(|(_, kind)| kind)
            .expect("Tools menu item ASN Address List missing");
        match kind {
            WinKind::Generic {
                endpoint,
                keys,
                headers,
                ..
            } => {
                assert_eq!(endpoint, "/rest/tool/asn-address-list");
                assert_eq!(keys.len(), headers.len(), "keys/headers must align");
                for key in [
                    ".id",
                    "list",
                    "asn",
                    "source",
                    "family",
                    "update-interval",
                    "last-status",
                    "last-source",
                    "last-fetch-time",
                    "prefix-count",
                    "last-error",
                    "next-update",
                    "failures",
                ] {
                    assert!(keys.contains(&key), "ASN job key {key} missing");
                }
            }
            other => panic!("expected generic table, got {other:?}"),
        }
    }

    #[test]
    fn generic_tables_are_removable_by_default() {
        let kind = WinKind::generic("ARP List", "/rest/ip/arp", &[".id"], &["ID"]);
        assert!(!kind.is_read_only());
        assert!(!menu_item(MenuGroup::Ip, "ARP").is_read_only());
    }

    #[test]
    fn print_only_tables_are_read_only() {
        let kind = WinKind::generic_read_only(
            "Neighbors",
            "/rest/ip/neighbor",
            &["interface"],
            &["Interface"],
        );
        assert!(kind.is_read_only());
        assert!(menu_item(MenuGroup::Ip, "Neighbors").is_read_only());
        assert!(menu_item(MenuGroup::Tools, "RoMON").is_read_only());
    }

    #[test]
    fn dns_settings_is_read_only_adlist_is_not() {
        assert!(menu_item(MenuGroup::Ip, "DNS Settings").is_read_only());
        assert!(!menu_item(MenuGroup::Ip, "DNS Adlist").is_read_only());
        assert!(!menu_item(MenuGroup::Ip, "DNS").is_read_only());
    }

    #[test]
    fn system_singletons_are_read_only() {
        for label in ["Identity", "Clock", "NTP Client", "NTP Server"] {
            assert!(
                menu_item(MenuGroup::System, label).is_read_only(),
                "{label} should be read-only"
            );
        }
    }

    #[test]
    fn ospf_neighbor_is_read_only() {
        assert!(menu_item(MenuGroup::Routing, "OSPF Neighbor").is_read_only());
        assert!(!menu_item(MenuGroup::Routing, "OSPF Area").is_read_only());
        assert!(!menu_item(MenuGroup::Routing, "OSPF Interface Template").is_read_only());
    }

    #[test]
    fn bgp_session_is_read_only() {
        assert!(menu_item(MenuGroup::Routing, "BGP Session").is_read_only());
        assert!(!menu_item(MenuGroup::Routing, "BGP").is_read_only());
    }

    #[test]
    fn ipv6_neighbor_and_settings_are_read_only() {
        assert!(menu_item(MenuGroup::Ipv6, "Neighbor").is_read_only());
        assert!(menu_item(MenuGroup::Ipv6, "Settings").is_read_only());
        assert!(!menu_item(MenuGroup::Ipv6, "Addresses").is_read_only());
        assert!(!menu_item(MenuGroup::Ipv6, "Routes").is_read_only());
    }

    #[test]
    fn bridge_host_is_read_only() {
        let host = WinKind::generic_read_only(
            "Bridge Hosts",
            "/rest/interface/bridge/host",
            &[".id"],
            &["ID"],
        );
        assert!(host.is_read_only());
        let bonding = WinKind::generic("Bonding", "/rest/interface/bonding", &[".id"], &["ID"]);
        assert!(!bonding.is_read_only());
        let vlan = WinKind::generic(
            "Bridge VLANs",
            "/rest/interface/bridge/vlan",
            &[".id"],
            &["ID"],
        );
        assert!(!vlan.is_read_only());
    }

    #[test]
    fn snmp_settings_is_read_only_community_is_not() {
        assert!(menu_item(MenuGroup::Ip, "SNMP Settings").is_read_only());
        assert!(!menu_item(MenuGroup::Ip, "SNMP").is_read_only());
    }

    #[test]
    fn connections_and_dns_cache_are_read_only() {
        assert!(menu_item(MenuGroup::Ip, "Connections").is_read_only());
        assert!(menu_item(MenuGroup::Ip, "DNS Cache").is_read_only());
    }

    #[test]
    fn pool_inventory_is_read_only_with_free_and_conflicts() {
        let kind = ip_item("Pool Inventory");
        assert!(kind.is_read_only());
        let keys = generic_keys(&kind);
        for key in ["pool", "total", "used", "free", "conflicts", "free-ranges"] {
            assert!(keys.contains(&key), "inventory key {key} missing");
        }
    }

    #[test]
    fn pool_used_shows_service_and_interface() {
        let kind = ip_item("Pool Used");
        assert!(kind.is_read_only());
        let keys = generic_keys(&kind);
        for key in ["service", "interface", "user", "mac-address", "conflict"] {
            assert!(keys.contains(&key), "pool used key {key} missing");
        }
    }

    #[test]
    fn ping_command_includes_options() {
        assert_eq!(
            ping_command("1.1.1.1", 4, 56, "").as_deref(),
            Some("/tool ping count=4 size=56 address=1.1.1.1")
        );
        assert_eq!(
            ping_command("example.com", 10, 512, "ether1").as_deref(),
            Some("/tool ping count=10 size=512 interface=ether1 address=example.com")
        );
    }

    #[test]
    fn ping_command_clamps_to_engine_ranges() {
        assert_eq!(
            ping_command("1.1.1.1", 99, 9000, "").as_deref(),
            Some("/tool ping count=20 size=1472 address=1.1.1.1")
        );
        assert_eq!(
            ping_command("1.1.1.1", 0, 1, "").as_deref(),
            Some("/tool ping count=1 size=16 address=1.1.1.1")
        );
    }

    #[test]
    fn traceroute_command_includes_options_and_clamps() {
        assert_eq!(
            traceroute_command("1.1.1.1", 15, "").as_deref(),
            Some("/tool traceroute max-hops=15 address=1.1.1.1")
        );
        assert_eq!(
            traceroute_command("2001:db8::1", 99, "ether2").as_deref(),
            Some("/tool traceroute max-hops=30 interface=ether2 address=2001:db8::1")
        );
    }

    #[test]
    fn tool_targets_reject_command_injection() {
        for bad in [
            "",
            "1.1.1.1 count=99",
            "1.1.1.1; /system reboot",
            "-c",
            "a=b",
            "host/name",
            "\"quoted\"",
        ] {
            assert!(!valid_tool_target(bad), "{bad:?} must be rejected");
            assert_eq!(ping_command(bad, 4, 56, ""), None);
            assert_eq!(traceroute_command(bad, 15, ""), None);
        }
        assert_eq!(ping_command("1.1.1.1", 4, 56, "ether1 count=99"), None);
        assert_eq!(traceroute_command("1.1.1.1", 15, "-i"), None);
    }

    #[test]
    fn disable_request_targets_interface_by_name() {
        let (path, body, msg) = interface_toggle_request("ether1", true);
        assert_eq!(path, "/rest/interface/disable");
        assert_eq!(body, json!({ ".id": "ether1" }));
        assert_eq!(msg, "Interface ether1 disabled.");
    }

    #[test]
    fn enable_request_targets_interface_by_name() {
        let (path, body, msg) = interface_toggle_request("bridge-local", false);
        assert_eq!(path, "/rest/interface/enable");
        assert_eq!(body, json!({ ".id": "bridge-local" }));
        assert_eq!(msg, "Interface bridge-local enabled.");
    }

    #[test]
    fn toggle_supported_for_menus_with_enable_disable_verbs() {
        for endpoint in [
            "/rest/ppp/secret",
            "/rest/queue/simple",
            "/rest/system/scheduler",
            "/rest/tool/netwatch",
            "/rest/interface/bridge",
            "/rest/ip/service",
            "/rest/radius",
            "/rest/ip/dhcp-server",
        ] {
            assert!(generic_toggle_supported(endpoint), "{endpoint}");
        }
    }

    #[test]
    fn toggle_not_supported_where_verb_is_missing_or_unsafe() {
        for endpoint in [
            // No enable/disable verb on the server.
            "/rest/ip/pool",
            "/rest/system/script",
            "/rest/file",
            "/rest/container",
            "/rest/ip/vrf",
            "/rest/ip/neighbor",
            "/rest/tool/romon/discover",
            // Package enable/disable only schedules for next reboot.
            "/rest/system/package",
            // Generic-table CRUD endpoints: POST .../enable is not the verb.
            "/rest/generic/interface/wireguard",
            "/rest/generic/user-manager/user",
            "/rest/generic/routing/bgp/connection",
            "/rest/generic/mpls/ldp",
        ] {
            assert!(!generic_toggle_supported(endpoint), "{endpoint}");
        }
    }

    #[test]
    fn read_only_tables_never_support_toggle() {
        assert!(menu_item(MenuGroup::Ip, "Neighbors").is_read_only());
        assert!(menu_item(MenuGroup::Tools, "RoMON").is_read_only());
        assert!(!menu_item(MenuGroup::Ip, "Neighbors").supports_toggle());
        assert!(!menu_item(MenuGroup::Ip, "ARP").is_read_only());
        let kind = WinKind::generic_read_only("PPP Secrets", "/rest/ppp/secret", &[".id"], &["ID"]);
        assert!(!kind.supports_toggle());
        let kind = WinKind::generic("PPP Secrets", "/rest/ppp/secret", &[".id"], &["ID"]);
        assert!(kind.supports_toggle());
    }

    #[test]
    fn toggle_request_targets_row_by_id() {
        let (path, body, msg) = generic_toggle_request("/rest/ppp/secret", "*3", true);
        assert_eq!(path, "/rest/ppp/secret/disable");
        assert_eq!(body, json!({ ".id": "*3" }));
        assert_eq!(msg, "Item *3 disabled.");
        let (path, body, msg) = generic_toggle_request("/rest/queue/simple", "*1", false);
        assert_eq!(path, "/rest/queue/simple/enable");
        assert_eq!(body, json!({ ".id": "*1" }));
        assert_eq!(msg, "Item *1 enabled.");
    }

    #[test]
    fn row_disabled_reads_server_state() {
        assert_eq!(row_disabled(&json!({ "disabled": "yes" })), Some(true));
        assert_eq!(row_disabled(&json!({ "disabled": "no" })), Some(false));
        assert_eq!(row_disabled(&json!({ "disabled": true })), Some(true));
        assert_eq!(row_disabled(&json!({ "name": "x" })), None);
    }

    #[test]
    fn torch_command_includes_filters() {
        assert_eq!(
            torch_command("ether1", 3, "tcp", "443", "192.168.88.0/24", "!10.0.0.1").as_deref(),
            Some(
                "/tool torch interface=ether1 duration=3 protocol=tcp port=443 \
                 src-address=192.168.88.0/24 dst-address=!10.0.0.1"
            )
        );
        assert_eq!(
            torch_command("bridge1", 2, "any", "", "", "").as_deref(),
            Some("/tool torch interface=bridge1 duration=2")
        );
        assert_eq!(
            torch_command("<pppoe-user1>", 5, "udp", "", "2001:db8::/32", "").as_deref(),
            Some(
                "/tool torch interface=<pppoe-user1> duration=5 protocol=udp src-address=2001:db8::/32"
            )
        );
    }

    #[test]
    fn torch_command_clamps_duration() {
        assert_eq!(
            torch_command("ether1", 0, "any", "", "", "").as_deref(),
            Some("/tool torch interface=ether1 duration=1")
        );
        assert_eq!(
            torch_command("ether1", 99, "any", "", "", "").as_deref(),
            Some("/tool torch interface=ether1 duration=10")
        );
    }

    #[test]
    fn torch_command_rejects_injection_and_bad_filters() {
        for (iface, proto, port, src, dst) in [
            ("", "any", "", "", ""),
            ("ether1 duration=10", "any", "", "", ""),
            ("ether1\"/system reboot", "any", "", "", ""),
            ("ether1[find]", "any", "", "", ""),
            ("-ether1", "any", "", "", ""),
            ("ether1", "tcp port=443", "", "", ""),
            ("ether1", "sctp", "", "", ""),
            ("ether1", "any", "0", "", ""),
            ("ether1", "any", "65536", "", ""),
            ("ether1", "any", "443;reboot", "", ""),
            ("ether1", "any", "", "192.168.88.1 port=443", ""),
            ("ether1", "any", "", "192.168.88.0/33", ""),
            ("ether1", "any", "", "0.0.0.0/0", ""),
            ("ether1", "any", "", "example.com", ""),
            ("ether1", "any", "", "", "2001:db8::/129"),
            ("ether1", "any", "", "", "!"),
        ] {
            assert_eq!(
                torch_command(iface, 3, proto, port, src, dst),
                None,
                "{iface:?} {proto:?} {port:?} {src:?} {dst:?} must be rejected"
            );
        }
    }

    #[test]
    fn backup_name_is_normalized_and_strict() {
        assert_eq!(
            backup_file_name("before-upgrade").as_deref(),
            Some("before-upgrade.backup")
        );
        assert_eq!(
            backup_file_name("  daily_2027.01.02.backup ").as_deref(),
            Some("daily_2027.01.02.backup")
        );
        for bad in [
            "",
            ".hidden",
            "-flag",
            "a/b",
            "a\\b",
            "../etc/passwd",
            "a..b",
            "name with space",
            "name;reboot",
            "name=x",
            ".backup",
            "trailing.",
        ] {
            assert_eq!(backup_file_name(bad), None, "{bad}");
        }
        assert_eq!(backup_file_name(&"a".repeat(65)), None);
    }

    #[test]
    fn backup_command_matches_server_verbs() {
        assert_eq!(
            backup_command(BackupOp::Save, "snap1", "").as_deref(),
            Some("/system backup save name=snap1.backup")
        );
        assert_eq!(
            backup_command(BackupOp::Verify, "snap1.backup", "").as_deref(),
            Some("/system backup verify name=snap1.backup")
        );
        assert_eq!(
            backup_command(BackupOp::Load, "snap1.backup", "secret").as_deref(),
            Some("/system backup load name=snap1.backup password=\"secret\"")
        );
        // Quotes, backslashes and spaces stay inside the quoted value the
        // server tokenizer reads back; control characters are refused.
        assert_eq!(
            backup_command(BackupOp::Save, "snap1", "a b\"c\\d").as_deref(),
            Some("/system backup save name=snap1.backup password=\"a b\\\"c\\\\d\"")
        );
        assert_eq!(backup_command(BackupOp::Save, "snap1", "a\nb"), None);
        assert_eq!(backup_command(BackupOp::Load, "../snap1", ""), None);
    }

    #[test]
    fn backup_files_only_lists_valid_backup_entries() {
        let rows = vec![
            json!({"name": "snap1.backup", "type": "backup", "size": 123}),
            json!({"name": "export.rsc", "type": "script", "size": 10}),
            json!({"name": "odd name.backup", "type": "backup", "size": 10}),
            json!({"name": "plain.backup", "size": 5}),
        ];
        assert_eq!(
            backup_files(&rows),
            vec![
                ("snap1.backup".to_string(), "123".to_string()),
                ("plain.backup".to_string(), "5".to_string()),
            ]
        );
    }

    #[test]
    fn load_needs_the_file_name_typed_back() {
        assert!(load_confirmed("snap1.backup", "snap1.backup"));
        assert!(load_confirmed("snap1.backup", " snap1.backup "));
        assert!(!load_confirmed("snap1.backup", "snap1"));
        assert!(!load_confirmed("snap1.backup", ""));
        assert!(!load_confirmed("", ""));
    }

    #[test]
    fn script_request_preserves_source_and_omits_empty_comment() {
        let modal = CrudModal::Script {
            name: " nightly ".into(),
            source: ":log info \"a{b}\"\n:put $x\n\n".into(),
            comment: "  ".into(),
        };
        assert_eq!(modal_error(&modal), None);
        let (method, path, body, refresh, _) = modal_to_request(&modal);
        assert_eq!(method, ModalMethod::Put);
        assert_eq!(path, "/rest/system/script");
        assert_eq!(body["name"], "nightly");
        assert_eq!(body["source"], ":log info \"a{b}\"\n:put $x");
        assert!(body.get("comment").is_none());
        assert_eq!(refresh, WinKind::scripts());
    }

    #[test]
    fn scheduler_request_carries_interval_start_time_and_on_event() {
        let modal = CrudModal::Scheduler {
            name: "backup-nightly".into(),
            interval: "1d".into(),
            on_event: "/system script run nightly".into(),
            start_time: "03:00:00".into(),
            comment: "daily".into(),
        };
        assert_eq!(modal_error(&modal), None);
        let (method, path, body, refresh, _) = modal_to_request(&modal);
        assert_eq!(method, ModalMethod::Put);
        assert_eq!(path, "/rest/system/scheduler");
        assert_eq!(body["interval"], "1d");
        assert_eq!(body["start-time"], "03:00:00");
        assert_eq!(body["on-event"], "/system script run nightly");
        assert_eq!(body["comment"], "daily");
        assert_eq!(refresh, WinKind::scheduler());
    }

    #[test]
    fn script_and_scheduler_validation_rejects_bad_input() {
        let bad_name = CrudModal::Script {
            name: "two words".into(),
            source: ":put 1".into(),
            comment: String::new(),
        };
        assert!(modal_error(&bad_name).is_some());
        let empty_source = CrudModal::Script {
            name: "ok".into(),
            source: "  \n".into(),
            comment: String::new(),
        };
        assert!(modal_error(&empty_source).is_some());
        for (interval, start_time, on_event) in [
            ("bad", "startup", ":put 1"),
            ("00:75:00", "startup", ":put 1"),
            ("1d", "25:00:00", ":put 1"),
            ("1d", "startup", ""),
            ("", "startup", ":put 1"),
        ] {
            let modal = CrudModal::Scheduler {
                name: "ok".into(),
                interval: interval.into(),
                on_event: on_event.into(),
                start_time: start_time.into(),
                comment: String::new(),
            };
            assert!(
                modal_error(&modal).is_some(),
                "interval={interval} start_time={start_time} on_event={on_event}"
            );
        }
        for interval in ["0s", "1h30m", "1w2d", "00:30:15", "3600"] {
            assert!(valid_interval(interval), "{interval}");
        }
    }

    #[test]
    fn script_and_scheduler_tables_expose_source_and_run_count() {
        let WinKind::Generic { endpoint, keys, .. } = WinKind::scripts() else {
            panic!("scripts must be a generic table");
        };
        assert_eq!(endpoint, "/rest/system/script");
        assert!(keys.contains(&"source") && keys.contains(&"run-count"));
        let WinKind::Generic { endpoint, keys, .. } = WinKind::scheduler() else {
            panic!("scheduler must be a generic table");
        };
        assert_eq!(endpoint, "/rest/system/scheduler");
        assert!(keys.contains(&"on-event") && keys.contains(&"run-count"));
    }
}

/// Generic-table endpoints that get Enable/Disable buttons.
///
/// Only menus whose server-side `enable`/`disable` verbs really flip the
/// row's `disabled` flag are listed. Deliberately excluded:
/// - `/rest/generic/...` tables (WireGuard, User Manager, MPLS, routing):
///   the server routes those to its generic-table CRUD handler, where a
///   POST to `.../enable` is a singleton update of a table literally
///   named `<table>/enable`, not the enable verb.
/// - Menus without the verbs (IP Pool, Scripts, Files, Containers, VRF,
///   Neighbors, RoMON): the server would reject the verb or, worse,
///   stamp a meaningless `disabled` field on the row.
/// - Packages: enable/disable there only schedules the change for the
///   next reboot, which deserves its own dialog, not a row toggle.
pub fn generic_toggle_supported(endpoint: &str) -> bool {
    matches!(
        endpoint,
        "/rest/interface/bridge"
            | "/rest/ip/arp"
            | "/rest/ip/dhcp-client"
            | "/rest/ip/dhcp-relay"
            | "/rest/ip/dhcp-server"
            | "/rest/ip/dns/static"
            | "/rest/ip/hotspot"
            | "/rest/ip/ipsec/peer"
            | "/rest/ip/service"
            | "/rest/ipv6/address"
            | "/rest/ipv6/firewall/filter"
            | "/rest/ipv6/nd"
            | "/rest/ipv6/route"
            | "/rest/ppp/secret"
            | "/rest/queue/simple"
            | "/rest/radius"
            | "/rest/snmp/community"
            | "/rest/system/logging"
            | "/rest/system/scheduler"
            | "/rest/tool/netwatch"
    )
}

/// The row's current `disabled` state, when the server reports one.
/// `None` means unknown, so both Enable and Disable stay clickable and
/// the server's answer decides.
fn row_disabled(row: &Value) -> Option<bool> {
    match json_str(row, "disabled").as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// REST request for enabling/disabling one generic-table row. The
/// server forwards the `enable`/`disable` suffix to the menu verb and
/// resolves the target from the `.id` in the JSON body.
pub fn generic_toggle_request(endpoint: &str, id: &str, disabled: bool) -> (String, Value, String) {
    let (verb, done) = if disabled {
        ("disable", "disabled")
    } else {
        ("enable", "enabled")
    };
    (
        format!("{endpoint}/{verb}"),
        json!({ ".id": id }),
        format!("Item {id} {done}."),
    )
}

/// Confirmation dialog shown before a generic row is disabled.
/// Depending on the menu this can cut a service, a queue, a DHCP server
/// or even management access (IP Services), so it is never one click.
pub fn render_disable_item_confirm(
    ctx: &egui::Context,
    pending: &PendingDisableItem,
    out: &mut Vec<WinAction>,
) {
    egui::Window::new("Disable Item")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(360.0);
            ui.label(
                RichText::new(format!("Disable item {} in {}?", pending.id, pending.title))
                    .strong()
                    .size(14.0),
            );
            ui.add_space(6.0);
            ui.label(
                "The item stays in the table but stops working until it is \
                 enabled again. Depending on the menu this can interrupt a \
                 service or, for IP Services, management access to the router.",
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    out.push(WinAction::CancelDisableItem);
                }
                if ui
                    .button(RichText::new("Disable").color(theme::ERR_RED).strong())
                    .clicked()
                {
                    out.push(WinAction::SetItemDisabled {
                        endpoint: pending.endpoint.clone(),
                        id: pending.id.clone(),
                        disabled: true,
                        refresh: pending.refresh.clone(),
                    });
                }
            });
        });
}
