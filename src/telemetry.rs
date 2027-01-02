//! Real-time telemetry ring buffer, rate calculations, and SFP DDM parsing.

use std::collections::{BTreeMap, VecDeque};

use serde_json::Value;

const MAX_SAMPLES: usize = 90;

#[derive(Debug, Clone, Copy)]
struct CounterSample {
    time_secs: f64,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct IfaceSeries {
    last: Option<CounterSample>,
    /// `(relative_secs, rx_bps, tx_bps)`
    pub points: VecDeque<(f64, f64, f64)>,
}

impl IfaceSeries {
    pub fn push_counter(&mut self, time_secs: f64, rx_bytes: u64, tx_bytes: u64) {
        if let Some(prev) = self.last {
            let dt = time_secs - prev.time_secs;
            if dt >= 0.25 && rx_bytes >= prev.rx_bytes && tx_bytes >= prev.tx_bytes {
                let rx_bps = (rx_bytes - prev.rx_bytes) as f64 * 8.0 / dt;
                let tx_bps = (tx_bytes - prev.tx_bytes) as f64 * 8.0 / dt;
                self.points.push_back((time_secs, rx_bps, tx_bps));
                while self.points.len() > MAX_SAMPLES {
                    self.points.pop_front();
                }
            }
        }
        self.last = Some(CounterSample {
            time_secs,
            rx_bytes,
            tx_bytes,
        });
    }

    pub fn latest_bps(&self) -> (f64, f64) {
        self.points
            .back()
            .map(|&(_, rx, tx)| (rx, tx))
            .unwrap_or((0.0, 0.0))
    }
}

#[derive(Debug, Default)]
pub struct TelemetryHistory {
    /// `(relative_secs, mem_used_percent)`
    pub mem_pct: VecDeque<(f64, f64)>,
    pub interfaces: BTreeMap<String, IfaceSeries>,
    start_secs: Option<f64>,
}

impl TelemetryHistory {
    pub fn clear(&mut self) {
        self.mem_pct.clear();
        self.interfaces.clear();
        self.start_secs = None;
    }

    pub fn record_overview(&mut self, now_secs: f64, overview: &Value) {
        let base = *self.start_secs.get_or_insert(now_secs);
        let rel = (now_secs - base).max(0.0);

        if let Some(res) = overview.get("resources") {
            let total = res
                .get("total_memory_kib")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let free = res
                .get("free_memory_kib")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if total > 0 {
                let used_pct = (total.saturating_sub(free) as f64 / total as f64) * 100.0;
                self.mem_pct.push_back((rel, used_pct));
                while self.mem_pct.len() > MAX_SAMPLES {
                    self.mem_pct.pop_front();
                }
            }
        }

        if let Some(ifaces) = overview.get("interfaces").and_then(Value::as_array) {
            for iface in ifaces {
                let Some(name) = iface.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let rx = iface.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0);
                let tx = iface.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0);
                self.interfaces
                    .entry(name.to_string())
                    .or_default()
                    .push_counter(rel, rx, tx);
            }
        }
    }

    pub fn latest_iface_bps(&self, name: &str) -> (f64, f64) {
        self.interfaces
            .get(name)
            .map(IfaceSeries::latest_bps)
            .unwrap_or((0.0, 0.0))
    }
}

pub fn format_bps(bps: f64) -> String {
    if bps <= 0.0 {
        return "0 bps".into();
    }
    if bps >= 1_000_000_000.0 {
        format!("{:.2} Gbps", bps / 1_000_000_000.0)
    } else if bps >= 1_000_000.0 {
        format!("{:.2} Mbps", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1} Kbps", bps / 1_000.0)
    } else {
        format!("{bps:.0} bps")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a packet counter with thousands separators, keeping the exact
/// value (unlike the scaled byte/rate formatters above).
pub fn format_packets(packets: u64) -> String {
    let digits = packets.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Read one cumulative interface counter (e.g. `rx_drops`) from an overview
/// interface object. `None` when the server does not send the field or sends
/// a non-numeric value, so the UI can show "-" instead of a fabricated zero.
pub fn interface_counter(iface: &Value, key: &str) -> Option<u64> {
    iface.get(key).and_then(Value::as_u64)
}
/// Extract structured key-value fields from `/rest/exec` output of
/// `/interface ethernet monitor <iface>`.
pub fn parse_sfp_monitor(resp: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(first_row) = resp
        .get("rows")
        .and_then(Value::as_array)
        .and_then(|rows| rows.first())
        .and_then(Value::as_object)
    {
        for (k, v) in first_row {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            out.insert(k.clone(), s);
        }
        if !out.is_empty() {
            return out;
        }
    }

    if let Some(text) = resp.get("text").and_then(Value::as_str) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if !key.is_empty() && !val.is_empty() {
                    out.insert(key.to_string(), val.to_string());
                }
            }
        }
    }
    out
}

/// Parse leading numeric value from DDM strings such as `"25C"`, `"-2.5dBm"`, `"3.31V"`.
pub fn parse_numeric_prefix(raw: &str) -> Option<f64> {
    let s = raw.trim();
    let end = s
        .char_indices()
        .take_while(|&(i, c)| c.is_ascii_digit() || c == '.' || (i == 0 && c == '-'))
        .map(|(i, c)| i + c.len_utf8())
        .last()?;
    s[..end].parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn telemetry_computes_bps_and_ignores_counter_reset() {
        let mut hist = TelemetryHistory::default();
        let o1 = json!({
            "resources": { "total_memory_kib": 1000, "free_memory_kib": 600 },
            "interfaces": [{ "name": "ether1", "rx_bytes": 1000, "tx_bytes": 500 }]
        });
        let o2 = json!({
            "resources": { "total_memory_kib": 1000, "free_memory_kib": 400 },
            "interfaces": [{ "name": "ether1", "rx_bytes": 13500, "tx_bytes": 3000 }]
        });
        let o_reset = json!({
            "resources": { "total_memory_kib": 1000, "free_memory_kib": 500 },
            "interfaces": [{ "name": "ether1", "rx_bytes": 10, "tx_bytes": 10 }]
        });

        hist.record_overview(10.0, &o1);
        assert_eq!(hist.latest_iface_bps("ether1"), (0.0, 0.0));
        hist.record_overview(12.0, &o2);
        let (rx, tx) = hist.latest_iface_bps("ether1");
        assert!((rx - 50_000.0).abs() < 1.0);
        assert!((tx - 10_000.0).abs() < 1.0);

        // Counter drop must not produce bogus huge or negative bps.
        hist.record_overview(14.0, &o_reset);
        assert_eq!(hist.latest_iface_bps("ether1"), (rx, tx));
        assert_eq!(hist.mem_pct.len(), 3);
    }

    #[test]
    fn parses_sfp_monitor_rows_and_text_fallback() {
        let row_resp = json!({
            "rows": [{ "sfp-temperature": "38C", "sfp-rx-power": "-2.5dBm", "sfp-rx-loss": "no" }],
            "text": ""
        });
        let parsed = parse_sfp_monitor(&row_resp);
        assert_eq!(
            parsed.get("sfp-temperature").map(String::as_str),
            Some("38C")
        );
        assert_eq!(parse_numeric_prefix("-2.5dBm"), Some(-2.5));
        assert_eq!(parse_numeric_prefix("3.31V"), Some(3.31));

        let text_resp = json!({
            "text": "           name: sfp-sfpplus1\n    sfp-temperature: 41C\n       sfp-tx-power: -1.2dBm\n"
        });
        let parsed_txt = parse_sfp_monitor(&text_resp);
        assert_eq!(
            parsed_txt.get("sfp-tx-power").map(String::as_str),
            Some("-1.2dBm")
        );
        assert_eq!(format_packets(0), "0");
        assert_eq!(format_packets(1_234_567), "1,234,567");
        // Drop/error counters: present values pass through, a server that
        // does not send the field yields None (rendered as "-"), and a
        // non-numeric value is not coerced into a fabricated counter.
        let iface = json!({ "rx_drops": 7, "tx_errors": "3" });
        assert_eq!(interface_counter(&iface, "rx_drops"), Some(7));
        assert_eq!(interface_counter(&iface, "tx_drops"), None);
        assert_eq!(interface_counter(&iface, "tx_errors"), None);
        assert_eq!(format_bps(1_500_000.0), "1.50 Mbps");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(format_packets(0), "0");
        assert_eq!(format_packets(999), "999");
        assert_eq!(format_packets(1_234_567), "1,234,567");
    }
}
