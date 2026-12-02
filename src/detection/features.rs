use chrono::Utc;
use pcap::PacketHeader;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureVector {
    pub timestamp: i64,
    pub packet_id: u64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub packet_size: usize,
    pub tcp_flags: u8,
    pub ttl: u8,
    pub payload_entropy: f32,
    pub payload_size: usize,
    pub dns_query: Option<String>,
    pub tls_sni: Option<String>,
    pub ja3_fingerprint: Option<String>,
    pub connection_duration_secs: Option<f64>,
    pub bytes_transferred: u64,
    pub geoip_country: Option<String>,
    pub is_egress: bool,
}

pub fn extract(data: &[u8], header: &PacketHeader) -> anyhow::Result<FeatureVector> {
    // Minimal Ethernet + IPv4 + TCP/UDP parsing
    // Ethernet header is 14 bytes
    if data.len() < 34 {
        return anyhow::bail!("Packet too small for IP header");
    }

    let eth_type = u16::from_be_bytes([data[12], data[13]]);
    if eth_type != 0x0800 {
        return anyhow::bail!("Non-IPv4 packet");
    }

    let ip_header_start = 14;
    let version_ihl = data[ip_header_start];
    let version = version_ihl >> 4;
    if version != 4 {
        return anyhow::bail!("Non-IPv4 packet");
    }

    let ihl = (version_ihl & 0x0F) as usize * 4;
    if data.len() < ip_header_start + ihl + 8 {
        return anyhow::bail!("Truncated IP header");
    }

    let src_ip = IpAddr::from([data[ip_header_start + 12], data[ip_header_start + 13],
                                data[ip_header_start + 14], data[ip_header_start + 15]]);
    let dst_ip = IpAddr::from([data[ip_header_start + 16], data[ip_header_start + 17],
                                data[ip_header_start + 18], data[ip_header_start + 19]]);
    let protocol = data[ip_header_start + 9];
    let ttl = data[ip_header_start + 8];
    let total_len = u16::from_be_bytes([data[ip_header_start + 2], data[ip_header_start + 3]]) as usize;

    let transport_start = ip_header_start + ihl;
    let (src_port, dst_port, tcp_flags, payload_start) = match protocol {
        6 => { // TCP
            if data.len() < transport_start + 20 {
                return anyhow::bail!("Truncated TCP header");
            }
            let sp = u16::from_be_bytes([data[transport_start], data[transport_start + 1]]);
            let dp = u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);
            let flags = data[transport_start + 13];
            let data_offset = ((data[transport_start + 12] >> 4) & 0x0F) as usize * 4;
            (sp, dp, flags, transport_start + data_offset)
        }
        17 => { // UDP
            if data.len() < transport_start + 8 {
                return anyhow::bail!("Truncated UDP header");
            }
            let sp = u16::from_be_bytes([data[transport_start], data[transport_start + 1]]);
            let dp = u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);
            (sp, dp, 0, transport_start + 8)
        }
        1 => { // ICMP
            (0, 0, 0, transport_start + 4)
        }
        _ => (0, 0, 0, transport_start),
    };

    let payload = data.get(payload_start..).unwrap_or(&[]);
    let payload_size = payload.len();
    let payload_entropy = calculate_entropy(payload);

    // DNS query extraction (port 53)
    let dns_query = if src_port == 53 || dst_port == 53 {
        parse_dns_query(payload)
    } else {
        None
    };

    // TLS SNI extraction (port 443)
    let tls_sni = if dst_port == 443 || src_port == 443 {
        extract_tls_sni(payload)
    } else {
        None
    };

    // JA3 fingerprint (TCP client hello)
    let ja3_fingerprint = if dst_port == 443 {
        extract_ja3(payload)
    } else {
        None
    };

    Ok(FeatureVector {
        timestamp: Utc::now().timestamp(),
        packet_id: header.len as u64,
        src_ip: src_ip.to_string(),
        dst_ip: dst_ip.to_string(),
        src_port,
        dst_port,
        protocol,
        packet_size: header.len as usize,
        tcp_flags,
        ttl,
        payload_entropy,
        payload_size,
        dns_query,
        tls_sni,
        ja3_fingerprint,
        connection_duration_secs: None,
        bytes_transferred: payload_size as u64,
        geoip_country: None,
        is_egress: is_egress_traffic(&src_ip),
    })
}

pub fn calculate_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f32;
    let mut entropy = 0.0f32;
    for &count in &freq {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn parse_dns_query(payload: &[u8]) -> Option<String> {
    if payload.len() < 12 {
        return None;
    }
    // DNS header: transaction ID (2), flags (2), questions (2), ...
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if qdcount == 0 {
        return None;
    }

    let mut offset = 12;
    let mut labels = Vec::new();
    while offset < payload.len() {
        let len = payload[offset] as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            break; // Pointer, not supported for simple parsing
        }
        offset += 1;
        if offset + len > payload.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&payload[offset..offset + len]).to_string());
        offset += len;
    }

    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS Client Hello: check for handshake type 0x01
    if payload.len() < 50 {
        return None;
    }
    if payload[0] != 0x16 {
        return None;
    }
    // Very basic SNI extraction - production would use a proper TLS parser
    None // Placeholder for now
}

fn extract_ja3(payload: &[u8]) -> Option<String> {
    // JA3 fingerprinting from TLS Client Hello
    // Placeholder - production would parse TLS extensions
    None
}

fn is_egress_traffic(src_ip: &IpAddr) -> bool {
    // Simple heuristic: private IPs are ingress source, public IPs are egress
    match src_ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !octets[0] == 10
                && !(octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31)
                && !(octets[0] == 192 && octets[1] == 168)
                && !octets[0] == 127
        }
        IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_empty() {
        assert_eq!(calculate_entropy(&[]), 0.0);
    }

    #[test]
    fn test_entropy_uniform() {
        let data = vec![0u8; 100];
        assert_eq!(calculate_entropy(&data), 0.0);
    }

    #[test]
    fn test_entropy_max() {
        let data: Vec<u8> = (0..256).collect();
        let entropy = calculate_entropy(&data);
        assert!(entropy > 7.0);
    }
}
