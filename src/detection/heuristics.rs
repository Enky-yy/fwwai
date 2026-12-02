use crate::detection::features::FeatureVector;
use crate::detection::DetectionResult;
use crate::firewall::Severity;

pub struct HeuristicDetector {
    port_scan_tracker: PortScanTracker,
    beacon_tracker: BeaconTracker,
    dga_threshold: f32,
    entropy_threshold: f32,
}

struct PortScanTracker {
    recent_ports: std::collections::HashMap<String, Vec<u16>>,
}

struct BeaconTracker {
    connection_times: std::collections::HashMap<String, Vec<std::time::Instant>>,
}

impl Default for HeuristicDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl HeuristicDetector {
    pub fn new() -> Self {
        Self {
            port_scan_tracker: PortScanTracker {
                recent_ports: std::collections::HashMap::new(),
            },
            beacon_tracker: BeaconTracker {
                connection_times: std::collections::HashMap::new(),
            },
            dga_threshold: 3.5,
            entropy_threshold: 7.5,
        }
    }

    pub fn detect(&mut self, features: &FeatureVector) -> DetectionResult {
        // 1. Check for port scanning (many different destination ports from same IP)
        let port_scan_score = self.check_port_scan(features);

        // 2. Check for high entropy payload (possible encryption/obfuscation/malware)
        let entropy_score = self.check_entropy(features);

        // 3. Check for DGA domain patterns
        let dga_score = self.check_dga(features);

        // 4. Check for beaconing patterns
        let beacon_score = self.check_beaconing(features);

        // 5. Check for known-bad ports
        let bad_port_score = self.check_bad_ports(features);

        // 6. Check for data exfiltration (large outbound transfers)
        let exfil_score = self.check_exfiltration(features);

        // Combine scores - take the maximum severity
        let scores = vec![
            (port_scan_score.0, port_scan_score.1.clone(), port_scan_score.2),
            (entropy_score.0, entropy_score.1.clone(), entropy_score.2),
            (dga_score.0, dga_score.1.clone(), dga_score.2),
            (beacon_score.0, beacon_score.1.clone(), beacon_score.2),
            (bad_port_score.0, bad_port_score.1.clone(), bad_port_score.2),
            (exfil_score.0, exfil_score.1.clone(), exfil_score.2),
        ];

        let (max_severity, max_reason, max_confidence) = scores
            .into_iter()
            .max_by(|a, b| a.0.rank().cmp(&b.0.rank()))
            .unwrap_or((Severity::Low, "clean".to_string(), 0.1));

        DetectionResult {
            severity: max_severity,
            confidence: max_confidence,
            reason: max_reason,
            is_clean: max_severity == Severity::Low && max_confidence < 0.5,
        }
    }

    fn check_port_scan(&mut self, features: &FeatureVector) -> (Severity, String, f32) {
        self.port_scan_tracker
            .recent_ports
            .entry(features.src_ip.clone())
            .or_insert_with(Vec::new)
            .push(features.dst_port);

        let ports = self.port_scan_tracker.recent_ports.get(&features.src_ip).unwrap();
        let unique_ports: std::collections::HashSet<_> = ports.iter().collect();

        if unique_ports.len() > 20 {
            (
                Severity::High,
                format!(
                    "Port scan detected: {} unique ports from {}",
                    unique_ports.len(),
                    features.src_ip
                ),
                0.85,
            )
        } else if unique_ports.len() > 10 {
            (
                Severity::Medium,
                format!("Multiple ports accessed from {}", features.src_ip),
                0.5,
            )
        } else {
            (Severity::Low, "clean".to_string(), 0.1)
        }
    }

    fn check_entropy(&self, features: &FeatureVector) -> (Severity, String, f32) {
        if features.payload_entropy > self.entropy_threshold && features.payload_size > 100 {
            (
                Severity::High,
                format!(
                    "High entropy payload ({:.2} bits/byte) from {}",
                    features.payload_entropy, features.src_ip
                ),
                0.7,
            )
        } else if features.payload_entropy > 6.0 && features.payload_size > 100 {
            (
                Severity::Medium,
                format!("Elevated entropy payload from {}", features.src_ip),
                0.4,
            )
        } else {
            (Severity::Low, "clean".to_string(), 0.1)
        }
    }

    fn check_dga(&self, features: &FeatureVector) -> (Severity, String, f32) {
        if let Some(domain) = &features.dns_query {
            let entropy = domain_entropy(domain);
            let length = domain.len();
            if entropy > self.dga_threshold && length > 15 {
                return (
                    Severity::High,
                    format!("Possible DGA domain: {} (entropy: {:.2})", domain, entropy),
                    0.75,
                );
            }
        }
        (Severity::Low, "clean".to_string(), 0.1)
    }

    fn check_beaconing(&mut self, features: &FeatureVector) -> (Severity, String, f32) {
        self.beacon_tracker
            .connection_times
            .entry(format!("{}:{}", features.src_ip, features.dst_ip))
            .or_insert_with(Vec::new)
            .push(std::time::Instant::now());

        let times = self.beacon_tracker.connection_times
            .get(&format!("{}:{}", features.src_ip, features.dst_ip)).unwrap();

        if times.len() >= 3 {
            let intervals: Vec<_> = times.windows(2)
                .map(|w| w[1].duration_since(w[0]).as_secs_f64())
                .collect();

            let avg_interval = intervals.iter().sum::<f64>() / intervals.len() as f64;
            let variance = intervals.iter()
                .map(|i| (i - avg_interval).powi(2))
                .sum::<f64>() / intervals.len() as f64;
            let std_dev = variance.sqrt();

            // Regular beaconing: low variance relative to mean
            if avg_interval > 0.0 && std_dev / avg_interval < 0.2 {
                return (
                    Severity::High,
                    format!(
                        "Beaconing detected: {} to {} (interval: {:.1}s, std: {:.1})",
                        features.src_ip, features.dst_ip, avg_interval, std_dev
                    ),
                    0.8,
                );
            }
        }

        (Severity::Low, "clean".to_string(), 0.1)
    }

    fn check_bad_ports(&self, features: &FeatureVector) -> (Severity, String, f32) {
        let bad_ports: &[u16] = &[
            4444, // Metasploit default
            5555, // Android ADB
            12345, // NetBus
            31337, // Back Orifice
            6667, // IRC (often used for C2)
        ];

        if bad_ports.contains(&features.dst_port) {
            (
                Severity::High,
                format!(
                    "Connection to known-bad port {} from {}",
                    features.dst_port, features.src_ip
                ),
                0.8,
            )
        } else {
            (Severity::Low, "clean".to_string(), 0.1)
        }
    }

    fn check_exfiltration(&self, features: &FeatureVector) -> (Severity, String, f32) {
        // Large outbound transfers to unusual destinations
        if features.is_egress && features.bytes_transferred > 10_000_000 {
            // 10MB+
            (
                Severity::Medium,
                format!(
                    "Large outbound transfer: {} bytes from {} to {}",
                    features.bytes_transferred, features.src_ip, features.dst_ip
                ),
                0.5,
            )
        } else {
            (Severity::Low, "clean".to_string(), 0.1)
        }
    }
}

fn domain_entropy(domain: &str) -> f32 {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for b in domain.bytes() {
        freq[b as usize] += 1;
    }
    let len = domain.len() as f32;
    let mut entropy = 0.0f32;
    for &count in &freq {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_entropy() {
        let normal = domain_entropy("google.com");
        let dga_like = domain_entropy("xkq9j2m7n3p4v8w1z.com");
        assert!(dga_like > normal);
    }
}
