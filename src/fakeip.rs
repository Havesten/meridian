use crate::config::DomainGroup;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DuplicateDomain {
    pub domain: String,
    pub groups: Vec<String>,
}

/// Detect any domain suffix that appears in 2 or more domain groups.
pub fn find_duplicate_domains(groups: &[DomainGroup]) -> Vec<DuplicateDomain> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for g in groups {
        let gname = if g.name.trim().is_empty() {
            "未命名分组".to_string()
        } else {
            g.name.trim().to_string()
        };
        for raw in &g.domains {
            let d = raw
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if d.is_empty() {
                continue;
            }
            let entry = map.entry(d).or_default();
            if !entry.contains(&gname) {
                entry.push(gname.clone());
            }
        }
    }
    map.into_iter()
        .filter(|(_, gs)| gs.len() >= 2)
        .map(|(domain, groups)| DuplicateDomain { domain, groups })
        .collect()
}

/// Thread-safe Fake-IP pool mapping a dedicated IPv4 CIDR (e.g., 198.19.240.0/20)
/// bidirectionally to domain names with round-robin wraparound.
pub struct FakeIpPool {
    base: u32,
    size: u32,
    state: RwLock<PoolState>,
}

struct PoolState {
    next: u32,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
}

impl FakeIpPool {
    pub fn new(base: Ipv4Addr, size: u32) -> Self {
        assert!(size >= 16, "Fake-IP pool size must be >= 16");
        Self {
            base: u32::from(base),
            size,
            state: RwLock::new(PoolState {
                next: 1,
                domain_to_ip: HashMap::new(),
                ip_to_domain: HashMap::new(),
            }),
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        v >= self.base && v < self.base + self.size
    }

    pub fn get_or_alloc(&self, domain: &str) -> Ipv4Addr {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        {
            let guard = self.state.read().unwrap();
            if let Some(&ip) = guard.domain_to_ip.get(&key) {
                return ip;
            }
        }
        let mut guard = self.state.write().unwrap();
        if let Some(&ip) = guard.domain_to_ip.get(&key) {
            return ip;
        }
        let ip = Ipv4Addr::from(self.base + guard.next);
        guard.next += 1;
        if guard.next >= self.size - 1 {
            guard.next = 1;
        }
        if let Some(old_domain) = guard.ip_to_domain.insert(ip, key.clone()) {
            guard.domain_to_ip.remove(&old_domain);
        }
        guard.domain_to_ip.insert(key, ip);
        ip
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let guard = self.state.read().unwrap();
        guard.ip_to_domain.get(&ip).cloned()
    }

    pub fn count(&self) -> usize {
        self.state.read().unwrap().ip_to_domain.len()
    }
}

/// Multi-group domain router: each DomainGroup has a name, target outbound
/// ("__default__", "__direct__", or a specific VLESS node tag), and suffix list.
/// Unmatched domains always fall back to router default traffic (DIRECT / stock FFE).
pub struct DomainRules {
    groups: RwLock<Vec<DomainGroup>>,
}

fn normalize_group(mut g: DomainGroup) -> DomainGroup {
    g.name = g.name.trim().to_string();
    if g.name.is_empty() {
        g.name = "未命名分组".to_string();
    }
    g.outbound = g.outbound.trim().to_string();
    if g.outbound.is_empty() {
        g.outbound = "__default__".to_string();
    }
    let mut d: Vec<String> = g
        .domains
        .into_iter()
        .map(|s| {
            s.trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .collect();
    d.sort();
    d.dedup();
    g.domains = d;
    g
}

fn matches_any(domain: &str, suffixes: &[String]) -> bool {
    for suffix in suffixes {
        if domain == suffix {
            return true;
        }
        if domain.len() > suffix.len()
            && domain.ends_with(suffix.as_str())
            && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
        {
            return true;
        }
    }
    false
}

impl DomainRules {
    pub fn new(groups: Vec<DomainGroup>) -> Self {
        let normalized = groups.into_iter().map(normalize_group).collect();
        Self {
            groups: RwLock::new(normalized),
        }
    }

    /// Return `(group_name, outbound)` for the first matching group.
    pub fn match_group(&self, domain: &str) -> Option<(String, String)> {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        let guard = self.groups.read().unwrap();
        for g in guard.iter() {
            if matches_any(&d, &g.domains) {
                return Some((g.name.clone(), g.outbound.clone()));
            }
        }
        None
    }

    /// Used by Fake-IP DNS: true only if domain matches a non-direct group.
    pub fn is_proxy(&self, domain: &str) -> bool {
        match self.match_group(domain) {
            Some((_, ob)) => ob != "__direct__",
            None => false,
        }
    }

    pub fn get_groups(&self) -> Vec<DomainGroup> {
        self.groups.read().unwrap().clone()
    }

    pub fn set_groups(&self, groups: Vec<DomainGroup>) {
        let normalized = groups.into_iter().map(normalize_group).collect();
        *self.groups.write().unwrap() = normalized;
    }

    pub fn total_domains(&self) -> usize {
        self.groups
            .read()
            .unwrap()
            .iter()
            .map(|g| g.domains.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fake_ip_roundtrip() {
        let pool = FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096);
        let ip1 = pool.get_or_alloc("API.GitHub.COM.");
        let ip2 = pool.get_or_alloc("api.github.com");
        assert_eq!(ip1, ip2);
        assert!(pool.contains(ip1));
        assert_eq!(pool.lookup_domain(ip1).as_deref(), Some("api.github.com"));
    }

    #[test]
    fn test_domain_groups_routing() {
        let rules = DomainRules::new(vec![
            DomainGroup {
                name: "国内直连".into(),
                outbound: "__direct__".into(),
                domains: vec!["cn".into(), "zte.home".into()],
            },
            DomainGroup {
                name: "AI".into(),
                outbound: "JP-01".into(),
                domains: vec!["openai.com".into(), "claude.ai".into()],
            },
            DomainGroup {
                name: "Google".into(),
                outbound: "__default__".into(),
                domains: vec!["google.com".into()],
            },
        ]);
        assert_eq!(
            rules.match_group("api.openai.com"),
            Some(("AI".into(), "JP-01".into()))
        );
        assert_eq!(
            rules.match_group("tsinghua.edu.cn"),
            Some(("国内直连".into(), "__direct__".into()))
        );
        assert!(!rules.is_proxy("tsinghua.edu.cn"));
        assert!(rules.is_proxy("api.openai.com"));
        assert!(rules.is_proxy("www.google.com."));
        assert!(!rules.is_proxy("unknown.example"));
    }
}
