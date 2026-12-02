//! Optional online CVE lookup against the OSV API (`--osv`).
//!
//! Components are queried through OSV's `GIT` ecosystem using the upstream
//! repository URL and the detected version. This is best effort: OSV's
//! coverage of C projects depends on upstream tag naming.

use crate::checks::components::{known, Component};
use crate::finding::Finding;
use serde_json::{json, Value};

pub const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";

/// Build the `querybatch` body. Returns the body and, for each query, the
/// index of the component it belongs to.
pub fn build_batch(components: &[Component]) -> (Value, Vec<usize>) {
    let mut queries = Vec::new();
    let mut index = Vec::new();
    for (i, c) in components.iter().enumerate() {
        let Some(k) = known(&c.name) else { continue };
        queries.push(json!({
            "package": { "name": k.repo, "ecosystem": "GIT" },
            "version": c.version,
        }));
        index.push(i);
    }
    (json!({ "queries": queries }), index)
}

/// Apply a `querybatch` response to the components and produce COMP-002 findings.
pub fn apply_response(components: &mut [Component], index: &[usize], resp: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(results) = resp.get("results").and_then(Value::as_array) else {
        return out;
    };
    for (qi, r) in results.iter().enumerate() {
        let Some(&ci) = index.get(qi) else { break };
        let mut ids: Vec<String> = r
            .get("vulns")
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(|x| x.get("id").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() {
            continue;
        }
        ids.sort();
        ids.dedup();
        let c = &mut components[ci];
        let shown: Vec<&str> = ids.iter().take(8).map(String::as_str).collect();
        let more = if ids.len() > shown.len() {
            format!(" (+{} more)", ids.len() - shown.len())
        } else {
            String::new()
        };
        out.push(
            Finding::new(
                "COMP-002",
                c.paths.first().cloned().unwrap_or_default(),
                format!(
                    "{} {}: {} known vulnerabilities in OSV",
                    c.name,
                    c.version,
                    ids.len()
                ),
            )
            .evidence(format!("{}{more}", shown.join(", "))),
        );
        c.vulnerabilities = ids;
    }
    out
}

/// Query OSV for every component. Network access happens only here.
#[cfg(feature = "osv")]
pub fn query(components: &mut [Component]) -> anyhow::Result<Vec<Finding>> {
    use std::time::Duration;
    let (body, index) = build_batch(components);
    if index.is_empty() {
        return Ok(Vec::new());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let mut resp = agent
        .post(OSV_BATCH_URL)
        .header("User-Agent", concat!("fwsift/", env!("CARGO_PKG_VERSION")))
        .send_json(&body)?;
    let value: Value = resp.body_mut().read_json()?;
    Ok(apply_response(components, &index, &value))
}

#[cfg(not(feature = "osv"))]
pub fn query(_components: &mut [Component]) -> anyhow::Result<Vec<Finding>> {
    anyhow::bail!("this build of fwsift was compiled without the `osv` feature")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::components::{aggregate, Hit};

    fn comps() -> Vec<Component> {
        aggregate(vec![
            Hit {
                name: "busybox",
                version: "1.24.1".into(),
                path: "/bin/busybox".into(),
            },
            Hit {
                name: "openssl",
                version: "1.0.2k".into(),
                path: "/lib/libcrypto.so".into(),
            },
        ])
    }

    #[test]
    fn batch_uses_git_ecosystem() {
        let c = comps();
        let (body, idx) = build_batch(&c);
        assert_eq!(idx, vec![0, 1]);
        let q = &body["queries"][1];
        assert_eq!(q["package"]["ecosystem"], "GIT");
        assert_eq!(q["package"]["name"], "https://github.com/openssl/openssl");
        assert_eq!(q["version"], "1.0.2k");
    }

    #[test]
    fn response_is_applied() {
        let mut c = comps();
        let (_, idx) = build_batch(&c);
        let resp = json!({"results": [
            {},
            {"vulns": [{"id": "CVE-2017-3735"}, {"id": "CVE-2017-3736"}]}
        ]});
        let f = apply_response(&mut c, &idx, &resp);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "COMP-002");
        assert!(f[0].message.contains("2 known"));
        assert_eq!(c[1].vulnerabilities.len(), 2);
        assert!(c[0].vulnerabilities.is_empty());
    }
}
