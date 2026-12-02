//! Component/version detection for the SBOM and COMP-001 baseline check.

use super::FileCtx;
use crate::finding::Finding;
use crate::util::{file_name, version_lt};
use regex::bytes::Regex as BytesRegex;
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// One detection of a component in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub name: &'static str,
    pub version: String,
    pub path: String,
}

/// Aggregated component (one per name+version).
#[derive(Debug, Clone, Serialize)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub kind: &'static str,
    pub purl: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpe: Option<String>,
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<String>,
}

/// Static metadata per known component.
pub struct Known {
    pub name: &'static str,
    pub kind: &'static str,
    /// CPE vendor:product
    pub cpe: Option<(&'static str, &'static str)>,
    /// Git repository used for OSV `GIT` ecosystem queries.
    pub repo: &'static str,
    /// Oldest version still considered maintained (offline baseline).
    pub baseline: &'static str,
    pub baseline_note: &'static str,
}

/// Date the offline baseline table was last reviewed.
pub const BASELINE_DATE: &str = "2026-12";

pub static KNOWN: &[Known] = &[
    Known {
        name: "busybox",
        kind: "application",
        cpe: Some(("busybox", "busybox")),
        repo: "https://git.busybox.net/busybox",
        baseline: "1.36.0",
        baseline_note: "1.36.0 (2023-01)",
    },
    Known {
        name: "openssl",
        kind: "library",
        cpe: Some(("openssl", "openssl")),
        repo: "https://github.com/openssl/openssl",
        baseline: "3.5.0",
        baseline_note: "3.5 LTS; 1.x, 3.0-3.4 are end-of-life",
    },
    Known {
        name: "dropbear",
        kind: "application",
        cpe: Some(("dropbear_ssh_project", "dropbear_ssh")),
        repo: "https://github.com/mkj/dropbear",
        baseline: "2022.83",
        baseline_note: "2022.83",
    },
    Known {
        name: "openssh",
        kind: "application",
        cpe: Some(("openbsd", "openssh")),
        repo: "https://github.com/openssh/openssh-portable",
        baseline: "9.0",
        baseline_note: "9.0 (2022-04)",
    },
    Known {
        name: "glibc",
        kind: "library",
        cpe: Some(("gnu", "glibc")),
        repo: "https://sourceware.org/git/glibc.git",
        baseline: "2.35",
        baseline_note: "2.35 (2022-02)",
    },
    Known {
        name: "uclibc",
        kind: "library",
        cpe: Some(("uclibc", "uclibc")),
        repo: "https://git.busybox.net/uClibc",
        baseline: "1.0.0",
        baseline_note: "original uClibc is unmaintained since 2012; use uClibc-ng",
    },
    Known {
        name: "uclibc-ng",
        kind: "library",
        cpe: Some(("uclibc-ng_project", "uclibc-ng")),
        repo: "https://github.com/wbx-github/uclibc-ng",
        baseline: "1.0.45",
        baseline_note: "1.0.45 (2024-01)",
    },
    Known {
        name: "musl",
        kind: "library",
        cpe: Some(("musl-libc", "musl")),
        repo: "https://git.musl-libc.org/git/musl",
        baseline: "1.2.0",
        baseline_note: "1.2.0 (time64)",
    },
    Known {
        name: "linux",
        kind: "operating-system",
        cpe: Some(("linux", "linux_kernel")),
        repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
        baseline: "5.10",
        baseline_note: "oldest maintained LTS series 5.10",
    },
    Known {
        name: "lighttpd",
        kind: "application",
        cpe: Some(("lighttpd", "lighttpd")),
        repo: "https://git.lighttpd.net/lighttpd/lighttpd1.4.git",
        baseline: "1.4.65",
        baseline_note: "1.4.65 (2022-06)",
    },
    Known {
        name: "dnsmasq",
        kind: "application",
        cpe: Some(("thekelleys", "dnsmasq")),
        repo: "https://thekelleys.org.uk/git/dnsmasq.git",
        baseline: "2.90",
        baseline_note: "2.90 (2024-02, KeyTrap fix)",
    },
    Known {
        name: "curl",
        kind: "library",
        cpe: Some(("haxx", "curl")),
        repo: "https://github.com/curl/curl",
        baseline: "8.0.0",
        baseline_note: "8.0.0 (2023-03)",
    },
    Known {
        name: "u-boot",
        kind: "firmware",
        cpe: Some(("denx", "u-boot")),
        repo: "https://github.com/u-boot/u-boot",
        baseline: "2022.07",
        baseline_note: "2022.07 (NFS/squashfs CVE fixes)",
    },
    Known {
        name: "libupnp",
        kind: "library",
        cpe: Some(("pupnp_project", "pupnp")),
        repo: "https://github.com/pupnp/pupnp",
        baseline: "1.14.0",
        baseline_note: "1.14.0 (2020-08)",
    },
];

pub fn known(name: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.name == name)
}

struct ContentPattern {
    name: &'static str,
    re: BytesRegex,
}

static CONTENT: LazyLock<Vec<ContentPattern>> = LazyLock::new(|| {
    let p = |name, re: &str| ContentPattern {
        name,
        re: BytesRegex::new(re).unwrap(),
    };
    vec![
        p("busybox", r"BusyBox v(\d+\.\d+(?:\.\d+)?)"),
        p(
            "openssl",
            r"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-[a-z]+)?\s+\d{1,2} [A-Z][a-z]{2} \d{4}",
        ),
        p(
            "dropbear",
            r"(?:dropbear_|Dropbear (?:sshd |SSH |server )?v)(20\d\d\.\d+)",
        ),
        p("openssh", r"OpenSSH_(\d+\.\d+(?:p\d+)?)"),
        p(
            "glibc",
            r"GNU C Library [^\n\x00]{0,80}?version (\d+\.\d+(?:\.\d+)?)",
        ),
        p(
            "musl",
            r"musl libc \([^)\n]{1,20}\)\nVersion (\d+\.\d+\.\d+)",
        ),
        p("linux", r"Linux version (\d+\.\d+\.\d+)"),
        p("linux", r"vermagic=(\d+\.\d+\.\d+)"),
        p("lighttpd", r"lighttpd/(\d+\.\d+\.\d+)"),
        p(
            "dnsmasq",
            r"(?:dnsmasq-|Dnsmasq version )(\d+\.\d+(?:\.\d+)?)",
        ),
        p("curl", r"libcurl/(\d+\.\d+\.\d+)"),
        p("curl", r"curl (\d+\.\d+\.\d+) \("),
        p("libupnp", r"Portable SDK for UPnP devices/(\d+\.\d+\.\d+)"),
        p("u-boot", r"U-Boot (20\d\d\.\d\d(?:\.\d+)?)(?:-rc\d+)?[ -]"),
    ]
});

static UCLIBC_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:ld-uClibc|libuClibc)-(\d+\.\d+\.\d+(?:\.\d+)?)\.so").unwrap()
});
static GLIBC_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:libc|ld)-(2\.\d+(?:\.\d+)?)\.so$").unwrap());
static MODULES_DIR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/lib/modules/(\d+\.\d+\.\d+)[^/]*(?:/|$)").unwrap());

/// Version information that can be read from the path alone (works for
/// directories and symlinks too).
pub fn from_path(rel: &str) -> Option<Hit> {
    let name = file_name(rel);
    if let Some(c) = UCLIBC_FILE.captures(name) {
        let v = c[1].to_string();
        let comp = if version_lt(&v, "1.0.0") {
            "uclibc"
        } else {
            "uclibc-ng"
        };
        return Some(Hit {
            name: comp,
            version: v,
            path: rel.into(),
        });
    }
    if let Some(c) = GLIBC_FILE.captures(name) {
        return Some(Hit {
            name: "glibc",
            version: c[1].to_string(),
            path: rel.into(),
        });
    }
    if let Some(c) = MODULES_DIR.captures(rel) {
        if rel.matches('/').count() == 3 {
            return Some(Hit {
                name: "linux",
                version: c[1].to_string(),
                path: rel.into(),
            });
        }
    }
    None
}

/// Version strings embedded in binaries.
pub fn detect(ctx: &FileCtx) -> Vec<Hit> {
    let name = file_name(ctx.rel);
    // Uncompressed kernel images (Image, vmlinux) are not always ELF.
    if !ctx.is_elf && !name.contains("Image") && !name.starts_with("vmlinu") {
        return Vec::new();
    }
    detect_bytes(ctx.rel, ctx.data)
}

/// Run every version pattern over arbitrary bytes (rootfs file or raw image).
pub fn detect_bytes(rel: &str, data: &[u8]) -> Vec<Hit> {
    let mut hits = Vec::new();
    for p in CONTENT.iter() {
        if hits.iter().any(|h: &Hit| h.name == p.name) {
            continue;
        }
        if let Some(c) = p.re.captures(data) {
            hits.push(Hit {
                name: p.name,
                version: String::from_utf8_lossy(&c[1]).to_string(),
                path: rel.to_string(),
            });
        }
    }
    hits
}

/// Merge hits into a sorted, de-duplicated component list.
pub fn aggregate(hits: Vec<Hit>) -> Vec<Component> {
    let mut map: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for h in hits {
        map.entry((h.name.to_string(), h.version))
            .or_default()
            .push(h.path);
    }
    map.into_iter()
        .map(|((name, version), mut paths)| {
            paths.sort();
            paths.dedup();
            let k = known(&name);
            Component {
                purl: format!("pkg:generic/{name}@{version}"),
                cpe: k.and_then(|k| k.cpe).map(|(vendor, product)| {
                    format!("cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*").replacen(
                        ":a:linux:",
                        ":o:linux:",
                        1,
                    )
                }),
                kind: k.map(|k| k.kind).unwrap_or("library"),
                name,
                version,
                paths,
                vulnerabilities: Vec::new(),
            }
        })
        .collect()
}

/// COMP-001: compare against the offline baseline.
pub fn baseline_findings(components: &[Component]) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in components {
        let Some(k) = known(&c.name) else { continue };
        if version_lt(&c.version, k.baseline) {
            out.push(
                Finding::new(
                    "COMP-001",
                    c.paths.first().cloned().unwrap_or_default(),
                    format!(
                        "{} {} is older than the {BASELINE_DATE} baseline ({}); run with --osv for CVE data",
                        c.name, c.version, k.baseline_note
                    ),
                )
                .evidence(format!("{} {}", c.name, c.version)),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf_with(s: &[u8]) -> Vec<u8> {
        let mut v = b"\x7fELF\x01\x01\x01\x00".to_vec();
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(s);
        v.push(0);
        v
    }

    fn detect_one(rel: &str, s: &[u8]) -> Vec<(String, String)> {
        let data = elf_with(s);
        let ctx = FileCtx::new(rel, &data);
        detect(&ctx)
            .into_iter()
            .map(|h| (h.name.to_string(), h.version))
            .collect()
    }

    #[test]
    fn detects_common_version_strings() {
        let cases: &[(&[u8], &str, &str)] = &[
            (
                b"BusyBox v1.24.1 (2019-01-01 00:00:00 CST) multi-call binary.",
                "busybox",
                "1.24.1",
            ),
            (b"OpenSSL 1.0.2k  26 Jan 2017", "openssl", "1.0.2k"),
            (b"SSH-2.0-dropbear_2019.78", "dropbear", "2019.78"),
            (b"OpenSSH_7.4p1, OpenSSL 1.0.2k-fips", "openssh", "7.4p1"),
            (
                b"GNU C Library (Ubuntu GLIBC 2.31-0ubuntu9) stable release version 2.31.",
                "glibc",
                "2.31",
            ),
            (
                b"musl libc (mipsel)\nVersion 1.1.24\nDynamic Program Loader",
                "musl",
                "1.1.24",
            ),
            (
                b"vermagic=4.14.180 SMP preempt mod_unload MIPS32_R2 32BIT ",
                "linux",
                "4.14.180",
            ),
            (b"Server: lighttpd/1.4.45", "lighttpd", "1.4.45"),
            (b"Dnsmasq version 2.80  Copyright (c)", "dnsmasq", "2.80"),
            (b"libcurl/7.64.0 OpenSSL/1.1.1", "curl", "7.64.0"),
            (
                b"Linux/2.6 UPnP/1.0 Portable SDK for UPnP devices/1.6.19",
                "libupnp",
                "1.6.19",
            ),
            (
                b"U-Boot 2016.11-g1234abcd (Jan 01 2020 - 00:00:00)",
                "u-boot",
                "2016.11",
            ),
        ];
        for (s, name, ver) in cases {
            let got = detect_one("/bin/x", s);
            assert!(
                got.contains(&(name.to_string(), ver.to_string())),
                "{name}: {got:?}"
            );
        }
    }

    #[test]
    fn non_elf_text_is_not_scanned_for_versions() {
        let ctx = FileCtx::new("/usr/share/doc/README", b"BusyBox v1.2.3 docs");
        assert!(detect(&ctx).is_empty());
    }

    #[test]
    fn versions_from_paths() {
        let h = from_path("/lib/libuClibc-0.9.33.2.so").unwrap();
        assert_eq!((h.name, h.version.as_str()), ("uclibc", "0.9.33.2"));
        let h = from_path("/lib/ld-uClibc-1.0.31.so").unwrap();
        assert_eq!(h.name, "uclibc-ng");
        let h = from_path("/lib/libc-2.27.so").unwrap();
        assert_eq!((h.name, h.version.as_str()), ("glibc", "2.27"));
        let h = from_path("/lib/modules/3.10.14").unwrap();
        assert_eq!((h.name, h.version.as_str()), ("linux", "3.10.14"));
        assert!(from_path("/lib/modules/3.10.14/kernel/x.ko").is_none());
    }

    #[test]
    fn aggregation_and_baseline() {
        let hits = vec![
            Hit {
                name: "openssl",
                version: "1.0.2k".into(),
                path: "/lib/libcrypto.so.1.0.0".into(),
            },
            Hit {
                name: "openssl",
                version: "1.0.2k".into(),
                path: "/lib/libssl.so.1.0.0".into(),
            },
            Hit {
                name: "curl",
                version: "8.11.0".into(),
                path: "/usr/lib/libcurl.so.4".into(),
            },
            Hit {
                name: "linux",
                version: "4.9.0".into(),
                path: "/lib/modules/4.9.0".into(),
            },
        ];
        let comps = aggregate(hits);
        assert_eq!(comps.len(), 3);
        let ossl = comps.iter().find(|c| c.name == "openssl").unwrap();
        assert_eq!(ossl.paths.len(), 2);
        assert_eq!(ossl.purl, "pkg:generic/openssl@1.0.2k");
        assert_eq!(
            ossl.cpe.as_deref(),
            Some("cpe:2.3:a:openssl:openssl:1.0.2k:*:*:*:*:*:*:*")
        );
        let linux = comps.iter().find(|c| c.name == "linux").unwrap();
        assert!(linux
            .cpe
            .as_ref()
            .unwrap()
            .starts_with("cpe:2.3:o:linux:linux_kernel:"));
        let f = baseline_findings(&comps);
        let names: Vec<_> = f.iter().map(|f| f.evidence.clone().unwrap()).collect();
        assert_eq!(names, vec!["linux 4.9.0", "openssl 1.0.2k"]);
    }
}
