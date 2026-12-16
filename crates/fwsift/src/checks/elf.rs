//! ELF-*: binary hardening flags per ELF file (via goblin).

use super::FileCtx;
use crate::finding::{Finding, Severity, Sink};
use goblin::elf::dynamic::{DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1};
use goblin::elf::header::{ET_DYN, ET_EXEC};
use goblin::elf::program_header::{PF_X, PT_GNU_RELRO, PT_GNU_STACK};
use goblin::elf::Elf;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Relro {
    None,
    Partial,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ElfKind {
    Executable,
    Library,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hardening {
    pub kind: ElfKind,
    pub nx: bool,
    /// `None` for shared libraries, where PIE does not apply.
    pub pie: Option<bool>,
    pub relro: Relro,
    /// `None` when it cannot be determined (static and stripped).
    pub canary: Option<bool>,
    pub stripped: bool,
    pub rpath: Vec<String>,
}

const CANARY_SYMBOLS: &[&str] = &[
    "__stack_chk_fail",
    "__stack_chk_guard",
    "__stack_chk_fail_local",
    "__intel_security_cookie",
];

/// Analyse an ELF image. Returns `None` for relocatable objects (kernel
/// modules, `.o`) and unparsable files.
pub fn analyze(data: &[u8]) -> Option<Hardening> {
    let elf = Elf::parse(data).ok()?;
    let e_type = elf.header.e_type;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return None;
    }

    let gnu_stack = elf
        .program_headers
        .iter()
        .find(|ph| ph.p_type == PT_GNU_STACK);
    let nx = matches!(gnu_stack, Some(ph) if ph.p_flags & PF_X == 0);

    let dyns: Vec<(u64, u64)> = elf
        .dynamic
        .as_ref()
        .map(|d| d.dyns.iter().map(|d| (d.d_tag, d.d_val)).collect())
        .unwrap_or_default();
    let flag = |tag: u64| dyns.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
    let flags = flag(DT_FLAGS).unwrap_or(0);
    let flags_1 = flag(DT_FLAGS_1).unwrap_or(0);

    let (kind, pie) = if e_type == ET_EXEC {
        (ElfKind::Executable, Some(false))
    } else if elf.interpreter.is_some() || flags_1 & DF_1_PIE != 0 {
        (ElfKind::Executable, Some(true))
    } else {
        (ElfKind::Library, None)
    };

    let has_relro = elf
        .program_headers
        .iter()
        .any(|ph| ph.p_type == PT_GNU_RELRO);
    let bind_now =
        flag(DT_BIND_NOW).is_some() || flags & DF_BIND_NOW != 0 || flags_1 & DF_1_NOW != 0;
    let relro = match (has_relro, bind_now) {
        (false, _) => Relro::None,
        (true, false) => Relro::Partial,
        (true, true) => Relro::Full,
    };

    let stripped = !elf
        .section_headers
        .iter()
        .any(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".symtab"));

    let in_dynsyms = elf.dynsyms.iter().any(|s| {
        elf.dynstrtab
            .get_at(s.st_name)
            .is_some_and(|n| CANARY_SYMBOLS.contains(&n))
    });
    let in_syms = elf.syms.iter().any(|s| {
        elf.strtab
            .get_at(s.st_name)
            .is_some_and(|n| CANARY_SYMBOLS.contains(&n))
    });
    let canary = if in_dynsyms || in_syms {
        Some(true)
    } else if elf.dynamic.is_none() && stripped {
        None // static + stripped: cannot tell
    } else {
        Some(false)
    };

    let mut rpath: Vec<String> = elf.rpaths.iter().map(|s| s.to_string()).collect();
    rpath.extend(elf.runpaths.iter().map(|s| s.to_string()));

    Some(Hardening {
        kind,
        nx,
        pie,
        relro,
        canary,
        stripped,
        rpath,
    })
}

/// An RPATH entry that an unprivileged user could plausibly control.
fn insecure_rpath(path: &str) -> bool {
    path.split(':').any(|p| {
        p.is_empty()
            || p == "."
            || (!p.starts_with('/') && !p.starts_with("$ORIGIN") && !p.starts_with("${ORIGIN}"))
            || [
                "/tmp", "/var/tmp", "/dev/shm", "/mnt", "/media", "/home", "/data", "/var/run",
            ]
            .iter()
            .any(|w| p == *w || p.starts_with(&format!("{w}/")))
    })
}

pub fn findings_for(rel: &str, h: &Hardening, out: &mut Sink) {
    if !h.nx {
        out.push(Finding::new(
            "ELF-001",
            rel,
            "stack is executable (missing or RWX PT_GNU_STACK)",
        ));
    }
    if h.pie == Some(false) {
        out.push(Finding::new(
            "ELF-002",
            rel,
            "executable is not PIE (ET_EXEC)",
        ));
    }
    if h.relro == Relro::None {
        out.push(Finding::new("ELF-003", rel, "no PT_GNU_RELRO segment"));
    }
    if h.canary == Some(false) {
        out.push(Finding::new(
            "ELF-004",
            rel,
            "no __stack_chk_fail/__stack_chk_guard reference",
        ));
    }
    if !h.stripped {
        out.push(Finding::new(
            "ELF-005",
            rel,
            "symbol table (.symtab) present",
        ));
    }
    for rp in &h.rpath {
        let mut f =
            Finding::new("ELF-006", rel, format!("RPATH/RUNPATH is '{rp}'")).evidence(rp.clone());
        if insecure_rpath(rp) {
            f = f.severity(Severity::Medium);
            f.message.push_str(" (writable or relative location)");
        }
        out.push(f);
    }
}

pub fn check(ctx: &FileCtx, out: &mut Sink) -> Option<Hardening> {
    if !ctx.is_elf {
        return None;
    }
    let h = analyze(ctx.data)?;
    findings_for(ctx.rel, &h, out);
    Some(h)
}

/// Aggregate counters for the human report.
#[derive(Debug, Default, Clone, Serialize)]
pub struct HardeningStats {
    pub elf_files: usize,
    pub executables: usize,
    pub libraries: usize,
    pub nx: usize,
    pub pie: usize,
    pub relro_full: usize,
    pub relro_partial: usize,
    pub canary: usize,
    pub stripped: usize,
    pub rpath: usize,
}

impl HardeningStats {
    pub fn add(&mut self, h: &Hardening) {
        self.elf_files += 1;
        match h.kind {
            ElfKind::Executable => self.executables += 1,
            ElfKind::Library => self.libraries += 1,
        }
        self.nx += h.nx as usize;
        self.pie += (h.pie == Some(true)) as usize;
        self.relro_full += (h.relro == Relro::Full) as usize;
        self.relro_partial += (h.relro == Relro::Partial) as usize;
        self.canary += (h.canary == Some(true)) as usize;
        self.stripped += h.stripped as usize;
        self.rpath += !h.rpath.is_empty() as usize;
    }
}

/// Minimal hand-built ELF images for tests.
#[cfg(test)]
pub(crate) mod testelf {
    use goblin::elf::dynamic::{DT_NULL, DT_RPATH, DT_STRSZ, DT_STRTAB};
    use goblin::elf::program_header::{
        PF_R, PT_DYNAMIC, PT_GNU_RELRO, PT_GNU_STACK, PT_INTERP, PT_LOAD,
    };

    #[derive(Default)]
    pub struct Spec<'a> {
        pub e_type: u16,
        pub interp: Option<&'a str>,
        /// p_flags of PT_GNU_STACK, or None to omit the header.
        pub stack: Option<u32>,
        pub relro: bool,
        /// Extra dynamic entries (tag, value); a PT_DYNAMIC is emitted if
        /// this is non-empty or `rpath` is set.
        pub dynamic: Vec<(u64, u32)>,
        pub rpath: Option<&'a str>,
        /// Names placed in a .symtab section (makes the binary "not stripped").
        pub symtab: Vec<&'a str>,
    }

    fn u16le(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn u32le(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    /// Build a 32-bit little-endian ARM ELF. One PT_LOAD maps the whole file at
    /// vaddr 0 so dynamic-section addresses equal file offsets.
    pub fn build_spec(spec: &Spec) -> Vec<u8> {
        let want_dyn = !spec.dynamic.is_empty() || spec.rpath.is_some();
        let mut phdrs: Vec<(u32, u32, u32, u32)> = Vec::new(); // type, flags, off, size
        let nph = 1
            + spec.interp.is_some() as u32
            + want_dyn as u32
            + spec.stack.is_some() as u32
            + spec.relro as u32;
        let mut data: Vec<u8> = Vec::new();
        let base = 52 + nph * 32;
        let off = |data: &Vec<u8>| base + data.len() as u32;

        if let Some(interp) = spec.interp {
            let o = off(&data);
            data.extend_from_slice(interp.as_bytes());
            data.push(0);
            phdrs.push((PT_INTERP, PF_R, o, interp.len() as u32 + 1));
        }
        if want_dyn {
            let dynstr_off = off(&data);
            data.push(0);
            let rpath_idx = data.len() as u32 - (dynstr_off - base);
            if let Some(rp) = spec.rpath {
                data.extend_from_slice(rp.as_bytes());
                data.push(0);
            }
            let dynstr_size = off(&data) - dynstr_off;
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
            let dyn_off = off(&data);
            let mut entries: Vec<(u64, u32)> =
                vec![(DT_STRTAB, dynstr_off), (DT_STRSZ, dynstr_size)];
            if spec.rpath.is_some() {
                entries.push((DT_RPATH, rpath_idx));
            }
            entries.extend(spec.dynamic.iter().copied());
            entries.push((DT_NULL, 0));
            for (t, v) in &entries {
                u32le(&mut data, *t as u32);
                u32le(&mut data, *v);
            }
            phdrs.push((PT_DYNAMIC, PF_R, dyn_off, entries.len() as u32 * 8));
        }
        if let Some(flags) = spec.stack {
            phdrs.push((PT_GNU_STACK, flags, 0, 0));
        }
        if spec.relro {
            phdrs.push((PT_GNU_RELRO, PF_R, 0, 0));
        }

        // Sections: null, .symtab, .strtab, .shstrtab
        let mut shdrs: Vec<[u32; 10]> = Vec::new();
        let mut shstrndx = 0u16;
        if !spec.symtab.is_empty() {
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
            let strtab_off = off(&data);
            data.push(0);
            let mut name_idx = Vec::new();
            for n in &spec.symtab {
                name_idx.push(off(&data) - strtab_off);
                data.extend_from_slice(n.as_bytes());
                data.push(0);
            }
            let strtab_size = off(&data) - strtab_off;
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
            let symtab_off = off(&data);
            data.extend_from_slice(&[0u8; 16]);
            for idx in &name_idx {
                u32le(&mut data, *idx); // st_name
                u32le(&mut data, 0); // st_value
                u32le(&mut data, 0); // st_size
                data.push(0x12); // st_info: GLOBAL FUNC
                data.push(0); // st_other
                u16le(&mut data, 0); // st_shndx: UND
            }
            let symtab_size = off(&data) - symtab_off;
            let shstr_off = off(&data);
            data.extend_from_slice(b"\0.symtab\0.strtab\0.shstrtab\0");
            let shstr_size = off(&data) - shstr_off;
            shdrs.push([0; 10]);
            // name, type, flags, addr, offset, size, link, info, align, entsize
            shdrs.push([1, 2, 0, 0, symtab_off, symtab_size, 2, 1, 4, 16]);
            shdrs.push([9, 3, 0, 0, strtab_off, strtab_size, 0, 0, 1, 0]);
            shdrs.push([17, 3, 0, 0, shstr_off, shstr_size, 0, 0, 1, 0]);
            shstrndx = 3;
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
        }
        let shoff = if shdrs.is_empty() { 0 } else { off(&data) };
        let total = off(&data) + shdrs.len() as u32 * 40;

        let mut v = Vec::new();
        v.extend_from_slice(b"\x7fELF\x01\x01\x01\x00");
        v.extend_from_slice(&[0u8; 8]);
        u16le(&mut v, spec.e_type);
        u16le(&mut v, 40); // EM_ARM
        u32le(&mut v, 1);
        u32le(&mut v, 0x8000);
        u32le(&mut v, 52);
        u32le(&mut v, shoff);
        u32le(&mut v, 0x0500_0000);
        u16le(&mut v, 52);
        u16le(&mut v, 32);
        u16le(&mut v, nph as u16);
        u16le(&mut v, 40);
        u16le(&mut v, shdrs.len() as u16);
        u16le(&mut v, shstrndx);
        let mut all = vec![(PT_LOAD, 5u32, 0u32, total)];
        all.extend(phdrs);
        for (t, f, o, sz) in all {
            u32le(&mut v, t);
            u32le(&mut v, o); // p_offset
            u32le(&mut v, o); // p_vaddr
            u32le(&mut v, o); // p_paddr
            u32le(&mut v, sz); // p_filesz
            u32le(&mut v, sz); // p_memsz
            u32le(&mut v, f);
            u32le(&mut v, 4);
        }
        v.extend_from_slice(&data);
        for sh in shdrs {
            for x in sh {
                u32le(&mut v, x);
            }
        }
        v
    }

    /// Shorthand: ELF with only program headers `(p_type, p_flags)`.
    pub fn build(e_type: u16, phdrs: &[(u32, u32)]) -> Vec<u8> {
        build_spec(&Spec {
            e_type,
            stack: phdrs.iter().find(|p| p.0 == PT_GNU_STACK).map(|p| p.1),
            relro: phdrs.iter().any(|p| p.0 == PT_GNU_RELRO),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testelf::build;
    use super::*;
    use goblin::elf::program_header::{PF_R, PF_W};

    fn ids(rel: &str, data: &[u8]) -> Vec<&'static str> {
        let ctx = FileCtx::new(rel, data);
        let mut out = Sink::new();
        check(&ctx, &mut out);
        out.into_findings().iter().map(|f| f.rule_id).collect()
    }

    #[test]
    fn bare_et_exec_lacks_everything() {
        let elf = build(ET_EXEC, &[]);
        let h = analyze(&elf).unwrap();
        assert!(!h.nx);
        assert_eq!(h.pie, Some(false));
        assert_eq!(h.relro, Relro::None);
        assert!(h.stripped);
        // static + stripped => canary unknown, so ELF-004 is not emitted
        assert_eq!(h.canary, None);
        assert_eq!(ids("/bin/app", &elf), vec!["ELF-001", "ELF-002", "ELF-003"]);
    }

    #[test]
    fn nx_and_relro_segments_are_recognised() {
        let elf = build(
            ET_EXEC,
            &[(PT_GNU_STACK, PF_R | PF_W), (PT_GNU_RELRO, PF_R)],
        );
        let h = analyze(&elf).unwrap();
        assert!(h.nx);
        assert_eq!(h.relro, Relro::Partial);
        assert_eq!(ids("/bin/app", &elf), vec!["ELF-002"]);
    }

    #[test]
    fn executable_stack_flag() {
        let elf = build(ET_EXEC, &[(PT_GNU_STACK, PF_R | PF_W | PF_X)]);
        assert!(!analyze(&elf).unwrap().nx);
    }

    #[test]
    fn et_dyn_without_interpreter_is_a_library() {
        let elf = build(ET_DYN, &[(PT_GNU_STACK, PF_R | PF_W)]);
        let h = analyze(&elf).unwrap();
        assert_eq!(h.kind, ElfKind::Library);
        assert_eq!(h.pie, None);
    }

    #[test]
    fn relocatable_objects_are_skipped() {
        let elf = build(1, &[]); // ET_REL, e.g. a kernel module
        assert!(analyze(&elf).is_none());
        assert!(analyze(b"\x7fELFgarbage").is_none());
    }

    #[test]
    fn rpath_classification_and_findings() {
        assert!(insecure_rpath("/tmp/lib"));
        assert!(insecure_rpath("lib"));
        assert!(insecure_rpath("/usr/lib::/lib"));
        assert!(!insecure_rpath("$ORIGIN/../lib"));
        assert!(!insecure_rpath("/opt/vendor/lib"));
        let h = Hardening {
            kind: ElfKind::Executable,
            nx: true,
            pie: Some(true),
            relro: Relro::Full,
            canary: Some(true),
            stripped: false,
            rpath: vec!["/tmp/lib".into()],
        };
        let mut out = Sink::new();
        findings_for("/usr/bin/x", &h, &mut out);
        let out = out.into_findings();
        let got: Vec<_> = out.iter().map(|f| (f.rule_id, f.severity)).collect();
        assert_eq!(
            got,
            vec![("ELF-005", Severity::Info), ("ELF-006", Severity::Medium)]
        );
    }

    #[test]
    fn fully_hardened_pie_with_canary() {
        use super::testelf::{build_spec, Spec};
        let elf = build_spec(&Spec {
            e_type: ET_DYN,
            interp: Some("/lib/ld-musl-armhf.so.1"),
            stack: Some(PF_R | PF_W),
            relro: true,
            dynamic: vec![(DT_FLAGS, DF_BIND_NOW as u32)],
            symtab: vec!["main", "__stack_chk_fail"],
            ..Default::default()
        });
        let h = analyze(&elf).unwrap();
        assert_eq!(h.kind, ElfKind::Executable);
        assert_eq!(h.pie, Some(true));
        assert!(h.nx);
        assert_eq!(h.relro, Relro::Full);
        assert_eq!(h.canary, Some(true));
        assert!(!h.stripped);
        assert_eq!(ids("/usr/bin/good", &elf), vec!["ELF-005"]);
    }

    #[test]
    fn dynamic_binary_without_canary_and_with_rpath() {
        use super::testelf::{build_spec, Spec};
        let elf = build_spec(&Spec {
            e_type: ET_DYN,
            interp: Some("/lib/ld-uClibc.so.0"),
            stack: Some(PF_R | PF_W),
            relro: true,
            rpath: Some("/tmp/lib"),
            ..Default::default()
        });
        let h = analyze(&elf).unwrap();
        assert_eq!(h.relro, Relro::Partial);
        assert_eq!(h.canary, Some(false));
        assert_eq!(h.rpath, vec!["/tmp/lib".to_string()]);
        assert_eq!(ids("/usr/bin/weak", &elf), vec!["ELF-004", "ELF-006"]);
    }

    #[test]
    fn stats_accumulate() {
        let mut s = HardeningStats::default();
        s.add(&analyze(&build(ET_EXEC, &[(PT_GNU_STACK, PF_R)])).unwrap());
        s.add(&analyze(&build(ET_DYN, &[])).unwrap());
        assert_eq!(
            (s.elf_files, s.executables, s.libraries, s.nx),
            (2, 1, 1, 1)
        );
    }
}
