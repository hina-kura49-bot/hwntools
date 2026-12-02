//! SVC-*: debug and remote-access services started at boot, UART consoles.

use super::FileCtx;
use crate::finding::{Finding, Severity};
use crate::util::{extension, file_name, numbered_lines, strip_shell_comment};
use regex::bytes::Regex as BytesRegex;
use regex::Regex;
use std::sync::LazyLock;

/// Is this file part of the boot/service configuration?
pub fn is_init_file(rel: &str, data: &[u8]) -> bool {
    let name = file_name(rel);
    if rel.contains("/init.d/")
        || rel.contains("/rc.d/")
        || rel.contains("/xinetd.d/")
        || rel.starts_with("/etc/init/")
        || name == "inittab"
        || name == "inetd.conf"
        || name.starts_with("rc.")
        || name == "rcS"
        || name == "rc"
        || name == "init.sh"
        || name == "boot.sh"
        || name == "startup.sh"
    {
        return true;
    }
    if matches!(
        extension(rel).as_deref(),
        Some("service" | "socket" | "conf")
    ) && rel.contains("/systemd/")
    {
        return true;
    }
    // Vendor startup scripts commonly live directly under /etc or /etc_ro.
    (rel.starts_with("/etc/") || rel.starts_with("/etc_ro/") || rel.starts_with("/usr/etc/"))
        && data.starts_with(b"#!")
}

struct Daemon {
    rule: &'static str,
    re: Regex,
    label: &'static str,
}

static DAEMONS: LazyLock<Vec<Daemon>> = LazyLock::new(|| {
    let d = |rule, pat: &str, label| Daemon {
        rule,
        re: Regex::new(&format!(r#"(?:^|[\s/;&|'"(=])(?:{pat})(?:$|[\s;&|'")])"#)).unwrap(),
        label,
    };
    vec![
        d("SVC-001", "telnetd|utelnetd|in\\.telnetd", "telnet daemon"),
        d("SVC-002", "dropbear|sshd", "SSH daemon"),
        d("SVC-003", "adbd", "adbd"),
        d("SVC-004", "gdbserver", "gdbserver"),
    ]
});

static BIND_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:\bnc|\bnetcat|\bncat)\b[^|;&]*\s-l+[^|;&]*\s-e\s*/bin/(?:ba|a)?sh|\bsocat\b[^|;&]*(?:TCP-LISTEN|tcp-l)[^|;&]*EXEC:\s*/bin/(?:ba|a)?sh|telnetd[^|;&]*-l\s*/bin/(?:ba|a)?sh"#,
    )
    .unwrap()
});

/// Commands that mention a daemon without starting it.
const NON_LAUNCH_PREFIXES: &[&str] = &[
    "killall", "pkill", "kill", "pidof", "pgrep", "which", "test", "[", "[[", "if", "elif", "rm",
    "chmod", "chown", "echo", "printf", "grep", "ps", "stop", "case", "logger", "ln", "cp", "mv",
    "touch", "local", "return", "while", "until", "type", "command", "mkdir", "cat", "sed",
    "install", "basename", "dirname", "readlink", "uci",
];

fn segment_launches(segment: &str) -> bool {
    let seg = segment.trim();
    if seg.is_empty() || seg.ends_with(')') && !seg.contains(' ') {
        return false; // case labels like `telnetd)`
    }
    let first = seg.split_whitespace().next().unwrap_or("");
    let first_base = first.rsplit('/').next().unwrap_or(first);
    if NON_LAUNCH_PREFIXES.contains(&first_base) {
        return false;
    }
    if seg.contains("start-stop-daemon") && (seg.contains(" -K") || seg.contains("--stop")) {
        return false;
    }
    true
}

fn split_segments(line: &str) -> impl Iterator<Item = &str> {
    line.split(['|', ';', '&'])
}

/// busybox / sysvinit inittab: `id:runlevels:action:process`.
fn check_inittab_line(rel: &str, no: usize, line: &str, out: &mut Vec<Finding>) {
    let parts: Vec<&str> = line.splitn(4, ':').collect();
    if parts.len() != 4 {
        return;
    }
    let (id, action, process) = (parts[0].trim(), parts[2].trim(), parts[3].trim());
    let serial = id.is_empty()
        || id.starts_with("tty")
        || id == "console"
        || id.starts_with("S")
        || id.starts_with("T");
    if !serial || !matches!(action, "respawn" | "askfirst" | "once" | "wait" | "sysinit") {
        return;
    }
    let proc_l = process.trim_start_matches('-');
    let direct_shell = ["/bin/sh", "/bin/ash", "/bin/bash", "/bin/hush", "sh"]
        .iter()
        .any(|s| proc_l == *s || proc_l.starts_with(&format!("{s} ")));
    let autologin = autologin_cmd(process);
    if direct_shell || autologin {
        let tty = if id.is_empty() { "console" } else { id };
        out.push(
            Finding::new(
                "SVC-006",
                rel,
                format!("inittab spawns a shell without authentication on {tty} ({action})"),
            )
            .line(no)
            .evidence(line),
        );
    }
}

fn autologin_cmd(cmd: &str) -> bool {
    let getty = cmd.contains("getty");
    (getty
        && (cmd.contains("--autologin")
            || cmd.contains(" -a root")
            || cmd.contains("-l /bin/sh")
            || cmd.contains("-n -l")))
        || cmd.contains("login -f root")
}

pub fn check(ctx: &FileCtx, out: &mut Vec<Finding>) {
    if !ctx.is_text {
        check_bootargs_file(ctx, out);
        return;
    }
    if is_init_file(ctx.rel, ctx.data) {
        check_init_file(ctx, out);
    }
    check_bootargs_file(ctx, out);
}

fn check_init_file(ctx: &FileCtx, out: &mut Vec<Finding>) {
    let text = ctx.text();
    let is_inittab = file_name(ctx.rel) == "inittab";
    let is_systemd = ctx.rel.contains("/systemd/");
    let mut reported: Vec<&str> = Vec::new();
    for (no, raw) in numbered_lines(&text) {
        let line = strip_shell_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if is_inittab {
            check_inittab_line(ctx.rel, no, line, out);
        }
        if is_systemd && line.starts_with("ExecStart") && autologin_cmd(line) {
            out.push(
                Finding::new("SVC-006", ctx.rel, "getty unit configured with autologin")
                    .line(no)
                    .evidence(line),
            );
        }
        if BIND_SHELL.is_match(line) {
            let msg = if line.contains("telnetd") {
                "telnetd started with a shell instead of login (no authentication)"
            } else {
                "listener that executes a shell"
            };
            out.push(
                Finding::new("SVC-005", ctx.rel, msg)
                    .line(no)
                    .evidence(line),
            );
            continue;
        }
        if is_systemd && !line.starts_with("ExecStart") {
            continue;
        }
        for d in DAEMONS.iter() {
            if reported.contains(&d.rule) {
                continue;
            }
            let launched = split_segments(line).any(|s| d.re.is_match(s) && segment_launches(s));
            if launched {
                reported.push(d.rule);
                out.push(
                    Finding::new(
                        d.rule,
                        ctx.rel,
                        format!("{} started from boot configuration", d.label),
                    )
                    .line(no)
                    .evidence(line),
                );
            }
        }
    }
}

static CONSOLE_ARG: LazyLock<BytesRegex> = LazyLock::new(|| {
    BytesRegex::new(
        r"console=(tty(?:S|AMA|MSM|HSL|HS|mxc|PS|SAC|LP|O|MV|GS|SC|FIQ)\d+)[^\x00\n\r]{0,200}",
    )
    .unwrap()
});

fn wants_bootargs_scan(rel: &str, is_elf: bool) -> bool {
    if is_elf {
        return false;
    }
    let name = file_name(rel).to_ascii_lowercase();
    rel.starts_with("/boot/")
        || name.contains("cmdline")
        || name.contains("uenv")
        || name.contains("bootargs")
        || name.contains("u-boot")
        || name.contains("uboot")
        || name.ends_with(".env")
        || name == "boot.scr"
        || matches!(
            extension(rel).as_deref(),
            Some("dtb" | "dtbo" | "its" | "itb" | "fit")
        )
}

/// Scan arbitrary bytes for kernel `console=` boot arguments. Used for rootfs
/// files and for raw firmware images.
pub fn scan_bootargs(rel: &str, data: &[u8], text_lines: bool) -> Option<Finding> {
    let m = CONSOLE_ARG.captures(data)?;
    let whole = m.get(0).unwrap();
    // Extend backwards to the start of the argument string for context.
    let start = data[..whole.start()]
        .iter()
        .rposition(|&b| b == 0 || b == b'\n' || b == b'"')
        .map(|p| p + 1)
        .unwrap_or(0)
        .max(whole.start().saturating_sub(200));
    let ctx_bytes = &data[start..whole.end()];
    let snippet: String = String::from_utf8_lossy(ctx_bytes)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let tty = String::from_utf8_lossy(&m[1]).to_string();
    let mut f = Finding::new(
        "SVC-007",
        rel,
        format!("kernel console enabled on serial port {tty}"),
    )
    .evidence(snippet.clone());
    if text_lines {
        let line = data[..whole.start()]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1;
        f = f.line(line);
    } else {
        f.message
            .push_str(&format!(" (offset 0x{:x})", whole.start()));
    }
    let padded = format!(" {snippet} ");
    if padded.contains("init=/bin/sh")
        || padded.contains("init=/bin/ash")
        || padded.contains(" single ")
        || padded.contains("rd.break")
    {
        f = f.severity(Severity::High);
        f.message
            .push_str("; boot arguments also drop to a shell / single-user mode");
    }
    Some(f)
}

fn check_bootargs_file(ctx: &FileCtx, out: &mut Vec<Finding>) {
    if wants_bootargs_scan(ctx.rel, ctx.is_elf) {
        if let Some(f) = scan_bootargs(ctx.rel, ctx.data, ctx.is_text) {
            out.push(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let ctx = FileCtx::new(rel, content.as_bytes());
        let mut out = Vec::new();
        check(&ctx, &mut out);
        out
    }

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id).collect()
    }

    #[test]
    fn telnetd_in_rcs_is_reported_with_line() {
        let f = run(
            "/etc/init.d/rcS",
            "#!/bin/sh\nmount -a\n/usr/sbin/telnetd -l /bin/login &\n",
        );
        assert_eq!(ids(&f), vec!["SVC-001"]);
        assert_eq!(f[0].line, Some(3));
    }

    #[test]
    fn killing_or_testing_a_daemon_is_not_a_launch() {
        let f = run(
            "/etc/init.d/S50telnet",
            "#!/bin/sh\n# telnetd is started by default\nkillall telnetd\n[ -x /usr/sbin/telnetd ] || exit 0\necho telnetd stopped\nmkdir -p /var/run/sshd\nPIDFILE=/var/run/dropbear.pid\n",
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn dropbear_adbd_gdbserver_detected() {
        let f = run(
            "/etc/rc.d/rc.local",
            "dropbear -R -p 22\nstart-stop-daemon -S -x /sbin/adbd\ngdbserver :1234 /usr/bin/app &\n",
        );
        assert_eq!(ids(&f), vec!["SVC-002", "SVC-003", "SVC-004"]);
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn inetd_and_systemd_units() {
        let f = run(
            "/etc/inetd.conf",
            "telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n",
        );
        assert_eq!(ids(&f), vec!["SVC-001"]);
        let f = run(
            "/lib/systemd/system/adbd.service",
            "[Unit]\nDescription=adbd\n[Service]\nExecStart=/usr/bin/adbd\n",
        );
        assert_eq!(ids(&f), vec!["SVC-003"]);
        assert_eq!(f[0].line, Some(4));
    }

    #[test]
    fn bind_shell_is_critical() {
        let f = run(
            "/etc/init.d/S99debug",
            "#!/bin/sh\nbusybox nc -ll -p 4444 -e /bin/sh &\n",
        );
        assert_eq!(ids(&f), vec!["SVC-005"]);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn inittab_serial_shell_and_autologin() {
        let f = run(
            "/etc/inittab",
            "::sysinit:/etc/init.d/rcS\nttyS0::respawn:-/bin/sh\n",
        );
        assert_eq!(ids(&f), vec!["SVC-006"]);
        assert_eq!(f[0].line, Some(2));
        let f = run(
            "/etc/inittab",
            "T0:23:respawn:/sbin/getty -n -l /bin/sh -L ttyS0 115200 vt100\n",
        );
        assert_eq!(ids(&f), vec!["SVC-006"]);
        let f = run(
            "/etc/inittab",
            "T0:23:respawn:/sbin/getty -L ttyS0 115200 vt100\n",
        );
        assert!(
            f.is_empty(),
            "authenticated getty must not be flagged: {f:?}"
        );
    }

    #[test]
    fn systemd_serial_getty_autologin() {
        let f = run(
            "/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf",
            "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %I 115200 linux\n",
        );
        assert_eq!(ids(&f), vec!["SVC-006"]);
    }

    #[test]
    fn bootargs_console_detection() {
        let f = run(
            "/boot/uEnv.txt",
            "bootdelay=1\nbootargs=console=ttyS0,115200 root=/dev/mtdblock2 rootfstype=squashfs\n",
        );
        assert_eq!(ids(&f), vec!["SVC-007"]);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].line, Some(2));
        let f = run("/proc_cmdline", "console=ttyAMA0 init=/bin/sh\n");
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn bootargs_in_binary_blob_reports_offset() {
        let mut blob = vec![0xd0, 0x0d, 0xfe, 0xed, 0, 0];
        blob.extend_from_slice(b"console=ttyMSM0,115200n8 androidboot.hardware=qcom\0");
        let f = scan_bootargs("image.bin", &blob, false).unwrap();
        assert!(f.message.contains("ttyMSM0"));
        assert!(f.message.contains("offset 0x6"));
    }

    #[test]
    fn ordinary_scripts_outside_init_are_ignored() {
        let f = run("/usr/bin/helper.sh", "#!/bin/sh\ntelnetd &\n");
        assert!(f.is_empty());
    }
}
