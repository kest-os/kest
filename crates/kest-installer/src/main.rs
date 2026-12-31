#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use kest_installer::{DiskInstallRequest, SECTOR_SIZE, install_disk, plan_ab_layout};
use kest_pal::LinuxPal;

const USAGE: &str = "\
Usage:
  kest-install --plan <size-gib>
  kest-install --install <target-dev> --source <source-dev> [--dry-run] [--yes]
  kest-install --help

Plans and installs Kest OS UEFI GPT + A/B EROFS + persistent /data onto NVMe/disk targets.
";

const DEFAULT_TARGET_GUID: [u8; 16] = [
    0x4b, 0x45, 0x53, 0x54, 0x54, 0x20, 0x4f, 0x53, 0x80, 0x01, 0x54, 0x20, 0x00, 0x00, 0x00, 0x01,
];

fn hex_sha(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    if args.len() == 2 && args[0] == "--plan" {
        let Ok(gib) = args[1].parse::<u64>() else {
            eprintln!("error: invalid size in GiB: {}", args[1]);
            return ExitCode::from(2);
        };
        let bytes = gib.saturating_mul(1024 * 1024 * 1024);
        match plan_ab_layout(bytes, DEFAULT_TARGET_GUID) {
            Ok(plan) => {
                println!(
                    "Disk: {} GiB ({} sectors, usable {}..={})",
                    gib, plan.total_sectors, plan.first_usable_lba, plan.last_usable_lba
                );
                for (i, p) in plan.partitions.iter().enumerate() {
                    println!(
                        "  p{}: {:10} LBA {:10}..={:<10} ({} MiB)",
                        i + 1,
                        p.name,
                        p.start_lba,
                        p.end_lba,
                        p.size_bytes() / (1024 * 1024)
                    );
                }
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("error: cannot plan layout: {err:?}");
                return ExitCode::from(1);
            }
        }
    }

    let mut target: Option<String> = None;
    let mut source: Option<String> = None;
    let mut dry_run = false;
    let mut yes = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--install" if i + 1 < args.len() && target.is_none() => {
                target = Some(args[i + 1].clone());
                i += 2;
            }
            "--source" if i + 1 < args.len() && source.is_none() => {
                source = Some(args[i + 1].clone());
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--yes" => {
                yes = true;
                i += 1;
            }
            _ => {
                eprint!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    let (Some(tgt), Some(src)) = (target, source) else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };
    if !dry_run && !yes {
        eprintln!("error: refusing to overwrite {tgt} without --yes (or pass --dry-run)");
        return ExitCode::from(2);
    }

    let mut pal = LinuxPal::new(PathBuf::from("/"));
    let req = DiskInstallRequest {
        source_device: &src,
        target_device: &tgt,
        target_disk_guid: DEFAULT_TARGET_GUID,
        dry_run,
    };
    match install_disk(&mut pal, &req) {
        Ok(rep) => {
            let size_mib = (rep.plan.total_sectors * SECTOR_SIZE) / (1024 * 1024);
            let copied_mib = rep.bytes_copied / (1024 * 1024);
            if rep.dry_run {
                println!(
                    "INSTALL_DRY_RUN target={tgt} source={src} size_mib={size_mib} partitions={}",
                    rep.plan.partitions.len()
                );
            } else {
                println!(
                    "INSTALL_OK target={tgt} size_mib={size_mib} copied_mib={copied_mib} sys_a_sha256={} gpt_verified={}",
                    hex_sha(&rep.sys_a_sha256),
                    rep.gpt_verified
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: install failed: {err:?}");
            ExitCode::from(1)
        }
    }
}
