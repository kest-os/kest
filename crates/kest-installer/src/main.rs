#![forbid(unsafe_code)]

use std::process::ExitCode;

use kest_installer::plan_ab_layout;

const USAGE: &str = "\
Usage: kest-install [--plan <size-gib>] [--help]

Plans and verifies Kest OS UEFI GPT + A/B EROFS + /data NVMe partition layouts.
";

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
        let guid = [
            0x4b, 0x45, 0x53, 0x54, 0x54, 0x20, 0x4f, 0x53, 0x80, 0x01, 0x54, 0x20, 0x00, 0x00,
            0x00, 0x01,
        ];
        match plan_ab_layout(bytes, guid) {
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
    eprint!("{USAGE}");
    ExitCode::from(2)
}
