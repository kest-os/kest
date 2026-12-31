#![forbid(unsafe_code)]

//! Safe, deterministic UEFI GPT + A/B EROFS + persistent `/data` NVMe installer.

pub mod gpt;
pub mod install;

pub use gpt::{
    ALIGN_SECTORS, DiskPlan, ESP_BYTES, GPT_ARRAY_SECTORS, GPT_ENTRY_COUNT, GPT_ENTRY_SIZE,
    GPT_SIGNATURE, GptImage, MIN_DISK_BYTES, PartitionKind, PartitionSpec, SECTOR_SIZE,
    SYSTEM_SLOT_BYTES, build_protective_mbr, encode_gpt_image, parse_gpt_table, plan_ab_layout,
    plan_target_from_source, validate_gpt_header,
};
pub use install::{
    DiskInstallReport, DiskInstallRequest, InstallReport, InstallRequest, execute_install,
    install_disk,
};
