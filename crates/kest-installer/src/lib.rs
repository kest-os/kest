#![forbid(unsafe_code)]

//! Safe, deterministic UEFI GPT + A/B EROFS + persistent `/data` NVMe installer.

pub mod gpt;
pub mod install;

pub use gpt::{
    ALIGN_SECTORS, DiskPlan, ESP_BYTES, GPT_SIGNATURE, GptImage, MIN_DISK_BYTES, PartitionKind,
    PartitionSpec, SECTOR_SIZE, SYSTEM_SLOT_BYTES, build_protective_mbr, encode_gpt_image,
    plan_ab_layout, validate_gpt_header,
};
pub use install::{InstallReport, InstallRequest, execute_install};
