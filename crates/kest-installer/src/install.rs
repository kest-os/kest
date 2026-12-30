//! Safe A/B NVMe installation workflow with SHA-256 verification and `--dry-run` mode.

use kest_pal::Storage;
use kest_proto::{Error, Result};
use kest_store::{AbStore, SHA256_LEN, Slot, sha256};

use crate::gpt::{DiskPlan, encode_gpt_image, plan_ab_layout};

/// Inputs to [`execute_install`].
#[derive(Clone, Debug)]
pub struct InstallRequest<'a> {
    pub source_device: &'a str,
    pub target_device: &'a str,
    pub target_size_bytes: u64,
    pub disk_guid: [u8; 16],
    pub system_image: &'a [u8],
    pub expected_sha256: [u8; SHA256_LEN],
    pub dry_run: bool,
}

/// Verified outcome of [`execute_install`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReport {
    pub plan: DiskPlan,
    pub system_sha256: [u8; SHA256_LEN],
    pub dry_run: bool,
    pub active_slot: Slot,
}

/// Plan, verify, and (unless `dry_run`) atomically commit Kest OS A/B layout and Slot A metadata.
pub fn execute_install<P: Storage>(
    pal: &mut P,
    req: &InstallRequest<'_>,
    ab_meta_path: &str,
    ab_img_prefix: &str,
) -> Result<InstallReport> {
    if req.source_device.is_empty()
        || req.target_device.is_empty()
        || req.source_device == req.target_device
    {
        return Err(Error::InvalidInput);
    }
    if req.system_image.is_empty() {
        return Err(Error::InvalidInput);
    }

    let actual_sha = sha256(req.system_image);
    if actual_sha != req.expected_sha256 {
        return Err(Error::CorruptFrame);
    }

    let plan = plan_ab_layout(req.target_size_bytes, req.disk_guid)?;
    let gpt = encode_gpt_image(&plan)?;

    if req.dry_run {
        return Ok(InstallReport {
            plan,
            system_sha256: actual_sha,
            dry_run: true,
            active_slot: Slot::A,
        });
    }

    // Persist verified GPT image header/entries record and initialize A/B Slot A healthy.
    let gpt_path = format!("{ab_meta_path}.gpt");
    let mut gpt_blob = Vec::with_capacity(512 + 512 + gpt.partition_entries.len() + 512);
    gpt_blob.extend_from_slice(&gpt.protective_mbr);
    gpt_blob.extend_from_slice(&gpt.primary_header);
    gpt_blob.extend_from_slice(&gpt.partition_entries);
    gpt_blob.extend_from_slice(&gpt.backup_header);
    pal.write_atomic(&gpt_path, &gpt_blob)?;

    let mut ab = AbStore::open(pal, ab_meta_path, ab_img_prefix)?;
    pal.write_atomic(ab.image_slot_path(Slot::A), req.system_image)?;
    ab.init_healthy(
        pal,
        Slot::A,
        1,
        req.system_image.len() as u64,
        actual_sha,
        actual_sha,
    )?;

    Ok(InstallReport {
        plan,
        system_sha256: actual_sha,
        dry_run: false,
        active_slot: Slot::A,
    })
}
