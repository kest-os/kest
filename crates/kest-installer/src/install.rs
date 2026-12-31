//! Safe A/B NVMe installation workflow with SHA-256 verification and `--dry-run` mode.

use kest_pal::Storage;
use kest_proto::{Error, Result};
use kest_store::{AbStore, SHA256_LEN, Sha256, Slot, sha256};

use crate::gpt::{
    DiskPlan, GPT_ARRAY_SECTORS, GPT_ENTRY_COUNT, GPT_ENTRY_SIZE, PartitionKind, SECTOR_SIZE,
    encode_gpt_image, parse_gpt_table, plan_ab_layout, plan_target_from_source,
    validate_gpt_header,
};

const COPY_CHUNK_BYTES: usize = 1024 * 1024; // 1 MiB streaming buffer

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

/// Inputs to live block-device installation [`install_disk`].
#[derive(Clone, Debug)]
pub struct DiskInstallRequest<'a> {
    pub source_device: &'a str,
    pub target_device: &'a str,
    pub target_disk_guid: [u8; 16],
    pub dry_run: bool,
}

/// Verified outcome of [`install_disk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskInstallReport {
    pub plan: DiskPlan,
    pub bytes_copied: u64,
    pub sys_a_sha256: [u8; SHA256_LEN],
    pub gpt_verified: bool,
    pub dry_run: bool,
}

fn copy_partition_stream<P: Storage>(
    pal: &mut P,
    src_dev: &str,
    dst_dev: &str,
    src_off: u64,
    dst_off: u64,
    total_bytes: u64,
    mut hasher: Option<&mut Sha256>,
) -> Result<()> {
    let mut buf = vec![0u8; COPY_CHUNK_BYTES];
    let mut done: u64 = 0;
    while done < total_bytes {
        let step = (total_bytes - done).min(buf.len() as u64) as usize;
        pal.block_read_at(src_dev, src_off + done, &mut buf[..step])?;
        if let Some(h) = hasher.as_deref_mut() {
            h.update(&buf[..step]);
        }
        pal.block_write_at(dst_dev, dst_off + done, &buf[..step])?;
        done += step as u64;
    }
    Ok(())
}

/// Install Kest OS from a verified UEFI GPT live source disk (`source_device`) onto a target
/// block device or disk image (`target_device`), writing partitions, mirrored CRC-32 GPT headers,
/// protective MBR (last, for crash-safe activation), `fsync` + `BLKRRPART`, and read-back proof.
pub fn install_disk<P: Storage>(
    pal: &mut P,
    req: &DiskInstallRequest<'_>,
) -> Result<DiskInstallReport> {
    if req.source_device.is_empty() || req.target_device.is_empty() {
        return Err(Error::InvalidInput);
    }
    let src_canon = pal.canonical_location(req.source_device)?;
    let dst_canon = pal.canonical_location(req.target_device)?;
    let is_partition_of = |whole: &str, part: &str| {
        part.strip_prefix(whole).is_some_and(|rest| {
            !rest.is_empty()
                && (rest.bytes().all(|b| b.is_ascii_digit())
                    || rest
                        .strip_prefix('p')
                        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())))
        })
    };
    if src_canon == dst_canon
        || is_partition_of(&src_canon, &dst_canon)
        || is_partition_of(&dst_canon, &src_canon)
    {
        return Err(Error::InvalidInput);
    }

    let src_size = pal.block_size(req.source_device)?;
    let dst_size = pal.block_size(req.target_device)?;
    let entries_len = (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as usize;
    if src_size < (2 + GPT_ARRAY_SECTORS) * SECTOR_SIZE {
        return Err(Error::CorruptFrame);
    }

    let mut src_hdr = [0u8; 512];
    let mut src_entries = vec![0u8; entries_len];
    pal.block_read_at(req.source_device, SECTOR_SIZE, &mut src_hdr)?;
    pal.block_read_at(req.source_device, 2 * SECTOR_SIZE, &mut src_entries)?;
    let src_plan = parse_gpt_table(&src_hdr, &src_entries)?;
    for p in &src_plan.partitions {
        let end_byte = p
            .end_lba
            .checked_add(1)
            .and_then(|s| s.checked_mul(SECTOR_SIZE))
            .ok_or(Error::CorruptFrame)?;
        if end_byte > src_size {
            return Err(Error::CorruptFrame);
        }
    }

    let target_plan = plan_target_from_source(dst_size, req.target_disk_guid, &src_plan)?;
    let gpt = encode_gpt_image(&target_plan)?;

    if req.dry_run {
        return Ok(DiskInstallReport {
            plan: target_plan,
            bytes_copied: 0,
            sys_a_sha256: [0; SHA256_LEN],
            gpt_verified: false,
            dry_run: true,
        });
    }

    let find_src = |k: PartitionKind| {
        src_plan
            .partitions
            .iter()
            .find(|p| p.kind == k)
            .ok_or(Error::CorruptFrame)
    };
    let find_dst = |k: PartitionKind| {
        target_plan
            .partitions
            .iter()
            .find(|p| p.kind == k)
            .ok_or(Error::CorruptFrame)
    };

    let (src_esp, dst_esp) = (
        find_src(PartitionKind::EfiSystem)?,
        find_dst(PartitionKind::EfiSystem)?,
    );
    let (src_a, dst_a) = (
        find_src(PartitionKind::KestSysA)?,
        find_dst(PartitionKind::KestSysA)?,
    );
    let dst_b = find_dst(PartitionKind::KestSysB)?;
    let (src_data, dst_data) = (
        find_src(PartitionKind::KestData)?,
        find_dst(PartitionKind::KestData)?,
    );

    // 0. Invalidate any pre-existing MBR/GPT headers first so interrupted installs never boot stale tables.
    pal.block_write_at(req.target_device, 0, &[0u8; 1024])?;
    pal.block_sync(req.target_device)?;

    // 1. Stream-copy ESP, System Slot A (computing SHA-256), clear Slot B superblock, copy /data.
    copy_partition_stream(
        pal,
        req.source_device,
        req.target_device,
        src_esp.start_lba * SECTOR_SIZE,
        dst_esp.start_lba * SECTOR_SIZE,
        src_esp.size_bytes(),
        None,
    )?;

    let mut sys_a_hasher = Sha256::new();
    copy_partition_stream(
        pal,
        req.source_device,
        req.target_device,
        src_a.start_lba * SECTOR_SIZE,
        dst_a.start_lba * SECTOR_SIZE,
        src_a.size_bytes(),
        Some(&mut sys_a_hasher),
    )?;
    let sys_a_sha256 = sys_a_hasher.finalize();

    let wipe_len = dst_b.size_bytes().min(COPY_CHUNK_BYTES as u64) as usize;
    let zeros = vec![0u8; wipe_len];
    pal.block_write_at(req.target_device, dst_b.start_lba * SECTOR_SIZE, &zeros)?;

    copy_partition_stream(
        pal,
        req.source_device,
        req.target_device,
        src_data.start_lba * SECTOR_SIZE,
        dst_data.start_lba * SECTOR_SIZE,
        src_data.size_bytes(),
        None,
    )?;

    // 2. Write mirrored GPT structures, flush durability barrier, then activate LBA 0 MBR last.
    let last_lba = target_plan.total_sectors - 1;
    let backup_entries_off = (last_lba - GPT_ARRAY_SECTORS) * SECTOR_SIZE;
    let backup_hdr_off = last_lba * SECTOR_SIZE;
    pal.block_write_at(
        req.target_device,
        backup_entries_off,
        &gpt.partition_entries,
    )?;
    pal.block_write_at(req.target_device, backup_hdr_off, &gpt.backup_header)?;
    pal.block_write_at(req.target_device, 2 * SECTOR_SIZE, &gpt.partition_entries)?;
    pal.block_write_at(req.target_device, SECTOR_SIZE, &gpt.primary_header)?;
    pal.block_sync(req.target_device)?;
    pal.block_write_at(req.target_device, 0, &gpt.protective_mbr)?;
    pal.block_sync(req.target_device)?;

    // 3. Exact byte-for-byte read-back + CRC-32 verification of MBR and mirrored GPT tables.
    let mut rb_mbr = [0u8; 512];
    let mut rb_pri = [0u8; 512];
    let mut rb_bak = [0u8; 512];
    let mut rb_pri_entries = vec![0u8; entries_len];
    let mut rb_bak_entries = vec![0u8; entries_len];
    pal.block_read_at(req.target_device, 0, &mut rb_mbr)?;
    pal.block_read_at(req.target_device, SECTOR_SIZE, &mut rb_pri)?;
    pal.block_read_at(req.target_device, 2 * SECTOR_SIZE, &mut rb_pri_entries)?;
    pal.block_read_at(req.target_device, backup_entries_off, &mut rb_bak_entries)?;
    pal.block_read_at(req.target_device, backup_hdr_off, &mut rb_bak)?;
    if rb_mbr != gpt.protective_mbr
        || rb_pri != gpt.primary_header
        || rb_bak != gpt.backup_header
        || rb_pri_entries != gpt.partition_entries
        || rb_bak_entries != gpt.partition_entries
    {
        return Err(Error::CorruptFrame);
    }
    validate_gpt_header(&rb_pri, &rb_pri_entries)?;
    validate_gpt_header(&rb_bak, &rb_bak_entries)?;

    let bytes_copied = src_esp.size_bytes() + src_a.size_bytes() + src_data.size_bytes();
    Ok(DiskInstallReport {
        plan: target_plan,
        bytes_copied,
        sys_a_sha256,
        gpt_verified: true,
        dry_run: false,
    })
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
