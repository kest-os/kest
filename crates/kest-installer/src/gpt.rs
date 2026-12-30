//! Pure-Rust UEFI GPT partition layout planner and CRC-32 encoder/validator.

use kest_proto::{Error, Result, crc32};

pub const SECTOR_SIZE: u64 = 512;
pub const ALIGN_SECTORS: u64 = 2048; // 1 MiB alignment
pub const GPT_ENTRY_COUNT: u32 = 128;
pub const GPT_ENTRY_SIZE: u32 = 128;
pub const GPT_HEADER_SIZE: u32 = 92;
pub const GPT_ARRAY_SECTORS: u64 = 32; // 128 * 128 / 512
pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";
pub const GPT_REVISION_1_0: u32 = 0x0001_0000;

pub const ESP_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const SYSTEM_SLOT_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB per A/B slot
pub const MIN_DISK_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB minimum

/// UEFI EFI System Partition Type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`, mixed-endian).
pub const GUID_EFI_SYSTEM: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

/// Linux Filesystem Data Partition Type GUID (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`, mixed-endian).
pub const GUID_LINUX_FS: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];

/// Logical Kest OS partition role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PartitionKind {
    EfiSystem,
    KestSysA,
    KestSysB,
    KestData,
}

impl PartitionKind {
    pub const fn type_guid(self) -> [u8; 16] {
        match self {
            Self::EfiSystem => GUID_EFI_SYSTEM,
            Self::KestSysA | Self::KestSysB | Self::KestData => GUID_LINUX_FS,
        }
    }

    pub const fn default_name(self) -> &'static str {
        match self {
            Self::EfiSystem => "KEST_ESP",
            Self::KestSysA => "KEST_SYS_A",
            Self::KestSysB => "KEST_SYS_B",
            Self::KestData => "KEST_DATA",
        }
    }
}

/// Single planned GPT partition entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionSpec {
    pub kind: PartitionKind,
    pub name: String,
    pub start_lba: u64,
    pub end_lba: u64,
    pub part_guid: [u8; 16],
}

impl PartitionSpec {
    pub const fn sectors(&self) -> u64 {
        self.end_lba - self.start_lba + 1
    }

    pub const fn size_bytes(&self) -> u64 {
        self.sectors() * SECTOR_SIZE
    }
}

/// Complete validated GPT disk plan for Kest A/B installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskPlan {
    pub total_sectors: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub partitions: Vec<PartitionSpec>,
}

/// Encoded protective MBR + primary & backup GPT headers and partition entry array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptImage {
    pub protective_mbr: [u8; 512],
    pub primary_header: [u8; 512],
    pub partition_entries: Vec<u8>,
    pub backup_header: [u8; 512],
}

fn derive_part_guid(disk_guid: [u8; 16], idx: u8) -> [u8; 16] {
    let mut g = disk_guid;
    g[0] = g[0].wrapping_add(idx + 1);
    g[15] ^= idx.wrapping_mul(0x3d).wrapping_add(0x11);
    g
}

/// Plan a 1 MiB-aligned UEFI GPT layout (`ESP` + `KEST_SYS_A` + `KEST_SYS_B` + `KEST_DATA`).
pub fn plan_ab_layout(disk_bytes: u64, disk_guid: [u8; 16]) -> Result<DiskPlan> {
    if disk_bytes < MIN_DISK_BYTES || !disk_bytes.is_multiple_of(SECTOR_SIZE) {
        return Err(Error::InvalidInput);
    }
    let total_sectors = disk_bytes / SECTOR_SIZE;
    let first_usable_lba = 2 + GPT_ARRAY_SECTORS; // LBA 34
    let last_usable_lba = total_sectors
        .checked_sub(1 + GPT_ARRAY_SECTORS + 1)
        .ok_or(Error::InvalidInput)?;

    let esp_sectors = ESP_BYTES / SECTOR_SIZE;
    let sys_sectors = SYSTEM_SLOT_BYTES / SECTOR_SIZE;

    let esp_start = ALIGN_SECTORS;
    let esp_end = esp_start + esp_sectors - 1;

    let sys_a_start = esp_end + 1;
    let sys_a_end = sys_a_start + sys_sectors - 1;

    let sys_b_start = sys_a_end + 1;
    let sys_b_end = sys_b_start + sys_sectors - 1;

    let data_start = sys_b_end + 1;
    // Align data end down to 1 MiB boundary inside last_usable_lba.
    let data_end_aligned = ((last_usable_lba + 1) / ALIGN_SECTORS) * ALIGN_SECTORS - 1;
    if data_start >= data_end_aligned || data_end_aligned > last_usable_lba {
        return Err(Error::InvalidInput);
    }

    let specs = [
        (PartitionKind::EfiSystem, esp_start, esp_end),
        (PartitionKind::KestSysA, sys_a_start, sys_a_end),
        (PartitionKind::KestSysB, sys_b_start, sys_b_end),
        (PartitionKind::KestData, data_start, data_end_aligned),
    ];

    let mut partitions = Vec::with_capacity(4);
    for (idx, (kind, start_lba, end_lba)) in specs.into_iter().enumerate() {
        if start_lba < first_usable_lba
            || end_lba > last_usable_lba
            || start_lba > end_lba
            || !start_lba.is_multiple_of(ALIGN_SECTORS)
        {
            return Err(Error::InvalidInput);
        }
        partitions.push(PartitionSpec {
            kind,
            name: kind.default_name().to_owned(),
            start_lba,
            end_lba,
            part_guid: derive_part_guid(disk_guid, idx as u8),
        });
    }

    Ok(DiskPlan {
        total_sectors,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        partitions,
    })
}

/// Build a 512-byte UEFI protective MBR (`0xEE` partition + `0x55AA` boot signature).
pub fn build_protective_mbr(total_sectors: u64) -> [u8; 512] {
    let mut mbr = [0u8; 512];
    let p = &mut mbr[446..462];
    p[0] = 0x00; // non-bootable
    p[1..4].copy_from_slice(&[0x00, 0x02, 0x00]); // starting CHS
    p[4] = 0xEE; // GPT protective partition
    p[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]); // ending CHS
    p[8..12].copy_from_slice(&1u32.to_le_bytes()); // starting LBA = 1
    let size_lba = total_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    p[12..16].copy_from_slice(&size_lba.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

fn encode_partition_entries(partitions: &[PartitionSpec]) -> Result<Vec<u8>> {
    if partitions.len() > GPT_ENTRY_COUNT as usize {
        return Err(Error::InvalidInput);
    }
    let total_bytes = (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as usize;
    let mut buf = vec![0u8; total_bytes];
    for (i, part) in partitions.iter().enumerate() {
        let base = i * (GPT_ENTRY_SIZE as usize);
        let entry = &mut buf[base..base + (GPT_ENTRY_SIZE as usize)];
        entry[0..16].copy_from_slice(&part.kind.type_guid());
        entry[16..32].copy_from_slice(&part.part_guid);
        entry[32..40].copy_from_slice(&part.start_lba.to_le_bytes());
        entry[40..48].copy_from_slice(&part.end_lba.to_le_bytes());
        // UTF-16LE partition name (max 36 UTF-16 code units in bytes 56..128).
        for (j, unit) in part.name.encode_utf16().take(36).enumerate() {
            let off = 56 + j * 2;
            entry[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    Ok(buf)
}

fn build_gpt_header(
    plan: &DiskPlan,
    my_lba: u64,
    alternate_lba: u64,
    entries_lba: u64,
    entries_crc32: u32,
) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(&GPT_SIGNATURE);
    hdr[8..12].copy_from_slice(&GPT_REVISION_1_0.to_le_bytes());
    hdr[12..16].copy_from_slice(&GPT_HEADER_SIZE.to_le_bytes());
    // bytes 16..20 = header CRC32 (filled after computing)
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&plan.first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&plan.last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(&plan.disk_guid);
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&GPT_ENTRY_COUNT.to_le_bytes());
    hdr[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc32.to_le_bytes());

    let hdr_crc = crc32(&hdr[..GPT_HEADER_SIZE as usize]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    hdr
}

/// Encode protective MBR + primary & backup GPT headers + partition entry array.
pub fn encode_gpt_image(plan: &DiskPlan) -> Result<GptImage> {
    let partition_entries = encode_partition_entries(&plan.partitions)?;
    let entries_crc = crc32(&partition_entries);
    let last_lba = plan.total_sectors - 1;
    let backup_entries_lba = last_lba - GPT_ARRAY_SECTORS;

    let primary_header = build_gpt_header(plan, 1, last_lba, 2, entries_crc);
    let backup_header = build_gpt_header(plan, last_lba, 1, backup_entries_lba, entries_crc);
    let protective_mbr = build_protective_mbr(plan.total_sectors);

    validate_gpt_header(&primary_header, &partition_entries)?;
    validate_gpt_header(&backup_header, &partition_entries)?;

    Ok(GptImage {
        protective_mbr,
        primary_header,
        partition_entries,
        backup_header,
    })
}

/// Strictly verify a GPT header's `"EFI PART"` signature, header CRC-32, and entries CRC-32.
pub fn validate_gpt_header(header: &[u8; 512], entries: &[u8]) -> Result<()> {
    if header[0..8] != GPT_SIGNATURE {
        return Err(Error::CorruptFrame);
    }
    let hdr_size = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    if hdr_size != GPT_HEADER_SIZE {
        return Err(Error::CorruptFrame);
    }
    let recorded_hdr_crc = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    let mut scratch = [0u8; GPT_HEADER_SIZE as usize];
    scratch.copy_from_slice(&header[..GPT_HEADER_SIZE as usize]);
    scratch[16..20].fill(0);
    if crc32(&scratch) != recorded_hdr_crc {
        return Err(Error::CorruptFrame);
    }
    let recorded_entries_crc = u32::from_le_bytes([header[88], header[89], header[90], header[91]]);
    if crc32(entries) != recorded_entries_crc {
        return Err(Error::CorruptFrame);
    }
    Ok(())
}
