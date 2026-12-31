#![forbid(unsafe_code)]

use kest_installer::{
    ALIGN_SECTORS, ESP_BYTES, InstallRequest, MIN_DISK_BYTES, PartitionKind, SYSTEM_SLOT_BYTES,
    encode_gpt_image, execute_install, plan_ab_layout, validate_gpt_header,
};
use kest_pal::{SimPal, Storage};
use kest_proto::Error;
use kest_store::{AbStore, Slot, sha256};

const DISK_GUID: [u8; 16] = [
    0x4b, 0x45, 0x53, 0x54, 0x01, 0x02, 0x03, 0x04, 0x80, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

#[test]
fn gpt_ab_layout_alignment_bounds_and_crc32_validation() {
    // 256 GiB NVMe (typical Dell Latitude 5420 SSD)
    let nvme_bytes = 256u64 * 1024 * 1024 * 1024;
    let plan = plan_ab_layout(nvme_bytes, DISK_GUID).unwrap();
    assert_eq!(plan.partitions.len(), 4);
    assert_eq!(plan.partitions[0].kind, PartitionKind::EfiSystem);
    assert_eq!(plan.partitions[0].size_bytes(), ESP_BYTES);
    assert_eq!(plan.partitions[1].kind, PartitionKind::KestSysA);
    assert_eq!(plan.partitions[1].size_bytes(), SYSTEM_SLOT_BYTES);
    assert_eq!(plan.partitions[2].kind, PartitionKind::KestSysB);
    assert_eq!(plan.partitions[2].size_bytes(), SYSTEM_SLOT_BYTES);
    assert_eq!(plan.partitions[3].kind, PartitionKind::KestData);

    for p in &plan.partitions {
        assert!(p.start_lba.is_multiple_of(ALIGN_SECTORS));
        assert!(p.start_lba >= plan.first_usable_lba);
        assert!(p.end_lba <= plan.last_usable_lba);
    }
    for pair in plan.partitions.windows(2) {
        assert!(pair[0].end_lba < pair[1].start_lba);
    }

    let img = encode_gpt_image(&plan).unwrap();
    assert_eq!(img.protective_mbr[510], 0x55);
    assert_eq!(img.protective_mbr[511], 0xAA);
    assert_eq!(img.protective_mbr[450], 0xEE);
    validate_gpt_header(&img.primary_header, &img.partition_entries).unwrap();
    validate_gpt_header(&img.backup_header, &img.partition_entries).unwrap();

    // Flipping a single bit in header or partition entries fails CRC-32 with CorruptFrame.
    let mut bad_hdr = img.primary_header;
    bad_hdr[60] ^= 0x01;
    assert_eq!(
        validate_gpt_header(&bad_hdr, &img.partition_entries),
        Err(Error::CorruptFrame)
    );
    let mut bad_entries = img.partition_entries.clone();
    bad_entries[5] ^= 0x80;
    assert_eq!(
        validate_gpt_header(&img.primary_header, &bad_entries),
        Err(Error::CorruptFrame)
    );

    // Undersized disk rejected.
    assert_eq!(
        plan_ab_layout(MIN_DISK_BYTES - 512, DISK_GUID),
        Err(Error::InvalidInput)
    );
}

#[test]
fn install_dry_run_safety_sha256_check_and_ab_persistence() {
    let mut pal = SimPal::new(42);
    let sys_img = b"KEST-EROFS-SYSTEM-SLOT-A-V1-PAYLOAD";
    let digest = sha256(sys_img);

    // 1. Source == target rejected.
    let bad_same = InstallRequest {
        source_device: "/dev/nvme0n1",
        target_device: "/dev/nvme0n1",
        target_size_bytes: 16 * 1024 * 1024 * 1024,
        disk_guid: DISK_GUID,
        system_image: sys_img,
        expected_sha256: digest,
        dry_run: true,
    };
    assert_eq!(
        execute_install(
            &mut pal,
            &bad_same,
            "/data/state/ab.meta",
            "/data/state/sys"
        ),
        Err(Error::InvalidInput)
    );

    // 2. Bad SHA-256 rejected with CorruptFrame.
    let mut wrong_sha = digest;
    wrong_sha[0] ^= 0xff;
    let bad_sha = InstallRequest {
        source_device: "/dev/sda",
        target_device: "/dev/nvme0n1",
        target_size_bytes: 16 * 1024 * 1024 * 1024,
        disk_guid: DISK_GUID,
        system_image: sys_img,
        expected_sha256: wrong_sha,
        dry_run: false,
    };
    assert_eq!(
        execute_install(&mut pal, &bad_sha, "/data/state/ab.meta", "/data/state/sys"),
        Err(Error::CorruptFrame)
    );

    // 3. Dry run performs zero mutations.
    let dry = InstallRequest {
        source_device: "/dev/sda",
        target_device: "/dev/nvme0n1",
        target_size_bytes: 16 * 1024 * 1024 * 1024,
        disk_guid: DISK_GUID,
        system_image: sys_img,
        expected_sha256: digest,
        dry_run: true,
    };
    let dry_rep =
        execute_install(&mut pal, &dry, "/data/state/ab.meta", "/data/state/sys").unwrap();
    assert!(dry_rep.dry_run);
    assert!(!pal.exists("/data/state/ab.meta.gpt").unwrap());

    // 4. Real install writes GPT + Slot A EROFS + healthy AbStore metadata surviving power cut.
    let real = InstallRequest {
        dry_run: false,
        ..dry
    };
    let rep = execute_install(&mut pal, &real, "/data/state/ab.meta", "/data/state/sys").unwrap();
    assert!(!rep.dry_run);
    assert_eq!(rep.active_slot, Slot::A);
    assert!(pal.exists("/data/state/ab.meta.gpt").unwrap());

    // Power cut and verify AbStore recovers healthy Slot A.
    pal.power_cut();
    let ab = AbStore::open(&pal, "/data/state/ab.meta", "/data/state/sys").unwrap();
    assert_eq!(ab.active_healthy(), Some(Slot::A));
}

#[test]
fn disk_install_copies_partitions_expands_data_and_verifies_mirrored_gpt() {
    use kest_installer::{
        DiskInstallRequest, GPT_ARRAY_SECTORS, PartitionSpec, SECTOR_SIZE, install_disk,
        parse_gpt_table,
    };

    // Build a compact 6 MiB synthetic live-USB GPT disk image in SimPal with 4 1-MiB partitions.
    let src_bytes: usize = 6 * 1024 * 1024;
    let dst_bytes: usize = 8 * 1024 * 1024;
    let total_src_sectors = (src_bytes as u64) / SECTOR_SIZE;
    let src_plan = kest_installer::DiskPlan {
        total_sectors: total_src_sectors,
        first_usable_lba: 2 + GPT_ARRAY_SECTORS,
        last_usable_lba: total_src_sectors - 1 - GPT_ARRAY_SECTORS - 1,
        disk_guid: DISK_GUID,
        partitions: vec![
            PartitionSpec {
                kind: PartitionKind::EfiSystem,
                name: String::from("KEST_ESP"),
                start_lba: ALIGN_SECTORS,
                end_lba: 2 * ALIGN_SECTORS - 1,
                part_guid: [1; 16],
            },
            PartitionSpec {
                kind: PartitionKind::KestSysA,
                name: String::from("KEST_SYS_A"),
                start_lba: 2 * ALIGN_SECTORS,
                end_lba: 3 * ALIGN_SECTORS - 1,
                part_guid: [2; 16],
            },
            PartitionSpec {
                kind: PartitionKind::KestSysB,
                name: String::from("KEST_SYS_B"),
                start_lba: 3 * ALIGN_SECTORS,
                end_lba: 4 * ALIGN_SECTORS - 1,
                part_guid: [3; 16],
            },
            PartitionSpec {
                kind: PartitionKind::KestData,
                name: String::from("KEST_DATA"),
                start_lba: 4 * ALIGN_SECTORS,
                end_lba: 5 * ALIGN_SECTORS - 1,
                part_guid: [4; 16],
            },
        ],
    };
    let src_gpt = encode_gpt_image(&src_plan).unwrap();
    let mut src_img = vec![0u8; src_bytes];
    src_img[0..512].copy_from_slice(&src_gpt.protective_mbr);
    src_img[512..1024].copy_from_slice(&src_gpt.primary_header);
    src_img[1024..1024 + src_gpt.partition_entries.len()]
        .copy_from_slice(&src_gpt.partition_entries);
    // Stamp distinctive patterns into ESP, Slot A, and Data partitions.
    let esp_off = (ALIGN_SECTORS * SECTOR_SIZE) as usize;
    let sys_a_off = (2 * ALIGN_SECTORS * SECTOR_SIZE) as usize;
    let data_off = (4 * ALIGN_SECTORS * SECTOR_SIZE) as usize;
    src_img[esp_off..esp_off + 12].copy_from_slice(b"KEST-ESP-UKI");
    src_img[sys_a_off..sys_a_off + 14].copy_from_slice(b"KEST-EROFS-SL1");
    src_img[data_off..data_off + 14].copy_from_slice(b"KEST-EXT4-DATA");
    let expected_sys_a_sha = sha256(&src_img[sys_a_off..sys_a_off + 1024 * 1024]);

    let mut pal = SimPal::new(99);
    pal.write_atomic("/dev/vda", &src_img).unwrap();
    pal.write_atomic("/dev/vdb", &vec![0u8; dst_bytes]).unwrap();

    // Reject source == target and partition-of-source targets.
    let same = DiskInstallRequest {
        source_device: "/dev/vda",
        target_device: "/dev/vda",
        target_disk_guid: DISK_GUID,
        dry_run: false,
    };
    assert_eq!(install_disk(&mut pal, &same), Err(Error::InvalidInput));
    let part_of_src = DiskInstallRequest {
        source_device: "/dev/vda",
        target_device: "/dev/vda4",
        target_disk_guid: DISK_GUID,
        dry_run: false,
    };
    assert_eq!(
        install_disk(&mut pal, &part_of_src),
        Err(Error::InvalidInput)
    );

    // Dry run makes zero writes.
    let dry = DiskInstallRequest {
        source_device: "/dev/vda",
        target_device: "/dev/vdb",
        target_disk_guid: DISK_GUID,
        dry_run: true,
    };
    let dry_rep = install_disk(&mut pal, &dry).unwrap();
    assert!(dry_rep.dry_run);
    assert_eq!(dry_rep.bytes_copied, 0);
    let mut check_zero = [0u8; 512];
    pal.block_read_at("/dev/vdb", 0, &mut check_zero).unwrap();
    assert_eq!(check_zero, [0u8; 512]);

    // Real install copies partitions, expands KEST_DATA from 1 MiB to 3 MiB, and verifies GPT.
    let real = DiskInstallRequest {
        dry_run: false,
        ..dry
    };
    let rep = install_disk(&mut pal, &real).unwrap();
    assert!(rep.gpt_verified);
    assert_eq!(rep.sys_a_sha256, expected_sys_a_sha);
    assert_eq!(rep.bytes_copied, 3 * 1024 * 1024);
    assert_eq!(rep.plan.partitions[3].size_bytes(), 3 * 1024 * 1024);

    // Survives abrupt power_cut because install_disk calls block_sync().
    pal.power_cut();
    let mut hdr = [0u8; 512];
    let mut entries = vec![0u8; 128 * 128];
    pal.block_read_at("/dev/vdb", 512, &mut hdr).unwrap();
    pal.block_read_at("/dev/vdb", 1024, &mut entries).unwrap();
    let parsed = parse_gpt_table(&hdr, &entries).unwrap();
    assert_eq!(parsed.partitions.len(), 4);
    let mut tag = [0u8; 12];
    pal.block_read_at("/dev/vdb", esp_off as u64, &mut tag)
        .unwrap();
    assert_eq!(&tag, b"KEST-ESP-UKI");
}
