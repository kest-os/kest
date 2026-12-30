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
