# Dell Latitude 5420 Bare-Metal HIL Verification Checklist

This checklist verifies Kest OS on the Tier-1 bare-metal reference laptop:
**Dell Latitude 5420** (11th Gen Intel Tiger Lake, Intel Iris Xe, Intel AX201/AX210 Wi-Fi 6 + Bluetooth, Intel SOF + Realtek HDA audio, I2C HID Precision touchpad, NVMe SSD, USB-C, ACPI S0ix `s2idle`).

---

## 1. Build & Flash the Bootable UEFI USB Image

```sh
./kest image --profile latitude5420
# Verify SHA-256 matches .cache/kest/kest-latitude5420.img.sha256
sudo dd if=.cache/kest/kest-latitude5420.img of=/dev/sdX bs=4M status=progress conv=fsync
```

## 2. BIOS / UEFI Pre-Flight (Dell Latitude 5420)
- [ ] Boot mode set to **UEFI** (no Legacy Option ROMs).
- [ ] Storage operation set to **AHCI/NVMe** (not Intel RST RAID).
- [ ] Secure Boot disabled (until Kest signs its EFI-stub UKI).
- [ ] Press **F12** at Dell splash screen and select the Kest USB drive.

## 3. Live USB Boot & NVMe A/B Install
- [ ] UEFI EFI-stub kernel boots directly to `Kest Desktop` on the internal eDP 1080p panel (Intel Iris Xe `i915` DRM/KMS).
- [ ] Run `kest-install --plan 256` to inspect the 1 MiB-aligned GPT layout (`KEST_ESP`, `KEST_SYS_A`, `KEST_SYS_B`, `KEST_DATA`).
- [ ] Install Kest to internal NVMe (`/dev/nvme0n1`), remove USB drive, and reboot directly from NVMe.

## 4. Hardware-in-the-Loop Verification Matrix

| Subsystem | Verification Check | Expected Result |
|---|---|---|
| **Display (Iris Xe)** | Boot + press `F2` (Dark ↔ Light) + `F1` (Launcher) | Crisp 1080p output, single-frame live theme switch, 0 restarts |
| **Keyboard & Media Keys** | Press Volume Up/Down/Mute, Brightness Up/Down | Live `kest-state` updates reflected in status bar |
| **Touchpad (I2C HID)** | Move cursor, left/right click status bar & windows | Smooth pointer tracking, focus-on-click, bar clicks work |
| **Wi-Fi 6 (AX201/AX210)** | Scan APs, connect to WPA2/WPA3 5 GHz/6 GHz SSID | DHCP lease acquired, DNS resolves, `net.wifi.state=connected` |
| **Audio (Intel SOF)** | Play 440 Hz test tone through speakers & 3.5mm jack | Clean audible tone, mute produces exact silence |
| **Battery & Power** | Unplug AC adapter, check status bar & `kest diag` | Accurate battery % and charging/discharging state |
| **Sleep / Resume (S0ix)** | Press Sleep key (`KEY_SLEEP`) or close lid, wait 60s, wake | Clean `s2idle` suspend & instant resume with Wi-Fi/display intact |
| **A/B Rollback & `/data`** | Save file to `/data/home`, trigger failed trial boot | Automatic rollback to Slot A; `/data/home` file intact |
