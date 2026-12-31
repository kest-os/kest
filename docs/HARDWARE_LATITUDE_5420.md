# Dell Latitude 5420 Bare-Metal Reference Target

The **Dell Latitude 5420** is Kest's Tier-1 bare-metal reference laptop:
11th Gen Intel Tiger Lake, Intel Iris Xe (`i915`), Intel AX201/AX210 Wi-Fi 6 + Bluetooth,
Intel SOF + Realtek HDA audio, I2C HID Precision Touchpad, NVMe SSD, USB-C, and ACPI S0ix
(`s2idle`). Its required Kconfig symbols and firmware globs are pinned and audited in
[kernel/latitude5420.toml](../kernel/latitude5420.toml).

---

## Current Status (Core 0.1.0)

- **Ready today:** `kernel/Kconfig.kest` builds the Tiger Lake drivers, `./kest image --profile latitude5420`
  packages the pinned `.ko` modules and Intel firmware into `/system` EROFS inside a 1 MiB-aligned
  UEFI GPT image (`KEST_ESP`, `KEST_SYS_A`, `KEST_SYS_B`, `KEST_DATA`), and
  `./kest image --profile kvm --verify-uefi --verify-install` proves cold OVMF UEFI boot and
  `kest-install` onto a blank disk.
- **Next (`v0.1.1`):** Wire the full Core userland and interactive `tty0` laptop console into
  `./kest image --profile latitude5420` (currently the UEFI image uses a serial-only `ttyS0`
  PID 1 harness).
- **Flagship desktop (`v0.2.0`):** Layer Niri + Mesa/Vulkan + PipeWire + Wi-Fi 6 + Kest's
  unified `kest-state` chrome on top of Core and complete the full unplugged desktop matrix below.

---

## 1. BIOS / UEFI Pre-Flight

- [ ] Boot mode set to **UEFI** (Legacy Option ROMs disabled).
- [ ] Storage operation set to **AHCI/NVMe** (not Intel RST RAID).
- [ ] Secure Boot disabled (until `v0.3.0` adds signed UKIs and `dm-verity`).
- [ ] Press **F12** at the Dell splash screen and select the Kest USB drive.

## 2. Build & Flash the Bootable UEFI USB Image

```sh
./kest image --profile latitude5420
# Verify SHA-256 matches .cache/kest/kest-latitude5420.img.sha256
sudo dd if=.cache/kest/kest-latitude5420.img of=/dev/sdX bs=4M status=progress conv=fsync
```

## 3. Core Bare-Metal Checklist (`v0.1.1`)

- [ ] UEFI UKI boots directly to an interactive Core session on the internal `tty0` display with built-in keyboard input.
- [ ] `kest diag` reports `kest_scx` attached, read-only `/system` EROFS, persistent `/data`, and accurate battery telemetry.
- [ ] `kest-install --plan 256` validates the 1 MiB-aligned GPT layout (`KEST_ESP`, `KEST_SYS_A`, `KEST_SYS_B`, `KEST_DATA`).
- [ ] Installing to internal NVMe (`/dev/nvme0n1`), removing USB, and rebooting cold-boots from NVMe.
- [ ] Failed trial boot automatically rolls back to Slot A with `/data/home` intact.

## 4. Desktop HIL Verification Matrix (`v0.2.0`, Niri)

| Subsystem | Verification Check | Expected Result |
|---|---|---|
| **Display (Iris Xe)** | Cold boot into Niri on eDP 1080p panel + `kest set theme` | Hardware-accelerated output, live `kest-state` reload, zero restarts |
| **Keyboard & Media Keys** | Volume Up/Down/Mute, Brightness Up/Down | Live `kest-state` updates reflected in layer-shell bar |
| **Touchpad (I2C HID)** | Pointer motion, click, two-finger scroll | Smooth tracking and gesture navigation across Niri columns |
| **Wi-Fi 6 (AX201/AX210)** | Scan and connect to WPA2/WPA3 5 GHz/6 GHz SSID | DHCPv4 lease acquired, DNS resolves, `net.wifi.state=connected` |
| **Audio (Intel SOF + PipeWire)** | Play test tone through speakers and 3.5mm jack | Clean audio output; mute produces exact silence |
| **Battery & Power** | Unplug AC adapter, check bar and `kest diag` | Accurate battery % and charging/discharging state |
| **Sleep / Resume (S0ix)** | Close lid or suspend, wait 60s, wake | Clean `s2idle` suspend and instant resume with display/Wi-Fi intact |
| **A/B Rollback & `/data`** | Save file to `/data/home`, trigger failed trial boot | Automatic rollback to Slot A; `/data/home` intact |
