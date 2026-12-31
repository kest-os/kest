# `kest-gfx` Contract

## 1. Responsibility
Provides Kest's deterministic 2D compositor rasterizer, damage tracker, embedded glyph atlas, Linux DRM/KMS double-buffered scanout backend with flip-event sync and refcounted GEM handles, and runtime-probed GBM/GLES and Vulkan DMA-BUF shims.

## 2. Public Interface & Invariants
- Public API:
  - Core types (`types.rs`): `Color` (WCAG 2.1 `relative_luminance()`, `contrast_ratio()`, strict `parse_hex()`), overflow-safe `Rect` (`intersect`, `union`, `contains`, `inset`, `scale_fractional`), `TextureId`, `PixelFormat` (`Xrgb8888`, premultiplied Wayland `Argb8888`, `Argb8888Straight`), `TextureRef`, `DmabufDesc`, `DRM_FORMAT_XRGB8888`, `DRM_FORMAT_ARGB8888`
  - Scene & damage (`scene.rs`, `damage.rs`): `DrawCmd` (with `bounds()` and sub-rect `TextureBlit`), bounded `DrawList` (balanced clip-stack validation), `TextureStore` (monotonic per-texture `generation()`), `DamageTracker` (`MAX_DAMAGE_RECTS = 16`, `normalize_disjoint()`, resize/theme full invalidation), `collect_texture_generations()`, `diff_draw_lists()`
  - Glyph atlas (`font.rs`): embedded 8x16 crisp bitmap font (ASCII `0x20..=0x7E` + UI/box glyphs `●○▸✓×─│┌┐└┘`), integer scaling, `measure_text()`
  - Deterministic rasterizer (`raster.rs`): `Framebuffer` (`XRGB8888`, `get_pixel_rgb`, `to_rgb24`, `into_bytes`, `crc32`, `diff_pixels`), `render_full()`, `render_damaged()` (exact integer SDF rounded rects/borders, soft shadows, gradients, premultiplied + straight Porter-Duff source-over, clip stack, glyph & bilinear/rounded texture blitting, bit-exact interior/edge span fast paths and opaque occlusion culling)
  - Scanout & GPU probes (`lib.rs`, `drm/`, `ffi/`, `vulkan/`): `BackendKind`, `Renderer`, `GpuProbeReport`, `probe_gpu_capabilities()`, `DrmOutput` (per-buffer damage, `DRM_MODE_PAGE_FLIP_EVENT` sync, refcounted `GemHandle` + `DRM_IOCTL_GEM_CLOSE`, `DrmOps` seam), `FbdevOutput`, `GbmGlesBackend`, `VulkanBackend`
- Invariant 1 (Damage equivalence): `render_damaged()` normalizes overlapping damage into pairwise-disjoint clips and clears damaged regions before replay when no opaque full `Clear` starts the list, yielding 0 differing pixels vs `render_full()` using pure integer arithmetic.
- Invariant 2 (Audited unsafe boundary): `#![deny(unsafe_code)]` crate-wide; audited `unsafe` with adjacent `// SAFETY:` comments (including raw Linux `x86_64` `asm!` syscalls in `src/drm/` for DRM/fbdev ioctls, `mmap`, and flip-event `poll`/`read`) is restricted strictly to the pre-allowlisted `tools/kest/budgets.toml` modules `src/drm/**`, `src/ffi/**`, and `src/vulkan/**` (zero third-party crates, zero `libc`/`rustix`/`nix`, zero `/proc` or `/sys`).
- Invariant 3 (Resource safety & honest fallback): All DRM dumb buffers, `mmap` mappings, imported `GemHandle`s, EGL/GBM handles, and Vulkan instances are released on `Drop`; `Renderer::open_best_available()` reports the active scanout backend honestly, `GbmGlesBackend::probe()` checks loader availability (`init_from_drm_fd()` binds a DRM node), `VulkanBackend::probe()` returns `Err(Error::Unavailable)` on `musl` or GPU-less hosts, and direct `DrmOutput::present()` callers must resubmit damage on any pre-flip `present()` error.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Display` domain types (`DisplayMode`, `DisplayOutput`)

## 4. Explicit Non-Goals
- Wayland wire handling (`kest-wayland`), window layout/workspaces (`kest-compositor`), or desktop UI widgets (`kest-shell`).
- External font shaping engines, 3D scene graphs, async runtimes, or third-party graphics frameworks.

## 5. LOC Budget
LOC budget: 4700
