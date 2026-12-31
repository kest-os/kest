//! Deterministic 2D compositor renderer, damage tracker, glyph atlas,
//! Linux DRM/KMS scanout backend, and runtime-probed GBM/GLES & Vulkan shims.

#![deny(unsafe_code)]

pub mod damage;
#[allow(unsafe_code)]
pub mod drm;
#[allow(unsafe_code)]
pub mod ffi;
pub mod font;
pub mod raster;
pub mod scene;
pub mod types;
#[allow(unsafe_code)]
pub mod vulkan;

pub use damage::{DamageTracker, MAX_DAMAGE_RECTS, collect_texture_generations, diff_draw_lists};
pub use drm::{DrmOps, DrmOutput, FbdevOutput, GemHandle, RealDrmOps};
pub use ffi::{GbmGlesBackend, GbmGlesCapabilities};
pub use font::{GLYPH_HEIGHT, GLYPH_WIDTH, glyph_pixel, lookup_glyph, measure_text};
pub use raster::{Framebuffer, MAX_FB_DIMENSION, render_damaged, render_full};
pub use scene::{DrawCmd, DrawList, MAX_CLIP_DEPTH, MAX_DRAW_COMMANDS, OwnedTexture, TextureStore};
pub use types::{
    Color, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_XRGB8888,
    DmabufDesc, PixelFormat, Rect, TextureId, TextureRef, fourcc_code,
};
pub use vulkan::{VulkanBackend, VulkanCapabilities, VulkanDeviceInfo, VulkanDeviceKind};

use std::sync::atomic::{AtomicU64, Ordering};

use kest_proto::{Error, Result};

static NEXT_RENDERER_TAG: AtomicU64 = AtomicU64::new(1);

fn next_renderer_tag() -> u64 {
    NEXT_RENDERER_TAG.fetch_add(1, Ordering::Relaxed)
}

/// Active presentation/rendering backend actually executing frames for an output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackendKind {
    /// Hardware-accelerated GBM + EGL + GLESv2 over DRM/KMS.
    GbmGles,
    /// Hardware-accelerated Vulkan 1.1+ with DMA-BUF import.
    Vulkan,
    /// Double-buffered Linux DRM/KMS dumb scanout backed by deterministic CPU rasterizer.
    DrmDumb,
    /// Legacy Linux `/dev/fb0` linear framebuffer fallback.
    Fbdev,
    /// In-memory headless framebuffer (Tier 1 `SimPal` & `./kest look`).
    Headless,
}

/// Runtime GPU userland capability report (probed independently of active scanout backend).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuProbeReport {
    pub gbm_gles: Option<GbmGlesCapabilities>,
    pub vulkan: Option<VulkanCapabilities>,
}

/// Probe runtime GBM/GLES and Vulkan userland availability without mutating display state.
pub fn probe_gpu_capabilities() -> GpuProbeReport {
    GpuProbeReport {
        gbm_gles: GbmGlesBackend::probe().ok(),
        vulkan: VulkanBackend::probe().ok(),
    }
}

/// High-level output renderer combining a deterministic [`Framebuffer`], [`DamageTracker`],
/// and optional hardware scanout sink.
pub struct Renderer {
    kind: BackendKind,
    fb: Framebuffer,
    damage: DamageTracker,
    drm_out: Option<DrmOutput>,
    fbdev_out: Option<FbdevOutput>,
    state_tag: u64,
}

impl Renderer {
    /// Construct a deterministic headless renderer (always succeeds for valid dimensions).
    pub fn headless(width: u32, height: u32) -> Result<Self> {
        Ok(Self {
            kind: BackendKind::Headless,
            fb: Framebuffer::new(width, height)?,
            damage: DamageTracker::new(width, height),
            drm_out: None,
            fbdev_out: None,
            state_tag: next_renderer_tag(),
        })
    }

    /// Open the best working scanout backend in priority order: DRM/KMS dumb scanout ->
    /// `/dev/fb0` -> Headless.
    ///
    /// Reports [`BackendKind::DrmDumb`] honestly while CPU rasterization drives scanout
    /// (use [`probe_gpu_capabilities`] to inspect GBM/GLES and Vulkan readiness). Verifies
    /// DRM master modeset capability before committing to DRM/KMS, falling back cleanly if
    /// another master owns the device.
    pub fn open_best_available(fallback_width: u32, fallback_height: u32) -> Result<Self> {
        if let Ok(mut drm_out) = DrmOutput::open_default() {
            let w = drm_out.width();
            let h = drm_out.height();
            if let Ok(fb) = Framebuffer::new(w, h)
                && drm_out.verify_master(&fb).is_ok()
            {
                return Ok(Self {
                    kind: BackendKind::DrmDumb,
                    fb,
                    damage: DamageTracker::new(w, h),
                    drm_out: Some(drm_out),
                    fbdev_out: None,
                    state_tag: next_renderer_tag(),
                });
            }
        }
        if let Ok(fbdev_out) = FbdevOutput::open_default() {
            let w = fbdev_out.width();
            let h = fbdev_out.height();
            return Ok(Self {
                kind: BackendKind::Fbdev,
                fb: Framebuffer::new(w, h)?,
                damage: DamageTracker::new(w, h),
                drm_out: None,
                fbdev_out: Some(fbdev_out),
                state_tag: next_renderer_tag(),
            });
        }
        Self::headless(fallback_width, fallback_height)
    }

    #[inline]
    pub const fn backend_kind(&self) -> BackendKind {
        self.kind
    }

    #[inline]
    pub const fn framebuffer(&self) -> &Framebuffer {
        &self.fb
    }

    #[inline]
    pub const fn state_tag(&self) -> u64 {
        self.state_tag
    }

    #[inline]
    pub fn damage_mut(&mut self) -> &mut DamageTracker {
        &mut self.damage
    }

    /// Resize the render target and invalidate the entire frame.
    ///
    /// Rejects dimensions that do not match an attached fixed-mode hardware output.
    pub fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        if let Some(drm) = &self.drm_out
            && (width != drm.width() || height != drm.height())
        {
            return Err(Error::InvalidInput);
        }
        if let Some(fbdev) = &self.fbdev_out
            && (width != fbdev.width() || height != fbdev.height())
        {
            return Err(Error::InvalidInput);
        }
        self.fb = Framebuffer::new(width, height)?;
        self.damage.resize(width, height);
        self.state_tag = next_renderer_tag();
        Ok(())
    }

    /// Rasterize `list` across accumulated damage rectangles, present to hardware (if attached),
    /// and clear damage on success.
    pub fn render_and_present(
        &mut self,
        list: &DrawList,
        textures: &TextureStore,
    ) -> Result<Vec<Rect>> {
        let dirty = self.damage.damage_rects();
        if dirty.is_empty() {
            return Ok(dirty);
        }
        render_damaged(&mut self.fb, list, textures, &dirty)?;
        if let Some(drm) = &mut self.drm_out {
            drm.present(&self.fb, &dirty)?;
        } else if let Some(fbdev) = &mut self.fbdev_out {
            fbdev.present(&self.fb)?;
        }
        self.damage.clear();
        self.state_tag = next_renderer_tag();
        Ok(dirty)
    }
}
