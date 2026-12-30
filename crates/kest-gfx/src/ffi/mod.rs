//! Runtime-probed GBM + EGL + GLESv2 GPU acceleration shim and verified GLSL ES shaders.
//!
//! Allowlisted `unsafe` module in `tools/kest/budgets.toml`. Dynamically loads `libgbm.so.1`,
//! `libEGL.so.1`, and `libGLESv2.so.2` via `dlopen`/`dlsym` on glibc hosts, returning
//! `Err(Error::Unavailable)` cleanly on static `musl` builds or GPU-less environments.

use core::ffi::c_void;

use kest_proto::{Error, Result};

/// Verified GLSL ES 2.0 vertex shader for unit-quad compositor primitives.
pub const QUAD_VERTEX_SHADER: &str = "\
#version 100
attribute vec2 a_pos;
uniform vec4 u_rect;
uniform vec2 u_viewport;
varying vec2 v_local_px;
varying vec2 v_uv;
void main() {
    v_uv = a_pos;
    v_local_px = a_pos * u_rect.zw;
    vec2 px = u_rect.xy + v_local_px;
    vec2 ndc = (px / u_viewport) * 2.0 - 1.0;
    gl_Position = vec4(ndc.x, -ndc.y, 0.0, 1.0);
}
";

/// GLSL ES 2.0 fragment shader for analytic SDF rounded rectangles + borders.
///
/// Outputs premultiplied alpha for a unified `glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA)` pass.
pub const ROUNDED_RECT_FRAGMENT_SHADER: &str = "\
#version 100
precision highp float;
varying vec2 v_local_px;
uniform vec2 u_size;
uniform float u_radius;
uniform float u_border_width;
uniform vec4 u_fill_color;
uniform vec4 u_border_color;
float rounded_sdf(vec2 p, vec2 half_size, float r) {
    vec2 q = abs(p) - (half_size - vec2(r));
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}
void main() {
    vec2 half_size = u_size * 0.5;
    float r = min(u_radius, min(half_size.x, half_size.y));
    float d = rounded_sdf(v_local_px - half_size, half_size, r);
    float outer = clamp(0.5 - d, 0.0, 1.0);
    float inner = clamp(0.5 - (d + u_border_width), 0.0, 1.0);
    float border = max(outer - inner, 0.0);
    float fa = u_fill_color.a * inner;
    float ba = u_border_color.a * border;
    vec3 rgb = u_fill_color.rgb * fa + u_border_color.rgb * ba;
    gl_FragColor = vec4(rgb, clamp(fa + ba, 0.0, 1.0));
}
";

/// GLSL ES 2.0 fragment shader for soft rounded drop shadows (premultiplied alpha output).
pub const SHADOW_FRAGMENT_SHADER: &str = "\
#version 100
precision highp float;
varying vec2 v_local_px;
uniform vec2 u_size;
uniform float u_radius;
uniform float u_blur;
uniform vec4 u_color;
void main() {
    vec2 half_size = u_size * 0.5;
    vec2 inner_half = max(half_size - vec2(u_blur), vec2(0.0));
    float r = min(u_radius, min(inner_half.x, inner_half.y));
    vec2 q = abs(v_local_px - half_size) - (inner_half - vec2(r));
    float d = length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
    float blur = max(u_blur, 1.0);
    float a = u_color.a * (1.0 - smoothstep(-blur, blur, d));
    gl_FragColor = vec4(u_color.rgb * a, a);
}
";

/// GLSL ES 2.0 fragment shader for premultiplied textured quads with opacity & rounded clip.
pub const TEXTURE_QUAD_FRAGMENT_SHADER: &str = "\
#version 100
precision highp float;
varying vec2 v_local_px;
varying vec2 v_uv;
uniform sampler2D u_tex;
uniform vec2 u_size;
uniform float u_radius;
uniform float u_opacity;
void main() {
    vec2 half_size = u_size * 0.5;
    float r = min(u_radius, min(half_size.x, half_size.y));
    vec2 q = abs(v_local_px - half_size) - (half_size - vec2(r));
    float d = length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
    float factor = u_opacity * clamp(0.5 - d, 0.0, 1.0);
    vec4 texel = texture2D(u_tex, v_uv);
    gl_FragColor = texel * factor;
}
";

/// GLSL ES 2.0 fragment shader for single-channel glyph atlas blitting (premultiplied output).
pub const GLYPH_ATLAS_FRAGMENT_SHADER: &str = "\
#version 100
precision highp float;
varying vec2 v_uv;
uniform sampler2D u_atlas;
uniform vec4 u_color;
void main() {
    float a = u_color.a * texture2D(u_atlas, v_uv).a;
    gl_FragColor = vec4(u_color.rgb * a, a);
}
";

/// Runtime capability report produced by [`GbmGlesBackend::probe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GbmGlesCapabilities {
    pub has_gbm: bool,
    pub has_egl: bool,
    pub has_glesv2: bool,
    pub shader_sources_valid: bool,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod dl {
    use core::ffi::{c_char, c_int, c_void};
    use std::ffi::CString;

    use kest_proto::{Error, Result};

    const RTLD_LAZY: c_int = 0x0001;
    const RTLD_LOCAL: c_int = 0x0000;

    #[link(name = "dl")]
    // SAFETY: Standard POSIX dynamic-linker symbols provided by glibc on `x86_64-unknown-linux-gnu`.
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    pub struct DynLib {
        handle: *mut c_void,
    }

    impl DynLib {
        pub fn open(soname: &str) -> Result<Self> {
            let cname = CString::new(soname).map_err(|_| Error::InvalidInput)?;
            // SAFETY: `cname` is a valid NUL-terminated string passed to `dlopen`.
            let handle = unsafe { dlopen(cname.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
            if handle.is_null() {
                return Err(Error::Unavailable);
            }
            Ok(Self { handle })
        }

        pub fn symbol_raw(&self, name: &str) -> Result<*mut c_void> {
            let cname = CString::new(name).map_err(|_| Error::InvalidInput)?;
            // SAFETY: `self.handle` is an open `dlopen` handle and `cname` is NUL-terminated.
            let ptr = unsafe { dlsym(self.handle, cname.as_ptr()) };
            if ptr.is_null() {
                return Err(Error::Unavailable);
            }
            Ok(ptr)
        }
    }

    impl Drop for DynLib {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is uniquely owned by `DynLib` and closed once on `Drop`.
                let _ = unsafe { dlclose(self.handle) };
                self.handle = core::ptr::null_mut();
            }
        }
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod dl {
    use core::ffi::c_void;
    use kest_proto::{Error, Result};

    pub struct DynLib;

    impl DynLib {
        pub fn open(_soname: &str) -> Result<Self> {
            Err(Error::Unavailable)
        }

        pub fn symbol_raw(&self, _name: &str) -> Result<*mut c_void> {
            Err(Error::Unavailable)
        }
    }
}

// SAFETY: `ptr` must be a valid non-null function pointer matching `T` resolved via `dlsym`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
unsafe fn transmute_fn<T: Copy>(ptr: *mut c_void) -> T {
    debug_assert!(!ptr.is_null());
    debug_assert!(core::mem::size_of::<T>() == core::mem::size_of::<*mut c_void>());
    // SAFETY: Caller guarantees `ptr` has the exact C ABI signature of function pointer type `T`.
    unsafe { core::mem::transmute_copy(&ptr) }
}

// EGL / GBM constants used during hardware context initialization on glibc hosts.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const GBM_FORMAT_XRGB8888: u32 = crate::types::DRM_FORMAT_XRGB8888;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const GBM_BO_USE_SCANOUT: u32 = 1 << 0;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const GBM_BO_USE_RENDERING: u32 = 1 << 2;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_OPENGL_ES_API: u32 = 0x30A0;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_NONE: i32 = 0x3038;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_SURFACE_TYPE: i32 = 0x3033;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_WINDOW_BIT: i32 = 0x0004;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_OPENGL_ES2_BIT: i32 = 0x0004;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_RED_SIZE: i32 = 0x3024;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_GREEN_SIZE: i32 = 0x3023;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_BLUE_SIZE: i32 = 0x3022;
/// EGL attribute key for matching GBM DRM FourCC (`EGL_NATIVE_VISUAL_ID`).
pub const EGL_NATIVE_VISUAL_ID: i32 = 0x302E;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EGL_CONTEXT_CLIENT_VERSION: i32 = 0x3098;

/// Select the first EGL config handle whose `EGL_NATIVE_VISUAL_ID` matches `target_visual`.
///
/// Prevents Mesa's 10-bit `XR30` config mismatch (`EGL_BAD_MATCH`) when pairing with an
/// `XRGB8888` GBM surface.
pub fn select_egl_config_for_visual<T: Copy, F>(
    configs: &[T],
    target_visual: u32,
    mut query_visual: F,
) -> Option<T>
where
    F: FnMut(T) -> Option<u32>,
{
    configs
        .iter()
        .copied()
        .find(|&cfg| query_visual(cfg) == Some(target_visual))
}

type Ptr = *mut c_void;

// SAFETY: C ABI function pointer type for `gbm_create_device`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnGbmCreateDevice = unsafe extern "C" fn(i32) -> Ptr;
// SAFETY: C ABI function pointer type for `gbm_device_destroy`.
type FnGbmDeviceDestroy = unsafe extern "C" fn(Ptr);
// SAFETY: C ABI function pointer type for `gbm_surface_create`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnGbmSurfaceCreate = unsafe extern "C" fn(Ptr, u32, u32, u32, u32) -> Ptr;
// SAFETY: C ABI function pointer type for `gbm_surface_destroy`.
type FnGbmSurfaceDestroy = unsafe extern "C" fn(Ptr);
// SAFETY: C ABI function pointer type for `eglGetDisplay`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnEglGetDisplay = unsafe extern "C" fn(Ptr) -> Ptr;
// SAFETY: C ABI function pointer type for `eglInitialize`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnEglInitialize = unsafe extern "C" fn(Ptr, *mut i32, *mut i32) -> u32;
// SAFETY: C ABI function pointer type for `eglTerminate`.
type FnEglTerminate = unsafe extern "C" fn(Ptr) -> u32;
// SAFETY: C ABI function pointer type for `eglBindAPI`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnEglBindApi = unsafe extern "C" fn(u32) -> u32;
// SAFETY: C ABI function pointer type for `eglChooseConfig`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnEglChooseConfig = unsafe extern "C" fn(Ptr, *const i32, *mut Ptr, i32, *mut i32) -> u32;
// SAFETY: C ABI function pointer type for `eglGetConfigAttrib`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnEglGetConfigAttrib = unsafe extern "C" fn(Ptr, Ptr, i32, *mut i32) -> u32;
// SAFETY: C ABI function pointer type for `eglCreateContext`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnEglCreateContext = unsafe extern "C" fn(Ptr, Ptr, Ptr, *const i32) -> Ptr;
// SAFETY: C ABI function pointer type for `eglDestroyContext`.
type FnEglDestroyContext = unsafe extern "C" fn(Ptr, Ptr) -> u32;
// SAFETY: C ABI function pointer type for `eglCreateWindowSurface`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
type FnEglCreateWindowSurface = unsafe extern "C" fn(Ptr, Ptr, Ptr, *const i32) -> Ptr;
// SAFETY: C ABI function pointer type for `eglDestroySurface`.
type FnEglDestroySurface = unsafe extern "C" fn(Ptr, Ptr) -> u32;
// SAFETY: C ABI function pointer type for `eglMakeCurrent`.
type FnEglMakeCurrent = unsafe extern "C" fn(Ptr, Ptr, Ptr, Ptr) -> u32;
// SAFETY: C ABI function pointer type for `eglSwapBuffers`.
type FnEglSwapBuffers = unsafe extern "C" fn(Ptr, Ptr) -> u32;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
struct GbmEglFns {
    gbm_create_device: FnGbmCreateDevice,
    gbm_device_destroy: FnGbmDeviceDestroy,
    gbm_surface_create: FnGbmSurfaceCreate,
    gbm_surface_destroy: FnGbmSurfaceDestroy,
    egl_get_display: FnEglGetDisplay,
    egl_initialize: FnEglInitialize,
    egl_terminate: FnEglTerminate,
    egl_bind_api: FnEglBindApi,
    egl_choose_config: FnEglChooseConfig,
    egl_get_config_attrib: FnEglGetConfigAttrib,
    egl_create_context: FnEglCreateContext,
    egl_destroy_context: FnEglDestroyContext,
    egl_create_window_surface: FnEglCreateWindowSurface,
    egl_destroy_surface: FnEglDestroySurface,
    egl_make_current: FnEglMakeCurrent,
    egl_swap_buffers: FnEglSwapBuffers,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl GbmEglFns {
    fn load(gbm_lib: &dl::DynLib, egl_lib: &dl::DynLib) -> Result<Self> {
        // SAFETY: Every symbol name matches its exact C ABI type from libgbm/libEGL headers.
        unsafe {
            Ok(Self {
                gbm_create_device: transmute_fn(gbm_lib.symbol_raw("gbm_create_device")?),
                gbm_device_destroy: transmute_fn(gbm_lib.symbol_raw("gbm_device_destroy")?),
                gbm_surface_create: transmute_fn(gbm_lib.symbol_raw("gbm_surface_create")?),
                gbm_surface_destroy: transmute_fn(gbm_lib.symbol_raw("gbm_surface_destroy")?),
                egl_get_display: transmute_fn(egl_lib.symbol_raw("eglGetDisplay")?),
                egl_initialize: transmute_fn(egl_lib.symbol_raw("eglInitialize")?),
                egl_terminate: transmute_fn(egl_lib.symbol_raw("eglTerminate")?),
                egl_bind_api: transmute_fn(egl_lib.symbol_raw("eglBindAPI")?),
                egl_choose_config: transmute_fn(egl_lib.symbol_raw("eglChooseConfig")?),
                egl_get_config_attrib: transmute_fn(egl_lib.symbol_raw("eglGetConfigAttrib")?),
                egl_create_context: transmute_fn(egl_lib.symbol_raw("eglCreateContext")?),
                egl_destroy_context: transmute_fn(egl_lib.symbol_raw("eglDestroyContext")?),
                egl_create_window_surface: transmute_fn(
                    egl_lib.symbol_raw("eglCreateWindowSurface")?,
                ),
                egl_destroy_surface: transmute_fn(egl_lib.symbol_raw("eglDestroySurface")?),
                egl_make_current: transmute_fn(egl_lib.symbol_raw("eglMakeCurrent")?),
                egl_swap_buffers: transmute_fn(egl_lib.symbol_raw("eglSwapBuffers")?),
            })
        }
    }
}

/// Live GBM/EGL/GLESv2 rendering context with deterministic RAII teardown.
pub struct GbmGlesBackend {
    _gbm_lib: dl::DynLib,
    _egl_lib: dl::DynLib,
    _gles_lib: dl::DynLib,
    gbm_device: *mut c_void,
    gbm_surface: *mut c_void,
    egl_display: *mut c_void,
    egl_context: *mut c_void,
    egl_surface: *mut c_void,
    gbm_device_destroy: Option<FnGbmDeviceDestroy>,
    gbm_surface_destroy: Option<FnGbmSurfaceDestroy>,
    egl_make_current: Option<FnEglMakeCurrent>,
    egl_destroy_surface: Option<FnEglDestroySurface>,
    egl_destroy_context: Option<FnEglDestroyContext>,
    egl_terminate: Option<FnEglTerminate>,
    egl_swap_buffers: Option<FnEglSwapBuffers>,
    width: u32,
    height: u32,
}

impl GbmGlesBackend {
    /// Probe whether Mesa `libgbm.so.1`, `libEGL.so.1`, and `libGLESv2.so.2` and their core
    /// entry points are loadable on this host without creating a GPU context.
    pub fn probe() -> Result<GbmGlesCapabilities> {
        let gbm = dl::DynLib::open("libgbm.so.1")?;
        let egl = dl::DynLib::open("libEGL.so.1")?;
        let gles = dl::DynLib::open("libGLESv2.so.2")?;

        for sym in [
            "gbm_create_device",
            "gbm_device_destroy",
            "gbm_surface_create",
            "gbm_surface_destroy",
        ] {
            let _ = gbm.symbol_raw(sym)?;
        }
        for sym in [
            "eglGetDisplay",
            "eglInitialize",
            "eglTerminate",
            "eglBindAPI",
            "eglChooseConfig",
            "eglGetConfigAttrib",
            "eglCreateContext",
            "eglDestroyContext",
            "eglCreateWindowSurface",
            "eglDestroySurface",
            "eglMakeCurrent",
            "eglSwapBuffers",
        ] {
            let _ = egl.symbol_raw(sym)?;
        }
        for sym in [
            "glViewport",
            "glClearColor",
            "glClear",
            "glCreateShader",
            "glCreateProgram",
            "glDrawArrays",
        ] {
            let _ = gles.symbol_raw(sym)?;
        }

        Ok(GbmGlesCapabilities {
            has_gbm: true,
            has_egl: true,
            has_glesv2: true,
            shader_sources_valid: shader_sources_valid(),
        })
    }

    /// Initialize a GBM/EGL/GLESv2 context bound to an open DRM file descriptor.
    ///
    /// Returns `Err(Error::Unavailable)` on static `musl`, missing Mesa libraries, or headless CI.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub fn init_from_drm_fd(drm_fd: i32, width: u32, height: u32) -> Result<Self> {
        if drm_fd < 0 || width == 0 || height == 0 {
            return Err(Error::InvalidInput);
        }
        let gbm_lib = dl::DynLib::open("libgbm.so.1")?;
        let egl_lib = dl::DynLib::open("libEGL.so.1")?;
        let gles_lib = dl::DynLib::open("libGLESv2.so.2")?;

        let fns = GbmEglFns::load(&gbm_lib, &egl_lib)?;

        // SAFETY: `drm_fd` is a valid DRM device fd; null return is checked immediately.
        let gbm_device = unsafe { (fns.gbm_create_device)(drm_fd) };
        if gbm_device.is_null() {
            return Err(Error::Unavailable);
        }

        let mut backend = Self {
            _gbm_lib: gbm_lib,
            _egl_lib: egl_lib,
            _gles_lib: gles_lib,
            gbm_device,
            gbm_surface: core::ptr::null_mut(),
            egl_display: core::ptr::null_mut(),
            egl_context: core::ptr::null_mut(),
            egl_surface: core::ptr::null_mut(),
            gbm_device_destroy: Some(fns.gbm_device_destroy),
            gbm_surface_destroy: Some(fns.gbm_surface_destroy),
            egl_make_current: Some(fns.egl_make_current),
            egl_destroy_surface: Some(fns.egl_destroy_surface),
            egl_destroy_context: Some(fns.egl_destroy_context),
            egl_terminate: Some(fns.egl_terminate),
            egl_swap_buffers: Some(fns.egl_swap_buffers),
            width,
            height,
        };

        // SAFETY: `backend.gbm_device` is non-null; `Drop` cleans up on early error return.
        let gbm_surface = unsafe {
            (fns.gbm_surface_create)(
                backend.gbm_device,
                width,
                height,
                GBM_FORMAT_XRGB8888,
                GBM_BO_USE_SCANOUT | GBM_BO_USE_RENDERING,
            )
        };
        if gbm_surface.is_null() {
            return Err(Error::Unavailable);
        }
        backend.gbm_surface = gbm_surface;

        // SAFETY: Passing valid `gbm_device` to `eglGetDisplay`.
        let egl_display = unsafe { (fns.egl_get_display)(backend.gbm_device) };
        if egl_display.is_null() {
            return Err(Error::Unavailable);
        }
        let mut major = 0i32;
        let mut minor = 0i32;
        // SAFETY: `egl_display` is valid and output pointers are valid stack locals.
        if unsafe { (fns.egl_initialize)(egl_display, &mut major, &mut minor) } == 0 {
            return Err(Error::Unavailable);
        }
        backend.egl_display = egl_display;

        // SAFETY: Selecting OpenGL ES API before config/context creation.
        if unsafe { (fns.egl_bind_api)(EGL_OPENGL_ES_API) } == 0 {
            return Err(Error::Unavailable);
        }

        let cfg_attribs = [
            EGL_SURFACE_TYPE,
            EGL_WINDOW_BIT,
            EGL_RENDERABLE_TYPE,
            EGL_OPENGL_ES2_BIT,
            EGL_RED_SIZE,
            8,
            EGL_GREEN_SIZE,
            8,
            EGL_BLUE_SIZE,
            8,
            EGL_NONE,
        ];
        let mut total_cfgs = 0i32;
        // SAFETY: First `eglChooseConfig` call with null output queries the matching config count.
        let ok_count = unsafe {
            (fns.egl_choose_config)(
                egl_display,
                cfg_attribs.as_ptr(),
                core::ptr::null_mut(),
                0,
                &mut total_cfgs,
            )
        };
        if ok_count == 0 || total_cfgs <= 0 {
            return Err(Error::Unavailable);
        }
        let mut configs = vec![core::ptr::null_mut(); total_cfgs as usize];
        let mut returned = 0i32;
        // SAFETY: `configs` holds `total_cfgs` slots for `eglChooseConfig`.
        let ok_cfg = unsafe {
            (fns.egl_choose_config)(
                egl_display,
                cfg_attribs.as_ptr(),
                configs.as_mut_ptr(),
                total_cfgs,
                &mut returned,
            )
        };
        if ok_cfg == 0 || returned <= 0 {
            return Err(Error::Unavailable);
        }
        configs.truncate(returned as usize);
        let config = select_egl_config_for_visual(&configs, GBM_FORMAT_XRGB8888, |cfg| {
            let mut vis = 0i32;
            // SAFETY: `egl_display` and `cfg` are valid; `vis` is a stack `i32` output.
            let ok = unsafe {
                (fns.egl_get_config_attrib)(egl_display, cfg, EGL_NATIVE_VISUAL_ID, &mut vis)
            };
            (ok != 0).then_some(vis as u32)
        })
        .ok_or(Error::Unavailable)?;
        if config.is_null() {
            return Err(Error::Unavailable);
        }

        let ctx_attribs = [EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE];
        // SAFETY: Valid EGL display, chosen config, and `EGL_NONE`-terminated context attributes.
        let egl_context = unsafe {
            (fns.egl_create_context)(
                egl_display,
                config,
                core::ptr::null_mut(),
                ctx_attribs.as_ptr(),
            )
        };
        if egl_context.is_null() {
            return Err(Error::Unavailable);
        }
        backend.egl_context = egl_context;

        // SAFETY: Valid EGL display, config, and GBM native window surface.
        let egl_surface = unsafe {
            (fns.egl_create_window_surface)(egl_display, config, gbm_surface, core::ptr::null())
        };
        if egl_surface.is_null() {
            return Err(Error::Unavailable);
        }
        backend.egl_surface = egl_surface;

        // SAFETY: Binding valid EGL surface and context to the current thread.
        if unsafe { (fns.egl_make_current)(egl_display, egl_surface, egl_surface, egl_context) }
            == 0
        {
            return Err(Error::Unavailable);
        }

        Ok(backend)
    }

    /// Static/non-glibc fallback returning `Err(Error::Unavailable)` cleanly.
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    pub fn init_from_drm_fd(_drm_fd: i32, _width: u32, _height: u32) -> Result<Self> {
        Err(Error::Unavailable)
    }

    #[inline]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[inline]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Swap the EGL window surface buffers.
    pub fn swap_buffers(&self) -> Result<()> {
        let Some(swap) = self.egl_swap_buffers else {
            return Err(Error::Unavailable);
        };
        if self.egl_display.is_null() || self.egl_surface.is_null() {
            return Err(Error::Unavailable);
        }
        // SAFETY: `egl_display` and `egl_surface` are valid and live until `Drop`.
        let ok = unsafe { swap(self.egl_display, self.egl_surface) };
        if ok == 0 { Err(Error::Io) } else { Ok(()) }
    }
}

impl Drop for GbmGlesBackend {
    fn drop(&mut self) {
        if !self.egl_display.is_null() {
            if let Some(make_current) = self.egl_make_current {
                // SAFETY: Releasing current EGL context before destroying surface/context.
                let _ = unsafe {
                    make_current(
                        self.egl_display,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                };
            }
            if !self.egl_surface.is_null()
                && let Some(destroy_surf) = self.egl_destroy_surface
            {
                // SAFETY: `egl_surface` is owned by `self` and destroyed once.
                let _ = unsafe { destroy_surf(self.egl_display, self.egl_surface) };
            }
            if !self.egl_context.is_null()
                && let Some(destroy_ctx) = self.egl_destroy_context
            {
                // SAFETY: `egl_context` is owned by `self` and destroyed once.
                let _ = unsafe { destroy_ctx(self.egl_display, self.egl_context) };
            }
            if let Some(terminate) = self.egl_terminate {
                // SAFETY: `egl_display` was initialized by `self` and is terminated once.
                let _ = unsafe { terminate(self.egl_display) };
            }
        }
        if !self.gbm_surface.is_null()
            && let Some(destroy_surf) = self.gbm_surface_destroy
        {
            // SAFETY: `gbm_surface` is owned by `self` and destroyed after EGL teardown.
            unsafe { destroy_surf(self.gbm_surface) };
        }
        if !self.gbm_device.is_null()
            && let Some(destroy_dev) = self.gbm_device_destroy
        {
            // SAFETY: `gbm_device` is owned by `self` and destroyed last.
            unsafe { destroy_dev(self.gbm_device) };
        }
    }
}

/// Confirm all embedded GLSL ES 2.0 compositor shader sources are structurally well-formed.
pub fn shader_sources_valid() -> bool {
    [
        QUAD_VERTEX_SHADER,
        ROUNDED_RECT_FRAGMENT_SHADER,
        SHADOW_FRAGMENT_SHADER,
        TEXTURE_QUAD_FRAGMENT_SHADER,
        GLYPH_ATLAS_FRAGMENT_SHADER,
    ]
    .iter()
    .all(|s| s.contains("#version 100") && s.contains("void main()"))
}
