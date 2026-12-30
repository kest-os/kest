//! Runtime-probed Vulkan 1.1 loader & DMA-BUF capability detection (`libvulkan.so.1`).
//!
//! Allowlisted `unsafe` module in `tools/kest/budgets.toml`. Uses dynamic `dlopen`/`dlsym`
//! on glibc hosts and returns `Err(Error::Unavailable)` cleanly on static `musl` builds or
//! GPU-less environments.

use kest_proto::Result;

/// Physical device classification reported by Vulkan (`VkPhysicalDeviceType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VulkanDeviceKind {
    Other,
    IntegratedGpu,
    DiscreteGpu,
    VirtualGpu,
    Cpu,
}

impl VulkanDeviceKind {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    const fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::IntegratedGpu,
            2 => Self::DiscreteGpu,
            3 => Self::VirtualGpu,
            4 => Self::Cpu,
            _ => Self::Other,
        }
    }
}

/// Summary of a Vulkan physical device and its zero-copy DMA-BUF extension support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VulkanDeviceInfo {
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub api_version: u32,
    pub kind: VulkanDeviceKind,
    pub has_external_memory_fd: bool,
    pub has_external_memory_dma_buf: bool,
    pub has_drm_format_modifier: bool,
}

/// Capabilities returned by [`VulkanBackend::probe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VulkanCapabilities {
    pub devices: Vec<VulkanDeviceInfo>,
}

impl VulkanCapabilities {
    /// Returns `true` if at least one physical device supports full DMA-BUF zero-copy import.
    pub fn supports_dmabuf(&self) -> bool {
        self.devices
            .iter()
            .any(|d| d.has_external_memory_fd && d.has_external_memory_dma_buf)
    }
}

/// Runtime Vulkan loader & probe facade.
pub struct VulkanBackend;

impl VulkanBackend {
    /// Probe `libvulkan.so.1`, create a transient `VkInstance`, enumerate physical devices and
    /// DMA-BUF extensions, and destroy the instance cleanly.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub fn probe() -> Result<VulkanCapabilities> {
        gnu_probe::probe_impl()
    }

    /// Static/non-glibc fallback returning `Err(Error::Unavailable)` cleanly.
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    pub fn probe() -> Result<VulkanCapabilities> {
        Err(kest_proto::Error::Unavailable)
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod gnu_probe {
    use core::ffi::{CStr, c_char, c_int, c_void};
    use std::ffi::CString;

    use kest_proto::{Error, Result};

    use super::{VulkanCapabilities, VulkanDeviceInfo, VulkanDeviceKind};

    const RTLD_LAZY: c_int = 0x0001;
    const VK_SUCCESS: i32 = 0;
    const VK_INCOMPLETE: i32 = 5;
    const VK_STRUCTURE_TYPE_APPLICATION_INFO: u32 = 0;
    const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: u32 = 1;
    const VK_API_VERSION_1_1: u32 = (1 << 22) | (1 << 12);

    #[link(name = "dl")]
    // SAFETY: Standard POSIX dynamic-linker symbols provided by glibc on `x86_64-unknown-linux-gnu`.
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    #[repr(C)]
    struct VkApplicationInfo {
        s_type: u32,
        p_next: *const c_void,
        p_application_name: *const c_char,
        application_version: u32,
        p_engine_name: *const c_char,
        engine_version: u32,
        api_version: u32,
    }

    #[repr(C)]
    struct VkInstanceCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        p_application_info: *const VkApplicationInfo,
        enabled_layer_count: u32,
        pp_enabled_layer_names: *const *const c_char,
        enabled_extension_count: u32,
        pp_enabled_extension_names: *const *const c_char,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VkExtensionProperties {
        extension_name: [c_char; 256],
        spec_version: u32,
    }

    impl Default for VkExtensionProperties {
        fn default() -> Self {
            Self {
                extension_name: [0; 256],
                spec_version: 0,
            }
        }
    }

    type Ptr = *mut c_void;
    type CPtr = *const c_void;

    // SAFETY: Vulkan C ABI function pointer types per Khronos Vulkan 1.1 specification.
    type FnVkGetInstanceProcAddr = unsafe extern "C" fn(Ptr, *const c_char) -> Ptr;
    // SAFETY: Vulkan C ABI function pointer type for `vkCreateInstance`.
    type FnCreateInst = unsafe extern "C" fn(*const VkInstanceCreateInfo, CPtr, *mut Ptr) -> i32;
    // SAFETY: Vulkan C ABI function pointer type for `vkDestroyInstance`.
    type FnVkDestroyInstance = unsafe extern "C" fn(Ptr, CPtr);
    // SAFETY: Vulkan C ABI function pointer type for `vkEnumeratePhysicalDevices`.
    type FnVkEnumeratePhysicalDevices = unsafe extern "C" fn(Ptr, *mut u32, *mut Ptr) -> i32;
    // SAFETY: Vulkan C ABI function pointer type for `vkGetPhysicalDeviceProperties`.
    type FnVkGetPhysicalDeviceProperties = unsafe extern "C" fn(*mut c_void, *mut u8);
    // SAFETY: Vulkan C ABI function pointer type for `vkEnumerateDeviceExtensionProperties`.
    type FnVkEnumerateDeviceExtensionProperties = unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *mut u32,
        *mut VkExtensionProperties,
    ) -> i32;

    struct VkLib(*mut c_void);
    impl Drop for VkLib {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an open `dlopen` handle owned solely by `VkLib`.
                let _ = unsafe { dlclose(self.0) };
            }
        }
    }

    struct OwnedVkInstance {
        handle: *mut c_void,
        destroy: FnVkDestroyInstance,
    }
    impl Drop for OwnedVkInstance {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is a live `VkInstance` destroyed once on `Drop`.
                unsafe { (self.destroy)(self.handle, core::ptr::null()) };
            }
        }
    }

    // SAFETY: `ptr` must be a valid non-null Vulkan C ABI function pointer matching `T`.
    unsafe fn cast_fn<T: Copy>(ptr: *mut c_void) -> T {
        debug_assert!(!ptr.is_null());
        debug_assert!(core::mem::size_of::<T>() == core::mem::size_of::<*mut c_void>());
        // SAFETY: Caller guarantees `ptr` has exact C ABI signature `T`.
        unsafe { core::mem::transmute_copy(&ptr) }
    }

    fn get_proc<T: Copy>(
        get_addr: FnVkGetInstanceProcAddr,
        inst: *mut c_void,
        name: &str,
    ) -> Result<T> {
        let cname = CString::new(name).map_err(|_| Error::InvalidInput)?;
        // SAFETY: `cname` is NUL-terminated; `inst` is null (global) or a live `VkInstance`.
        let raw = unsafe { get_addr(inst, cname.as_ptr()) };
        if raw.is_null() {
            return Err(Error::Unavailable);
        }
        // SAFETY: Vulkan loader returns the exact function pointer for `name`.
        Ok(unsafe { cast_fn(raw) })
    }

    pub fn probe_impl() -> Result<VulkanCapabilities> {
        let lib_name = CString::new("libvulkan.so.1").map_err(|_| Error::InvalidInput)?;
        // SAFETY: `lib_name` is a valid NUL-terminated library soname.
        let handle = unsafe { dlopen(lib_name.as_ptr(), RTLD_LAZY) };
        if handle.is_null() {
            return Err(Error::Unavailable);
        }
        let _lib = VkLib(handle);

        let sym = CString::new("vkGetInstanceProcAddr").map_err(|_| Error::InvalidInput)?;
        // SAFETY: `handle` is open and `sym` is a valid NUL-terminated symbol name.
        let raw_gipa = unsafe { dlsym(handle, sym.as_ptr()) };
        if raw_gipa.is_null() {
            return Err(Error::Unavailable);
        }
        // SAFETY: `vkGetInstanceProcAddr` matches `FnVkGetInstanceProcAddr` in Vulkan ABI.
        let gipa: FnVkGetInstanceProcAddr = unsafe { cast_fn(raw_gipa) };

        let create_instance: FnCreateInst =
            get_proc(gipa, core::ptr::null_mut(), "vkCreateInstance")?;

        // Resolve `vkDestroyInstance` from libvulkan before creating an instance so cleanup
        // cannot fail and leak a created VkInstance.
        let destroy_sym = CString::new("vkDestroyInstance").map_err(|_| Error::InvalidInput)?;
        // SAFETY: `handle` is open and `destroy_sym` is a valid NUL-terminated symbol name.
        let raw_destroy = unsafe { dlsym(handle, destroy_sym.as_ptr()) };
        if raw_destroy.is_null() {
            return Err(Error::Unavailable);
        }
        // SAFETY: `vkDestroyInstance` matches `FnVkDestroyInstance` in Vulkan 1.0+ loader ABI.
        let destroy_instance_pre: FnVkDestroyInstance = unsafe { cast_fn(raw_destroy) };

        let app_name = CString::new("kest-gfx").map_err(|_| Error::InvalidInput)?;
        let app_info = VkApplicationInfo {
            s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
            p_next: core::ptr::null(),
            p_application_name: app_name.as_ptr(),
            application_version: 1,
            p_engine_name: app_name.as_ptr(),
            engine_version: 1,
            api_version: VK_API_VERSION_1_1,
        };
        let create_info = VkInstanceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
            p_next: core::ptr::null(),
            flags: 0,
            p_application_info: &app_info,
            enabled_layer_count: 0,
            pp_enabled_layer_names: core::ptr::null(),
            enabled_extension_count: 0,
            pp_enabled_extension_names: core::ptr::null(),
        };
        let mut raw_inst: *mut c_void = core::ptr::null_mut();
        // SAFETY: `create_info` and `app_info` remain alive across `vkCreateInstance`.
        let res = unsafe { create_instance(&create_info, core::ptr::null(), &mut raw_inst) };
        if res != VK_SUCCESS || raw_inst.is_null() {
            return Err(Error::Unavailable);
        }

        let destroy_instance: FnVkDestroyInstance =
            get_proc(gipa, raw_inst, "vkDestroyInstance").unwrap_or(destroy_instance_pre);
        let inst = OwnedVkInstance {
            handle: raw_inst,
            destroy: destroy_instance,
        };

        let enum_devs: FnVkEnumeratePhysicalDevices =
            get_proc(gipa, inst.handle, "vkEnumeratePhysicalDevices")?;
        let get_props: FnVkGetPhysicalDeviceProperties =
            get_proc(gipa, inst.handle, "vkGetPhysicalDeviceProperties")?;
        let enum_exts: FnVkEnumerateDeviceExtensionProperties =
            get_proc(gipa, inst.handle, "vkEnumerateDeviceExtensionProperties")?;

        let mut phys_devs = Vec::new();
        for _ in 0..3 {
            let mut count = 0u32;
            // SAFETY: Standard Vulkan two-call enumeration pattern with valid `inst.handle`.
            let rc_cnt = unsafe { enum_devs(inst.handle, &mut count, core::ptr::null_mut()) };
            if rc_cnt != VK_SUCCESS {
                return Err(Error::Unavailable);
            }
            if count == 0 {
                phys_devs.clear();
                break;
            }
            phys_devs.resize(count as usize, core::ptr::null_mut());
            // SAFETY: `phys_devs` has capacity for `count` physical device handles.
            let rc = unsafe { enum_devs(inst.handle, &mut count, phys_devs.as_mut_ptr()) };
            if rc == VK_SUCCESS {
                phys_devs.truncate(count as usize);
                break;
            }
            if rc == VK_INCOMPLETE {
                phys_devs.truncate(count as usize);
                continue;
            }
            return Err(Error::Unavailable);
        }

        let mut devices = Vec::with_capacity(phys_devs.len());
        for dev in phys_devs {
            if dev.is_null() {
                continue;
            }
            // Oversized 8-byte-aligned buffer (>= 824-byte VkPhysicalDeviceProperties).
            let mut props_buf = [0u64; 128];
            let props_bytes: &mut [u8] = {
                // SAFETY: `props_buf` is a contiguous 1024-byte aligned stack array.
                unsafe {
                    core::slice::from_raw_parts_mut(props_buf.as_mut_ptr().cast::<u8>(), 1024)
                }
            };
            // SAFETY: `dev` is a valid `VkPhysicalDevice` and `props_bytes` is >= 824 bytes aligned to 8.
            unsafe { get_props(dev, props_bytes.as_mut_ptr()) };

            let read_u32 = |off: usize| -> u32 {
                u32::from_ne_bytes([
                    props_bytes[off],
                    props_bytes[off + 1],
                    props_bytes[off + 2],
                    props_bytes[off + 3],
                ])
            };
            let api_version = read_u32(0);
            let vendor_id = read_u32(8);
            let device_id = read_u32(12);
            let kind = VulkanDeviceKind::from_raw(read_u32(16));
            let name_slice = &props_bytes[20..276];
            let nul_pos = name_slice.iter().position(|&b| b == 0).unwrap_or(256);
            let name = String::from_utf8_lossy(&name_slice[..nul_pos]).into_owned();

            let mut has_ext_fd = false;
            let mut has_dma_buf = false;
            let mut has_drm_mod = false;
            let mut exts = Vec::new();
            for _ in 0..3 {
                let mut ext_count = 0u32;
                // SAFETY: Two-call Vulkan extension enumeration with null layer name.
                let rc_cnt = unsafe {
                    enum_exts(
                        dev,
                        core::ptr::null(),
                        &mut ext_count,
                        core::ptr::null_mut(),
                    )
                };
                if rc_cnt != VK_SUCCESS || ext_count == 0 {
                    exts.clear();
                    break;
                }
                exts.resize(ext_count as usize, VkExtensionProperties::default());
                let exts_ptr = exts.as_mut_ptr();
                // SAFETY: `exts` holds `ext_count` initialized `VkExtensionProperties` entries.
                let rc = unsafe { enum_exts(dev, core::ptr::null(), &mut ext_count, exts_ptr) };
                if rc == VK_SUCCESS {
                    exts.truncate(ext_count as usize);
                    break;
                }
                if rc == VK_INCOMPLETE {
                    exts.truncate(ext_count as usize);
                    continue;
                }
                exts.clear();
                break;
            }
            for ext in &exts {
                let name_ptr = ext.extension_name.as_ptr();
                // SAFETY: `extension_name` is NUL-terminated by the Vulkan driver within 256 bytes.
                let ext_cstr = unsafe { CStr::from_ptr(name_ptr) };
                match ext_cstr.to_string_lossy().as_ref() {
                    "VK_KHR_external_memory_fd" => has_ext_fd = true,
                    "VK_EXT_external_memory_dma_buf" => has_dma_buf = true,
                    "VK_EXT_image_drm_format_modifier" => has_drm_mod = true,
                    _ => {}
                }
            }

            devices.push(VulkanDeviceInfo {
                name,
                vendor_id,
                device_id,
                api_version,
                kind,
                has_external_memory_fd: has_ext_fd,
                has_external_memory_dma_buf: has_dma_buf,
                has_drm_format_modifier: has_drm_mod,
            });
        }

        Ok(VulkanCapabilities { devices })
    }
}
