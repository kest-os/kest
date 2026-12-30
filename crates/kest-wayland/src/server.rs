//! Core Wayland protocol state machine and multi-client dispatcher.

use std::collections::{BTreeMap, VecDeque};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use kest_pal::Clock;
use kest_proto::{Error, Result};

use crate::ffi::{create_xkb_keymap_memfd, fstat_backing_size};
use crate::protocol::{
    GLOBAL_INTERFACES, find_global, find_request, wl_buffer, wl_callback, wl_compositor,
    wl_data_device, wl_data_device_manager, wl_data_offer, wl_data_source, wl_display, wl_keyboard,
    wl_output, wl_pointer, wl_region, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
    wp_fractional_scale_manager_v1, wp_fractional_scale_v1, xdg_popup, xdg_positioner, xdg_surface,
    xdg_toplevel, xdg_wm_base, zwp_confined_pointer_v1, zwp_linux_buffer_params_v1,
    zwp_linux_dmabuf_v1, zwp_locked_pointer_v1, zwp_pointer_constraints_v1,
    zwp_text_input_manager_v3, zwp_text_input_v3, zxdg_decoration_manager_v1,
    zxdg_toplevel_decoration_v1,
};
use crate::seat::{
    ButtonState, ClientId, ClipboardSelection, DataOfferState, KeyState, ModifiersState,
    PointerAxis, SeatFocus, TextInputState,
};
use crate::shm::{SharedShmPool, ShmBacking, ShmBufferSpec, ShmFormat, ShmPool, SimShmPool};
use crate::surface::{
    BufferBacking, BufferUid, CommittedBuffer, ConstraintKind, DecorationMode, DmabufBufferSpec,
    DmabufPlane, MAX_DMABUF_PLANES, PointerConstraintState, Rect, Region, SurfaceBuffer,
    SurfaceRole, SurfaceState, XdgPopupState, XdgPositionerState, XdgSurfaceState,
    XdgToplevelState,
};
use crate::wire::{
    EncodedMsg, MAX_WIRE_MSG_BYTES, MsgWriter, WireDecoder, WireEncoder, WireFd, WireHeader,
    WlFixed, peek_frame_len,
};

pub const CLIENT_ID_MIN: u32 = 1;
pub const CLIENT_ID_MAX: u32 = 0xFEFF_FFFF;
pub const SERVER_ID_MIN: u32 = 0xFF00_0000;
pub const MAX_OBJECTS_PER_CLIENT: usize = 4_096;
pub const MAX_MIME_TYPES: usize = 32;
pub const MAX_CLIENT_RX_BYTES: usize = MAX_WIRE_MSG_BYTES * 4;
pub const MAX_CLIENT_RX_FDS: usize = 64;

const INV_OBJ: u32 = wl_display::error::INVALID_OBJECT;
const INV_METH: u32 = wl_display::error::INVALID_METHOD;
const NO_MEM: u32 = wl_display::error::NO_MEMORY;
const DRM_NV12: u32 = 0x3231_564E;
const ALLOWED_DMABUF_FORMATS: &[u32] =
    &[0x3432_5241, 0x3432_5258, 0x3432_4241, 0x3432_4258, DRM_NV12];

type ProtoErr = (u32, u32, &'static str);
type ProtoRes<T = ()> = core::result::Result<T, ProtoErr>;

macro_rules! ensure {
    ($cond:expr, $obj:expr, $code:expr) => {
        if !$cond {
            return Err(($obj, $code, stringify!($code)));
        }
    };
}

fn has_cycle(mut cur: Option<u32>, forbidden: u32, next: impl Fn(u32) -> Option<u32>) -> bool {
    for _ in 0..64 {
        let Some(id) = cur else { return false };
        if id == forbidden {
            return true;
        }
        cur = next(id);
    }
    true
}

struct Req<'a> {
    obj: u32,
    ver: u32,
    dec: WireDecoder<'a>,
}

macro_rules! req_readers {
    ($( $fn:ident => $meth:ident -> $ret:ty ),* $(,)?) => {
        $( fn $fn(&mut self) -> ProtoRes<$ret> {
            self.dec.$meth().map_err(|_| self.bad(stringify!($fn)))
        } )*
    };
}

impl<'a> Req<'a> {
    fn bad(&self, msg: &'static str) -> ProtoErr {
        (self.obj, wl_display::error::INVALID_METHOD, msg)
    }
    req_readers! {
        u32 => read_u32 -> u32,
        i32 => read_i32 -> i32,
        fixed => read_fixed -> WlFixed,
        str => read_string -> String,
        opt_str => read_opt_string -> Option<String>,
    }
    fn fd(&mut self, code: u32) -> ProtoRes<WireFd> {
        self.dec.read_fd().map_err(|_| (self.obj, code, "fd"))
    }
    fn done(self) -> ProtoRes {
        let obj = self.obj;
        self.dec
            .finish()
            .map_err(|_| (obj, wl_display::error::INVALID_METHOD, "trailing"))
    }
    fn take<T>(mut self, f: impl FnOnce(&mut Self) -> ProtoRes<T>) -> ProtoRes<T> {
        let v = f(&mut self)?;
        self.done()?;
        Ok(v)
    }
    fn take_u32(self) -> ProtoRes<u32> {
        self.take(Self::u32)
    }
    fn take_u32_2(self) -> ProtoRes<(u32, u32)> {
        self.take(|s| Ok((s.u32()?, s.u32()?)))
    }
    fn take_i32_2(self) -> ProtoRes<(i32, i32)> {
        self.take(|s| Ok((s.i32()?, s.i32()?)))
    }
    fn take_rect(self) -> ProtoRes<Rect> {
        self.take(|s| Ok(Rect::new(s.i32()?, s.i32()?, s.i32()?, s.i32()?)))
    }
    fn take_str(self) -> ProtoRes<String> {
        self.take(Self::str)
    }
}

macro_rules! define_object_kinds {
    ($( $var:ident => $mod:ident ),* $(,)?) => {
        /// Kind of live Wayland protocol object stored in a client's object table.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ObjectKind { $( $var ),* }
        impl ObjectKind {
            pub const fn interface_name(self) -> &'static str {
                match self { $( Self::$var => $mod::NAME ),* }
            }
        }
    };
}

define_object_kinds! {
    Display => wl_display, Registry => wl_registry, Callback => wl_callback,
    Compositor => wl_compositor, Shm => wl_shm, ShmPool => wl_shm_pool,
    Buffer => wl_buffer, Surface => wl_surface, Region => wl_region, Output => wl_output,
    Seat => wl_seat, Pointer => wl_pointer, Keyboard => wl_keyboard,
    DataDeviceManager => wl_data_device_manager, DataDevice => wl_data_device,
    DataSource => wl_data_source, DataOffer => wl_data_offer,
    XdgWmBase => xdg_wm_base, XdgPositioner => xdg_positioner,
    XdgSurface => xdg_surface, XdgToplevel => xdg_toplevel, XdgPopup => xdg_popup,
    LinuxDmabuf => zwp_linux_dmabuf_v1, LinuxBufferParams => zwp_linux_buffer_params_v1,
    FractionalScaleManager => wp_fractional_scale_manager_v1,
    FractionalScale => wp_fractional_scale_v1,
    XdgDecorationManager => zxdg_decoration_manager_v1,
    XdgToplevelDecoration => zxdg_toplevel_decoration_v1,
    PointerConstraints => zwp_pointer_constraints_v1,
    LockedPointer => zwp_locked_pointer_v1, ConfinedPointer => zwp_confined_pointer_v1,
    TextInputManager => zwp_text_input_manager_v3, TextInput => zwp_text_input_v3,
}

impl ObjectKind {
    fn from_global(name: &str) -> Option<Self> {
        match name {
            wl_compositor::NAME => Some(Self::Compositor),
            wl_shm::NAME => Some(Self::Shm),
            wl_seat::NAME => Some(Self::Seat),
            wl_data_device_manager::NAME => Some(Self::DataDeviceManager),
            wl_output::NAME => Some(Self::Output),
            xdg_wm_base::NAME => Some(Self::XdgWmBase),
            zwp_linux_dmabuf_v1::NAME => Some(Self::LinuxDmabuf),
            wp_fractional_scale_manager_v1::NAME => Some(Self::FractionalScaleManager),
            zxdg_decoration_manager_v1::NAME => Some(Self::XdgDecorationManager),
            zwp_pointer_constraints_v1::NAME => Some(Self::PointerConstraints),
            zwp_text_input_manager_v3::NAME => Some(Self::TextInputManager),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ObjEntry {
    kind: ObjectKind,
    version: u32,
}

/// High-level compositor events emitted by [`WaylandServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerEvent {
    ClientConnected {
        client_id: ClientId,
    },
    ClientDisconnected {
        client_id: ClientId,
    },
    ProtocolError {
        client_id: ClientId,
        object_id: u32,
        code: u32,
        message: String,
    },
    SurfaceCommitted {
        client_id: ClientId,
        surface_id: u32,
        buffer_id: Option<u32>,
        size: Option<(u32, u32)>,
        commit_seq: u64,
    },
    ToplevelMapped {
        client_id: ClientId,
        surface_id: u32,
        toplevel_id: u32,
        title: String,
        app_id: String,
    },
    ToplevelMetadataChanged {
        client_id: ClientId,
        toplevel_id: u32,
        title: String,
        app_id: String,
    },
    ToplevelMoveRequested {
        client_id: ClientId,
        toplevel_id: u32,
        serial: u32,
    },
    ToplevelResizeRequested {
        client_id: ClientId,
        toplevel_id: u32,
        serial: u32,
        edges: u32,
    },
    ToplevelStateRequested {
        client_id: ClientId,
        toplevel_id: u32,
        maximized: bool,
        fullscreen: bool,
        minimized: bool,
    },
    ToplevelClosed {
        client_id: ClientId,
        toplevel_id: u32,
    },
    PopupCreated {
        client_id: ClientId,
        popup_id: u32,
        surface_id: u32,
        parent_xdg_surface: u32,
        geometry: Rect,
    },
    ClipboardSelectionChanged {
        client_id: ClientId,
        source_id: u32,
        mime_types: Vec<String>,
    },
    FrameCallbacksReady {
        client_id: ClientId,
        surface_id: u32,
        callback_ids: Vec<u32>,
    },
    DecorationModeRequested {
        client_id: ClientId,
        toplevel_id: u32,
        mode: DecorationMode,
    },
    PointerConstraintCreated {
        client_id: ClientId,
        surface_id: u32,
        object_id: u32,
        kind: ConstraintKind,
    },
    TextInputCommitted {
        client_id: ClientId,
        text_input_id: u32,
        enabled: bool,
    },
}

#[derive(Debug, Default)]
struct DmabufParamsState {
    planes: Vec<DmabufPlane>,
    used: bool,
}

#[derive(Debug, Default)]
struct DataSourceState {
    mime_types: Vec<String>,
    dnd_actions: u32,
}

#[derive(Debug, Default)]
struct ClientState {
    objects: BTreeMap<u32, ObjEntry>,
    next_server_id: u32,
    rx_buf: Vec<u8>,
    rx_fds: VecDeque<WireFd>,
    tx: WireEncoder,
    protocol_error: bool,
    sim_shm_fds: BTreeMap<u32, SimShmPool>,
    shm_pools: BTreeMap<u32, SharedShmPool>,
    buffers: BTreeMap<u32, SurfaceBuffer>,
    regions: BTreeMap<u32, Region>,
    surfaces: BTreeMap<u32, SurfaceState>,
    positioners: BTreeMap<u32, XdgPositionerState>,
    xdg_surfaces: BTreeMap<u32, XdgSurfaceState>,
    surface_to_xdg: BTreeMap<u32, u32>,
    toplevels: BTreeMap<u32, XdgToplevelState>,
    popups: BTreeMap<u32, XdgPopupState>,
    popup_stacks: BTreeMap<u32, Vec<u32>>,
    dmabuf_params: BTreeMap<u32, DmabufParamsState>,
    data_sources: BTreeMap<u32, DataSourceState>,
    data_offers: BTreeMap<u32, DataOfferState>,
    data_devices: Vec<u32>,
    pointers: Vec<u32>,
    keyboards: Vec<u32>,
    fractional_scale_to_surface: BTreeMap<u32, u32>,
    decoration_to_toplevel: BTreeMap<u32, u32>,
    constraint_to_surface: BTreeMap<u32, u32>,
    text_inputs: BTreeMap<u32, TextInputState>,
    pending_pings: VecDeque<u32>,
}

impl ClientState {
    fn new() -> Self {
        Self {
            objects: BTreeMap::from([(
                1,
                ObjEntry {
                    kind: ObjectKind::Display,
                    version: 1,
                },
            )]),
            next_server_id: SERVER_ID_MIN,
            ..Self::default()
        }
    }

    fn obj_ver(&self, id: u32) -> u32 {
        self.objects.get(&id).map_or(1, |e| e.version)
    }
    fn send(&mut self, obj: u32, op: u16, f: impl FnOnce(&mut MsgWriter<'_>) -> Result<()>) {
        if self.tx.message(obj, op, f).is_err() {
            self.protocol_error = true;
        }
    }
    fn send_empty(&mut self, obj: u32, op: u16) {
        self.send_u32s(obj, op, &[]);
    }
    fn send_u32(&mut self, obj: u32, op: u16, v: u32) {
        self.send_u32s(obj, op, &[v]);
    }
    fn send_u32s(&mut self, obj: u32, op: u16, vals: &[u32]) {
        self.send(obj, op, |w| {
            for &v in vals {
                w.put_u32(v);
            }
            Ok(())
        });
    }
    fn send_i32s(&mut self, obj: u32, op: u16, vals: &[i32]) {
        self.send(obj, op, |w| {
            for &v in vals {
                w.put_i32(v);
            }
            Ok(())
        });
    }
    fn send_str(&mut self, obj: u32, op: u16, s: &str) {
        self.send(obj, op, |w| w.put_string(s));
    }
    fn send_popup_cfg(&mut self, pop_id: u32, xdg_id: u32, g: Rect, serial: u32) {
        if let Some(xs) = self.xdg_surfaces.get_mut(&xdg_id) {
            xs.push_configure_serial(serial);
        }
        self.send_i32s(
            pop_id,
            xdg_popup::evt::CONFIGURE,
            &[g.x, g.y, g.width, g.height],
        );
        self.send_u32(xdg_id, xdg_surface::evt::CONFIGURE, serial);
    }

    fn alloc_server_id(&mut self, kind: ObjectKind, version: u32) -> Option<u32> {
        if self.objects.len() >= MAX_OBJECTS_PER_CLIENT {
            return None;
        }
        let id = self.next_server_id;
        self.next_server_id = id.checked_add(1).unwrap_or(SERVER_ID_MIN);
        if self.objects.contains_key(&id) {
            return None;
        }
        self.objects.insert(id, ObjEntry { kind, version });
        Some(id)
    }

    fn add_obj(&mut self, ctx: u32, id: u32, kind: ObjectKind, version: u32) -> ProtoRes {
        ensure!(
            (CLIENT_ID_MIN..=CLIENT_ID_MAX).contains(&id) && !self.objects.contains_key(&id),
            ctx,
            INV_OBJ
        );
        ensure!(self.objects.len() < MAX_OBJECTS_PER_CLIENT, ctx, NO_MEM);
        self.objects.insert(id, ObjEntry { kind, version });
        Ok(())
    }

    fn check_obj(&self, ctx: u32, id: u32, expected: ObjectKind) -> ProtoRes {
        match self.objects.get(&id) {
            Some(e) if e.kind == expected => Ok(()),
            Some(_) => Err((ctx, INV_OBJ, "wrong interface")),
            None => Err((ctx, INV_OBJ, "unknown object id")),
        }
    }

    fn opt_region(&self, ctx: u32, rid: u32) -> ProtoRes<Option<Region>> {
        if rid == 0 {
            return Ok(None);
        }
        self.check_obj(ctx, rid, ObjectKind::Region)?;
        Ok(self.regions.get(&rid).cloned())
    }

    fn constraint_mut(&mut self, obj: u32) -> Option<&mut PointerConstraintState> {
        let &sid = self.constraint_to_surface.get(&obj)?;
        self.surfaces.get_mut(&sid)?.pointer_constraint.as_mut()
    }

    fn destroy(&mut self, id: u32) {
        use ObjectKind as K;
        if let Some(entry) = self.objects.remove(&id) {
            match entry.kind {
                K::ShmPool => drop(self.shm_pools.remove(&id)),
                K::Buffer => drop(self.buffers.remove(&id)),
                K::Region => drop(self.regions.remove(&id)),
                K::XdgPositioner => drop(self.positioners.remove(&id)),
                K::LinuxBufferParams => drop(self.dmabuf_params.remove(&id)),
                K::DataSource => drop(self.data_sources.remove(&id)),
                K::DataOffer => drop(self.data_offers.remove(&id)),
                K::DataDevice => self.data_devices.retain(|&x| x != id),
                K::Pointer => self.pointers.retain(|&x| x != id),
                K::Keyboard => self.keyboards.retain(|&x| x != id),
                K::TextInput => drop(self.text_inputs.remove(&id)),
                K::FractionalScale => {
                    if let Some(sid) = self.fractional_scale_to_surface.remove(&id)
                        && let Some(s) = self.surfaces.get_mut(&sid)
                    {
                        s.fractional_scale_id = None;
                    }
                }
                K::XdgToplevelDecoration => {
                    if let Some(tl) = self.decoration_to_toplevel.remove(&id)
                        && let Some(t) = self.toplevels.get_mut(&tl)
                    {
                        t.decoration_id = None;
                    }
                }
                K::LockedPointer | K::ConfinedPointer => {
                    if let Some(sid) = self.constraint_to_surface.remove(&id)
                        && let Some(s) = self.surfaces.get_mut(&sid)
                    {
                        s.pointer_constraint = None;
                    }
                }
                _ => {}
            }
        }
        if (CLIENT_ID_MIN..=CLIENT_ID_MAX).contains(&id) {
            self.send_u32(1, wl_display::evt::DELETE_ID, id);
        }
    }

    fn is_buffer_referenced(&self, uid: BufferUid) -> bool {
        self.surfaces.values().any(|s| {
            s.committed.buffer_uid == Some(uid)
                || (s.pending.buffer_attached && s.pending.buffer_uid == Some(uid))
        })
    }

    fn release_buffer(&mut self, uid: BufferUid, buf_id: u32) {
        if self.is_buffer_referenced(uid) {
            return;
        }
        if let Some(buf) = self.buffers.get_mut(&buf_id)
            && buf.uid == uid
            && !buf.released
        {
            buf.released = true;
            if self.objects.contains_key(&buf_id) {
                self.send_empty(buf_id, wl_buffer::evt::RELEASE);
            }
        }
    }

    fn notify_text_input_focus(&mut self, enter: bool, surf_id: u32) {
        let op = if enter {
            zwp_text_input_v3::evt::ENTER
        } else {
            zwp_text_input_v3::evt::LEAVE
        };
        let ids: Vec<u32> = self.text_inputs.keys().copied().collect();
        for ti_id in ids {
            if let Some(ti) = self.text_inputs.get_mut(&ti_id) {
                if enter {
                    ti.focused_surface = Some(surf_id);
                } else {
                    ti.focused_surface = None;
                    ti.reset_pending();
                    ti.committed.enabled = false;
                }
            }
            self.send_u32(ti_id, op, surf_id);
        }
    }

    fn deliver_selection_offers(&mut self, sel: Option<&ClipboardSelection>) {
        for o in self.data_offers.values_mut() {
            o.valid = false;
        }
        for dev in self.data_devices.clone() {
            let ver = self.obj_ver(dev);
            let Some(s) = sel else {
                self.send_u32(dev, wl_data_device::evt::SELECTION, 0);
                continue;
            };
            if let Some(offer_id) = self.alloc_server_id(ObjectKind::DataOffer, ver) {
                self.data_offers.insert(
                    offer_id,
                    DataOfferState {
                        selection_gen: s.generation,
                        source_client: s.source_client,
                        source_id: s.source_id,
                        mime_types: s.mime_types.clone(),
                        valid: true,
                    },
                );
                self.send_u32(dev, wl_data_device::evt::DATA_OFFER, offer_id);
                for m in &s.mime_types {
                    self.send_str(offer_id, wl_data_offer::evt::OFFER, m);
                }
                self.send_u32(dev, wl_data_device::evt::SELECTION, offer_id);
            }
        }
    }
}

/// Deterministic, multi-client Wayland protocol server state machine.
#[derive(Debug)]
pub struct WaylandServer {
    next_client_id: u32,
    next_serial: u32,
    next_buffer_uid: u64,
    selection_gen: u64,
    clients: BTreeMap<ClientId, ClientState>,
    events: Vec<ServerEvent>,
    seat_focus: SeatFocus,
    clipboard: Option<ClipboardSelection>,
    output_size: (i32, i32),
}

impl Default for WaylandServer {
    fn default() -> Self {
        Self::new()
    }
}

impl WaylandServer {
    pub fn new() -> Self {
        Self {
            next_client_id: 1,
            next_serial: 1,
            next_buffer_uid: 1,
            selection_gen: 0,
            clients: BTreeMap::new(),
            events: Vec::new(),
            seat_focus: SeatFocus::default(),
            clipboard: None,
            output_size: (1920, 1080),
        }
    }

    pub fn set_output_size(&mut self, w: i32, h: i32) {
        if w > 0 && h > 0 {
            self.output_size = (w, h);
        }
    }
    fn next_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = s.wrapping_add(1).max(1);
        s
    }
    fn next_buf_uid(&mut self) -> BufferUid {
        let u = self.next_buffer_uid;
        self.next_buffer_uid = u.wrapping_add(1).max(1);
        BufferUid(u)
    }
    fn client(&self, cid: ClientId) -> &ClientState {
        self.clients.get(&cid).expect("active client")
    }
    fn client_mut(&mut self, cid: ClientId) -> &mut ClientState {
        self.clients.get_mut(&cid).expect("active client")
    }

    pub fn connect_client(&mut self) -> ClientId {
        let id = ClientId(self.next_client_id);
        self.next_client_id = self.next_client_id.wrapping_add(1).max(1);
        self.clients.insert(id, ClientState::new());
        self.events
            .push(ServerEvent::ClientConnected { client_id: id });
        id
    }

    pub fn disconnect_client(&mut self, client_id: ClientId) {
        if self.clients.remove(&client_id).is_none() {
            return;
        }
        if self
            .seat_focus
            .keyboard_focus
            .is_some_and(|(c, _)| c == client_id)
        {
            self.seat_focus.keyboard_focus = None;
        }
        if self
            .seat_focus
            .pointer_focus
            .is_some_and(|(c, _)| c == client_id)
        {
            self.seat_focus.pointer_focus = None;
        }
        if self
            .clipboard
            .as_ref()
            .is_some_and(|s| s.source_client == client_id)
        {
            self.clipboard = None;
            if let Some((fc, _)) = self.seat_focus.keyboard_focus
                && let Some(c) = self.clients.get_mut(&fc)
            {
                c.deliver_selection_offers(None);
            }
        }
        self.events
            .push(ServerEvent::ClientDisconnected { client_id });
    }

    pub fn client_count(&self) -> usize {
        self.clients.len()
    }
    pub fn client_has_error(&self, cid: ClientId) -> bool {
        self.clients.get(&cid).is_some_and(|c| c.protocol_error)
    }
    pub fn is_client_dead(&self, cid: ClientId) -> bool {
        self.client_has_error(cid)
    }
    pub fn client_object_count(&self, cid: ClientId) -> usize {
        self.clients.get(&cid).map_or(0, |c| c.objects.len())
    }
    pub fn seat_focus(&self) -> &SeatFocus {
        &self.seat_focus
    }
    pub fn clipboard_selection(&self) -> Option<&ClipboardSelection> {
        self.clipboard.as_ref()
    }
    pub fn surface(&self, cid: ClientId, id: u32) -> Option<&SurfaceState> {
        self.clients.get(&cid)?.surfaces.get(&id)
    }
    pub fn toplevel(&self, cid: ClientId, id: u32) -> Option<&XdgToplevelState> {
        self.clients.get(&cid)?.toplevels.get(&id)
    }
    pub fn text_input(&self, cid: ClientId, id: u32) -> Option<&TextInputState> {
        self.clients.get(&cid)?.text_inputs.get(&id)
    }
    pub fn dmabuf_plane_count(&self, cid: ClientId, buf_id: u32) -> Option<usize> {
        match &self.clients.get(&cid)?.buffers.get(&buf_id)?.backing {
            BufferBacking::Dmabuf(d) => Some(d.planes.len()),
            BufferBacking::Shm { .. } => None,
        }
    }

    pub fn register_sim_shm_fd(
        &mut self,
        cid: ClientId,
        sim_fd: u32,
        pool: SimShmPool,
    ) -> Result<()> {
        self.clients
            .get_mut(&cid)
            .ok_or(Error::NotFound)?
            .sim_shm_fds
            .insert(sim_fd, pool);
        Ok(())
    }
    pub fn take_outgoing(&mut self, cid: ClientId) -> (Vec<u8>, Vec<WireFd>) {
        self.clients
            .get_mut(&cid)
            .map_or_else(Default::default, |c| c.tx.take())
    }
    pub fn take_outgoing_messages(&mut self, cid: ClientId) -> Vec<EncodedMsg> {
        self.clients
            .get_mut(&cid)
            .map_or_else(Vec::new, |c| c.tx.take_messages())
    }
    pub fn drain_events(&mut self) -> Vec<ServerEvent> {
        core::mem::take(&mut self.events)
    }

    fn protocol_error(&mut self, cid: ClientId, obj: u32, code: u32, msg: &str) {
        if let Some(c) = self.clients.get_mut(&cid) {
            c.protocol_error = true;
            let _ = c.tx.message(1, wl_display::evt::ERROR, |w| {
                w.put_object(obj);
                w.put_u32(code);
                w.put_string(msg)
            });
        }
        self.events.push(ServerEvent::ProtocolError {
            client_id: cid,
            object_id: obj,
            code,
            message: msg.to_string(),
        });
    }

    pub fn feed_bytes(&mut self, cid: ClientId, bytes: &[u8], fds: Vec<WireFd>) -> Result<()> {
        self.feed_bytes_budgeted(cid, bytes, fds, usize::MAX)
            .map(|_| ())
    }

    pub fn feed_bytes_budgeted(
        &mut self,
        cid: ClientId,
        bytes: &[u8],
        fds: Vec<WireFd>,
        max_frames: usize,
    ) -> Result<usize> {
        let Some(c) = self.clients.get_mut(&cid) else {
            return Err(Error::NotFound);
        };
        if c.protocol_error {
            return Err(Error::BrokenPipe);
        }
        if c.rx_buf.len().saturating_add(bytes.len()) > MAX_CLIENT_RX_BYTES
            || c.rx_fds.len().saturating_add(fds.len()) > MAX_CLIENT_RX_FDS
        {
            self.protocol_error(cid, 1, NO_MEM, "rx queue overflow");
            return Err(Error::CorruptFrame);
        }
        c.rx_buf.extend_from_slice(bytes);
        c.rx_fds.extend(fds);

        let mut processed = 0usize;
        while processed < max_frames {
            let next_len = {
                let c = self.clients.get(&cid).ok_or(Error::NotFound)?;
                if c.protocol_error {
                    return Err(Error::InvalidInput);
                }
                match peek_frame_len(&c.rx_buf) {
                    Ok(Some(len)) => {
                        let hdr = WireHeader::decode(&c.rx_buf[..len])?;
                        if let Some(entry) = c.objects.get(&hdr.object_id)
                            && let Some(spec) =
                                find_request(entry.kind.interface_name(), hdr.opcode)
                            && c.rx_fds.len() < spec.fd_count as usize
                        {
                            break;
                        }
                        len
                    }
                    Ok(None) => break,
                    Err(_) => {
                        self.protocol_error(cid, 1, INV_METH, "bad header");
                        return Err(Error::CorruptFrame);
                    }
                }
            };
            let frame: Vec<u8> = self.client_mut(cid).rx_buf.drain(..next_len).collect();
            self.dispatch_frame(cid, &frame);
            processed += 1;
            if self.client_has_error(cid) {
                return Err(Error::InvalidInput);
            }
        }
        Ok(processed)
    }

    fn dispatch_frame(&mut self, cid: ClientId, frame: &[u8]) {
        let mut fds = match self.clients.get_mut(&cid) {
            Some(c) if !c.protocol_error => core::mem::take(&mut c.rx_fds),
            _ => return,
        };
        let dec = match WireDecoder::exact(frame, &mut fds) {
            Ok(d) => d,
            Err(_) => {
                self.client_mut(cid).rx_fds = fds;
                self.protocol_error(cid, 1, INV_METH, "corrupt frame");
                return;
            }
        };
        let hdr = dec.header();
        let Some(&entry) = self.client(cid).objects.get(&hdr.object_id) else {
            self.client_mut(cid).rx_fds = fds;
            self.protocol_error(cid, hdr.object_id, INV_OBJ, "unknown id");
            return;
        };
        if let Some(spec) = find_request(entry.kind.interface_name(), hdr.opcode)
            && spec.since > entry.version
        {
            self.client_mut(cid).rx_fds = fds;
            self.protocol_error(cid, hdr.object_id, INV_METH, "requires newer version");
            return;
        }
        let req = Req {
            obj: hdr.object_id,
            ver: entry.version,
            dec,
        };
        let res = self.dispatch_object(cid, entry.kind, hdr.opcode, req);
        self.client_mut(cid).rx_fds = fds;
        if let Err((obj, code, msg)) = res {
            self.protocol_error(cid, obj, code, msg);
        }
    }

    fn dispatch_object(
        &mut self,
        cid: ClientId,
        kind: ObjectKind,
        op: u16,
        r: Req<'_>,
    ) -> ProtoRes {
        use ObjectKind as K;
        match kind {
            K::Display | K::Registry | K::Compositor => self.on_core(cid, kind, op, r),
            K::Shm | K::ShmPool | K::Buffer | K::Region => self.on_shm_or_region(cid, kind, op, r),
            K::Surface => self.on_surface(cid, op, r),
            K::Seat | K::Pointer | K::Keyboard | K::Output => {
                self.on_seat_or_output(cid, kind, op, r)
            }
            K::DataDeviceManager | K::DataDevice | K::DataSource | K::DataOffer => {
                self.on_clipboard(cid, kind, op, r)
            }
            K::XdgWmBase | K::XdgPositioner => self.on_xdg_base(cid, kind, op, r),
            K::XdgSurface => self.on_xdg_surface(cid, op, r),
            K::XdgToplevel => self.on_xdg_toplevel(cid, op, r),
            K::XdgPopup => self.on_xdg_popup(cid, op, r),
            K::LinuxDmabuf | K::LinuxBufferParams => self.on_dmabuf(cid, kind, op, r),
            K::FractionalScaleManager
            | K::FractionalScale
            | K::XdgDecorationManager
            | K::XdgToplevelDecoration => self.on_scale_or_deco(cid, kind, op, r),
            K::PointerConstraints | K::LockedPointer | K::ConfinedPointer => {
                self.on_ptr_constraints(cid, kind, op, r)
            }
            K::TextInputManager | K::TextInput => self.on_text_input(cid, kind, op, r),
            K::Callback => Err(r.bad("callback has no requests")),
        }
    }

    fn on_core(&mut self, cid: ClientId, kind: ObjectKind, op: u16, mut r: Req<'_>) -> ProtoRes {
        use ObjectKind as K;
        let (obj, ver) = (r.obj, r.ver);
        match (kind, op) {
            (K::Display, wl_display::req::SYNC) => {
                let cb = r.take_u32()?;
                let serial = self.next_serial();
                let c = self.client_mut(cid);
                c.add_obj(obj, cb, K::Callback, 1)?;
                c.send_u32(cb, wl_callback::evt::DONE, serial);
                c.destroy(cb);
            }
            (K::Display, wl_display::req::GET_REGISTRY) => {
                let reg = r.take_u32()?;
                let c = self.client_mut(cid);
                c.add_obj(obj, reg, K::Registry, 1)?;
                for g in GLOBAL_INTERFACES {
                    c.send(reg, wl_registry::evt::GLOBAL, |w| {
                        w.put_u32(g.name);
                        w.put_string(g.interface)?;
                        w.put_u32(g.version);
                        Ok(())
                    });
                }
            }
            (K::Registry, wl_registry::req::BIND) => {
                use wl_output::evt as OE;
                let (name, iface, bver, new_id) = (r.u32()?, r.str()?, r.u32()?, r.u32()?);
                r.done()?;
                let g = find_global(name).ok_or((obj, INV_OBJ, "unknown global"))?;
                ensure!(
                    g.interface == iface && (1..=g.version).contains(&bver),
                    obj,
                    INV_METH
                );
                let gk = K::from_global(&iface).ok_or((
                    obj,
                    wl_display::error::IMPLEMENTATION,
                    "unmapped",
                ))?;
                let (ow, oh) = self.output_size;
                let c = self.client_mut(cid);
                c.add_obj(obj, new_id, gk, bver)?;
                match gk {
                    K::Shm => {
                        c.send_u32(new_id, wl_shm::evt::FORMAT, wl_shm::format::ARGB8888);
                        c.send_u32(new_id, wl_shm::evt::FORMAT, wl_shm::format::XRGB8888);
                    }
                    K::Seat => {
                        let caps = wl_seat::capability::POINTER | wl_seat::capability::KEYBOARD;
                        c.send_u32(new_id, wl_seat::evt::CAPABILITIES, caps);
                        if bver >= 2 {
                            c.send_str(new_id, wl_seat::evt::NAME, "seat0");
                        }
                    }
                    K::Output => {
                        c.send(new_id, OE::GEOMETRY, |w| {
                            for v in [0, 0, 310, 174, wl_output::subpixel::NONE as i32] {
                                w.put_i32(v);
                            }
                            w.put_string("Kest")?;
                            w.put_string("Virtual")?;
                            w.put_i32(wl_output::transform::NORMAL as i32);
                            Ok(())
                        });
                        let mf = (wl_output::mode::CURRENT | wl_output::mode::PREFERRED) as i32;
                        c.send_i32s(new_id, OE::MODE, &[mf, ow, oh, 60_000]);
                        if bver >= 2 {
                            c.send_u32(new_id, OE::SCALE, 1);
                        }
                        if bver >= 4 {
                            c.send_str(new_id, OE::NAME, "KEST-1");
                            c.send_str(new_id, OE::DESCRIPTION, "Kest Virtual Output");
                        }
                        if bver >= 2 {
                            c.send_empty(new_id, OE::DONE);
                        }
                    }
                    K::LinuxDmabuf => {
                        for &fmt in ALLOWED_DMABUF_FORMATS {
                            c.send_u32(new_id, zwp_linux_dmabuf_v1::evt::FORMAT, fmt);
                            if bver >= 3 {
                                c.send_u32s(
                                    new_id,
                                    zwp_linux_dmabuf_v1::evt::MODIFIER,
                                    &[fmt, 0, 0],
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            (K::Compositor, wl_compositor::req::CREATE_SURFACE) => {
                let id = r.take_u32()?;
                let c = self.client_mut(cid);
                c.add_obj(obj, id, K::Surface, ver)?;
                c.surfaces.insert(id, SurfaceState::new(id));
            }
            (K::Compositor, wl_compositor::req::CREATE_REGION) => {
                let id = r.take_u32()?;
                let c = self.client_mut(cid);
                c.add_obj(obj, id, K::Region, ver)?;
                c.regions.insert(id, Region::default());
            }
            _ => return Err(r.bad("unknown core opcode")),
        }
        Ok(())
    }

    fn on_shm_or_region(
        &mut self,
        cid: ClientId,
        kind: ObjectKind,
        op: u16,
        mut r: Req<'_>,
    ) -> ProtoRes {
        use ObjectKind as K;
        use wl_shm::error as E;
        let (obj, ver) = (r.obj, r.ver);
        match (kind, op) {
            (K::Shm, wl_shm::req::CREATE_POOL) => {
                let (pool_id, sz) = (r.u32()?, r.i32()?);
                let fd = r.fd(E::INVALID_FD)?;
                r.done()?;
                ensure!(sz > 0, obj, E::INVALID_STRIDE);
                let size = sz as usize;
                let c = self.client_mut(cid);
                let backing = match fd {
                    WireFd::Os(f) => ShmBacking::Os(
                        ShmPool::from_fd(f, size)
                            .map_err(|_| (obj, E::INVALID_FD, "bad shm fd"))?,
                    ),
                    WireFd::Sim(id) => {
                        let mut p = c.sim_shm_fds.remove(&id).ok_or((
                            obj,
                            E::INVALID_FD,
                            "unknown sim fd",
                        ))?;
                        p.map_size(size)
                            .map_err(|_| (obj, E::INVALID_FD, "undersized sim shm"))?;
                        ShmBacking::Sim(p)
                    }
                };
                c.add_obj(obj, pool_id, K::ShmPool, ver)?;
                c.shm_pools.insert(pool_id, SharedShmPool::new(backing));
            }
            (K::ShmPool, wl_shm_pool::req::CREATE_BUFFER) => {
                let (buf_id, off, w, h, stride, fmt_raw) =
                    (r.u32()?, r.i32()?, r.i32()?, r.i32()?, r.i32()?, r.u32()?);
                r.done()?;
                let format =
                    ShmFormat::from_wl(fmt_raw).ok_or((obj, E::INVALID_FORMAT, "bad format"))?;
                ensure!(
                    off >= 0 && w > 0 && h > 0 && stride > 0,
                    obj,
                    E::INVALID_STRIDE
                );
                let spec = ShmBufferSpec {
                    offset: off as u32,
                    width: w as u32,
                    height: h as u32,
                    stride: stride as u32,
                    format,
                };
                let uid = self.next_buf_uid();
                let c = self.client_mut(cid);
                let pool = c.shm_pools.get(&obj).unwrap().clone();
                spec.validate(pool.len())
                    .map_err(|_| (obj, E::INVALID_STRIDE, "buffer OOB"))?;
                c.add_obj(obj, buf_id, K::Buffer, ver)?;
                c.buffers.insert(
                    buf_id,
                    SurfaceBuffer {
                        uid,
                        buffer_id: buf_id,
                        backing: BufferBacking::Shm { pool, spec },
                        released: true,
                    },
                );
            }
            (K::ShmPool, wl_shm_pool::req::DESTROY)
            | (K::Buffer, wl_buffer::req::DESTROY)
            | (K::Region, wl_region::req::DESTROY) => {
                r.done()?;
                self.client_mut(cid).destroy(obj);
            }
            (K::ShmPool, wl_shm_pool::req::RESIZE) => {
                let sz = r.take(Req::i32)?;
                ensure!(sz > 0, obj, E::INVALID_STRIDE);
                self.client(cid)
                    .shm_pools
                    .get(&obj)
                    .unwrap()
                    .resize(sz as usize)
                    .map_err(|_| (obj, E::INVALID_FD, "shm resize failed"))?;
            }
            (K::Region, wl_region::req::ADD | wl_region::req::SUBTRACT) => {
                let rect = r.take_rect()?;
                let reg = self.client_mut(cid).regions.get_mut(&obj).unwrap();
                if op == wl_region::req::ADD {
                    reg.add(rect);
                } else {
                    reg.subtract(rect);
                }
            }
            _ => return Err(r.bad("unknown shm/buffer/region opcode")),
        }
        Ok(())
    }

    fn on_surface(&mut self, cid: ClientId, op: u16, mut r: Req<'_>) -> ProtoRes {
        use wl_surface::{error as E, req as R};
        let (obj, ver) = (r.obj, r.ver);
        if op == R::DESTROY {
            r.done()?;
            if let Some(&xdg_id) = self.client(cid).surface_to_xdg.get(&obj) {
                return Err((
                    xdg_id,
                    xdg_surface::error::DEFUNCT_ROLE_OBJECT,
                    "xdg_surface still alive",
                ));
            }
            self.teardown_surface(cid, obj);
            return Ok(());
        }
        if op == R::COMMIT {
            r.done()?;
            return self.commit_surface(cid, obj);
        }
        let c = self.client_mut(cid);
        match op {
            R::ATTACH => {
                let (buf_id, x, y) = (r.u32()?, r.i32()?, r.i32()?);
                r.done()?;
                ensure!(ver < 5 || (x == 0 && y == 0), obj, E::INVALID_OFFSET);
                let attached = if buf_id == 0 {
                    None
                } else {
                    c.check_obj(obj, buf_id, ObjectKind::Buffer)?;
                    Some((c.buffers.get(&buf_id).unwrap().uid, buf_id))
                };
                let prev_pending = {
                    let p = &mut c.surfaces.get_mut(&obj).unwrap().pending;
                    let prev = p
                        .buffer_attached
                        .then(|| p.buffer_uid.zip(p.buffer_id))
                        .flatten();
                    p.buffer_attached = true;
                    (p.buffer_uid, p.buffer_id) = match attached {
                        Some((uid, id)) => (Some(uid), Some(id)),
                        None => (None, None),
                    };
                    if ver < 5 {
                        p.attach_offset = (x, y);
                    }
                    prev
                };
                if let Some((prev_uid, prev_id)) = prev_pending
                    && Some(prev_uid) != attached.map(|(u, _)| u)
                {
                    c.release_buffer(prev_uid, prev_id);
                }
            }
            R::FRAME => {
                let cb = r.take_u32()?;
                c.add_obj(obj, cb, ObjectKind::Callback, 1)?;
                c.surfaces
                    .get_mut(&obj)
                    .unwrap()
                    .pending
                    .frame_callbacks
                    .push(cb);
            }
            R::SET_OPAQUE_REGION | R::SET_INPUT_REGION => {
                let reg = c.opt_region(obj, r.take_u32()?)?;
                let p = &mut c.surfaces.get_mut(&obj).unwrap().pending;
                if op == R::SET_OPAQUE_REGION {
                    p.opaque_region = Some(reg);
                } else {
                    p.input_region = Some(reg);
                }
            }
            _ => {
                let p = &mut c.surfaces.get_mut(&obj).unwrap().pending;
                match op {
                    R::DAMAGE => p.surface_damage.add(r.take_rect()?),
                    R::DAMAGE_BUFFER => p.buffer_damage.add(r.take_rect()?),
                    R::SET_BUFFER_TRANSFORM => {
                        let tr = r.take(Req::i32)?;
                        ensure!((0..=7).contains(&tr), obj, E::INVALID_TRANSFORM);
                        p.buffer_transform = tr;
                    }
                    R::SET_BUFFER_SCALE => {
                        let sc = r.take(Req::i32)?;
                        ensure!(sc > 0, obj, E::INVALID_SCALE);
                        p.buffer_scale = sc;
                    }
                    R::OFFSET => p.attach_offset = r.take_i32_2()?,
                    _ => return Err(r.bad("unknown wl_surface opcode")),
                }
            }
        }
        Ok(())
    }

    fn teardown_surface(&mut self, cid: ClientId, surf_id: u32) {
        let c = self.client_mut(cid);
        if let Some(s) = c.surfaces.remove(&surf_id) {
            let cbuf = s.committed.buffer_uid.zip(s.committed.buffer_id);
            let pbuf = s
                .pending
                .buffer_attached
                .then(|| s.pending.buffer_uid.zip(s.pending.buffer_id))
                .flatten();
            for cb in s
                .pending
                .frame_callbacks
                .into_iter()
                .chain(s.committed.frame_callbacks)
            {
                c.destroy(cb);
            }
            if let Some(fs) = s.fractional_scale_id {
                c.fractional_scale_to_surface.remove(&fs);
            }
            if let Some(pc) = s.pointer_constraint {
                c.constraint_to_surface.remove(&pc.object_id);
            }
            for (uid, bid) in cbuf.into_iter().chain(pbuf) {
                c.release_buffer(uid, bid);
            }
        }
        c.surface_to_xdg.remove(&surf_id);
        c.destroy(surf_id);
        if self.seat_focus.keyboard_focus == Some((cid, surf_id)) {
            self.seat_focus.keyboard_focus = None;
            self.clear_keyboard_focus_on(cid, surf_id, true);
        }
        if self.seat_focus.pointer_focus == Some((cid, surf_id)) {
            self.seat_focus.pointer_focus = None;
            let s = self.next_serial();
            let _ = self.fanout_u32s(cid, true, wl_pointer::evt::LEAVE, &[s, surf_id]);
        }
    }

    fn commit_surface(&mut self, cid: ClientId, surf_id: u32) -> ProtoRes {
        let c = self.client(cid);
        let s = c.surfaces.get(&surf_id).unwrap();
        let (attached, buf_opt, scale, xdg_opt) = (
            s.pending.buffer_attached,
            s.pending.buffer_id,
            s.pending.buffer_scale as u32,
            c.surface_to_xdg.get(&surf_id).copied(),
        );

        let (mut auto_cfg_tl, mut auto_cfg_pop) = (None, None);
        if let Some(xdg_id) = xdg_opt {
            let xs = c.xdg_surfaces.get(&xdg_id).unwrap();
            let attaching = attached && buf_opt.is_some();
            ensure!(
                !(attaching && xs.toplevel_id.is_none() && xs.popup_id.is_none()),
                xdg_id,
                xdg_surface::error::NOT_CONSTRUCTED
            );
            ensure!(
                !(attaching && xs.needs_configure),
                xdg_id,
                xdg_surface::error::UNCONFIGURED_BUFFER
            );
            if !attaching && xs.needs_configure && xs.pending_configure_serials.is_empty() {
                auto_cfg_tl = xs.toplevel_id;
                auto_cfg_pop = xs.popup_id.map(|p| (xdg_id, p));
            }
            if let Some(tl_id) = xs.toplevel_id {
                let tl = c.toplevels.get(&tl_id).unwrap();
                let (mn, mx) = (
                    tl.pending_min_size.unwrap_or(tl.min_size),
                    tl.pending_max_size.unwrap_or(tl.max_size),
                );
                ensure!(
                    (mx.0 == 0 || mn.0 <= mx.0) && (mx.1 == 0 || mn.1 <= mx.1),
                    tl_id,
                    xdg_toplevel::error::INVALID_SIZE
                );
            }
        }

        let check_dims = |d: (u32, u32)| -> ProtoRes {
            ensure!(
                d.0.is_multiple_of(scale) && d.1.is_multiple_of(scale),
                surf_id,
                wl_surface::error::INVALID_SIZE
            );
            Ok(())
        };
        let validated = if attached && let Some(buf_id) = buf_opt {
            let buf = c
                .buffers
                .get(&buf_id)
                .filter(|b| s.pending.buffer_uid == Some(b.uid))
                .ok_or((surf_id, INV_OBJ, "dead buffer"))?;
            let dims = buf.dimensions();
            check_dims(dims)?;
            let handle = match &buf.backing {
                BufferBacking::Shm { pool, spec } => {
                    let px = pool.read_buffer_argb8888(spec).map_err(|e| {
                        let code = if e == Error::Io {
                            wl_shm::error::INVALID_FD
                        } else {
                            wl_shm::error::INVALID_STRIDE
                        };
                        (surf_id, code, "shm snapshot failed")
                    })?;
                    CommittedBuffer::Shm {
                        width: spec.width,
                        height: spec.height,
                        pixels: Arc::new(px),
                    }
                }
                BufferBacking::Dmabuf(d) => CommittedBuffer::Dmabuf {
                    width: d.width,
                    height: d.height,
                    format: d.format,
                },
            };
            Some((buf.uid, handle, dims))
        } else {
            if !attached && let Some(dims) = s.committed.buffer_size {
                check_dims(dims)?;
            }
            None
        };

        let (cbs, committed_buf, committed_size, commit_seq, newly_mapped_tl) = {
            let c = self.client_mut(cid);
            if let Some((uid, _, _)) = &validated
                && let Some(bid) = buf_opt
                && let Some(b) = c.buffers.get_mut(&bid)
                && b.uid == *uid
            {
                b.released = false;
            }
            let s = c.surfaces.get_mut(&surf_id).unwrap();
            let was_mapped = s.mapped;
            let (released, cbs) = s.apply_commit(validated);
            let (mut mapped_tl, mut unmapped) = (None, false);
            if matches!(
                s.role,
                SurfaceRole::XdgToplevel(_) | SurfaceRole::XdgPopup(_)
            ) {
                if s.committed.buffer_id.is_some() {
                    if !was_mapped && let SurfaceRole::XdgToplevel(tl_id) = s.role {
                        mapped_tl = Some(tl_id);
                    }
                    s.mapped = true;
                } else if was_mapped {
                    (s.mapped, unmapped) = (false, true);
                }
            }
            let res = (
                cbs,
                s.committed.buffer_id,
                s.committed.buffer_size,
                s.committed.commit_seq,
                mapped_tl,
            );
            if let Some(xdg_id) = xdg_opt {
                let xs = c.xdg_surfaces.get_mut(&xdg_id).unwrap();
                xs.initial_commit_done = true;
                if let Some(g) = xs.pending_window_geometry.take() {
                    xs.window_geometry = Some(g);
                }
                if unmapped {
                    xs.pending_configure_serials.clear();
                    (
                        xs.needs_configure,
                        xs.last_acked_serial,
                        xs.initial_commit_done,
                    ) = (true, None, false);
                }
                if let Some(tl_id) = xs.toplevel_id {
                    let tl = c.toplevels.get_mut(&tl_id).unwrap();
                    if let Some(mn) = tl.pending_min_size.take() {
                        tl.min_size = mn;
                    }
                    if let Some(mx) = tl.pending_max_size.take() {
                        tl.max_size = mx;
                    }
                }
            }
            if let Some((old_uid, old_id)) = released {
                c.release_buffer(old_uid, old_id);
            }
            res
        };

        if let Some(tl_id) = auto_cfg_tl {
            if self.send_toplevel_configure(cid, tl_id, 0, 0, &[]).is_err() {
                self.client_mut(cid).protocol_error = true;
            }
        } else if let Some((xdg_id, pop_id)) = auto_cfg_pop {
            let serial = self.next_serial();
            let c = self.client_mut(cid);
            if let Some(geom) = c.popups.get(&pop_id).map(|p| p.geometry) {
                c.send_popup_cfg(pop_id, xdg_id, geom, serial);
            }
        }
        if let Some(tl_id) = newly_mapped_tl
            && let Some(tl) = self.toplevel(cid, tl_id).cloned()
        {
            self.events.push(ServerEvent::ToplevelMapped {
                client_id: cid,
                surface_id: surf_id,
                toplevel_id: tl_id,
                title: tl.title,
                app_id: tl.app_id,
            });
        }
        self.events.push(ServerEvent::SurfaceCommitted {
            client_id: cid,
            surface_id: surf_id,
            buffer_id: committed_buf,
            size: committed_size,
            commit_seq,
        });
        if !cbs.is_empty() {
            self.events.push(ServerEvent::FrameCallbacksReady {
                client_id: cid,
                surface_id: surf_id,
                callback_ids: cbs,
            });
        }
        Ok(())
    }

    fn on_seat_or_output(
        &mut self,
        cid: ClientId,
        kind: ObjectKind,
        op: u16,
        mut r: Req<'_>,
    ) -> ProtoRes {
        use ObjectKind as K;
        let (obj, ver) = (r.obj, r.ver);
        let c = self.client_mut(cid);
        match (kind, op) {
            (K::Seat, wl_seat::req::GET_POINTER) => {
                let id = r.take_u32()?;
                c.add_obj(obj, id, K::Pointer, ver)?;
                c.pointers.push(id);
            }
            (K::Seat, wl_seat::req::GET_KEYBOARD) => {
                let id = r.take_u32()?;
                c.add_obj(obj, id, K::Keyboard, ver)?;
                c.keyboards.push(id);
                if let Ok((fd, size)) = create_xkb_keymap_memfd() {
                    c.send(id, wl_keyboard::evt::KEYMAP, |w| {
                        w.put_u32(wl_keyboard::keymap_format::XKB_V1);
                        w.put_fd(WireFd::Os(fd))?;
                        w.put_u32(size);
                        Ok(())
                    });
                }
                if ver >= 4 {
                    c.send_i32s(id, wl_keyboard::evt::REPEAT_INFO, &[25, 400]);
                }
            }
            (K::Seat, wl_seat::req::GET_TOUCH) => {
                return Err((obj, wl_seat::error::MISSING_CAPABILITY, "no touch"));
            }
            (K::Seat, wl_seat::req::RELEASE)
            | (K::Output, wl_output::req::RELEASE)
            | (K::Keyboard, wl_keyboard::req::RELEASE)
            | (K::Pointer, wl_pointer::req::RELEASE) => {
                r.done()?;
                c.destroy(obj);
            }
            (K::Pointer, wl_pointer::req::SET_CURSOR) => {
                let (_s, sid, _hx, _hy) = (r.u32()?, r.u32()?, r.i32()?, r.i32()?);
                r.done()?;
                if sid != 0 {
                    c.check_obj(obj, sid, K::Surface)?;
                    let s = c.surfaces.get_mut(&sid).unwrap();
                    ensure!(s.role.can_be_cursor(), obj, wl_pointer::error::ROLE);
                    s.role = SurfaceRole::Cursor;
                }
            }
            _ => return Err(r.bad("unknown seat/output opcode")),
        }
        Ok(())
    }

    fn on_clipboard(
        &mut self,
        cid: ClientId,
        kind: ObjectKind,
        op: u16,
        mut r: Req<'_>,
    ) -> ProtoRes {
        use ObjectKind as K;
        use wl_data_device::req as DDR;
        use wl_data_device_manager::req as DMR;
        use wl_data_offer::req as DOR;
        use wl_data_source::req as DSR;
        let (obj, ver) = (r.obj, r.ver);
        match (kind, op) {
            (K::DataDeviceManager, DMR::CREATE_DATA_SOURCE) => {
                let id = r.take_u32()?;
                let c = self.client_mut(cid);
                c.add_obj(obj, id, K::DataSource, ver)?;
                c.data_sources.insert(id, DataSourceState::default());
            }
            (K::DataDeviceManager, DMR::GET_DATA_DEVICE) => {
                let (id, seat) = r.take_u32_2()?;
                let c = self.client_mut(cid);
                c.check_obj(obj, seat, K::Seat)?;
                c.add_obj(obj, id, K::DataDevice, ver)?;
                c.data_devices.push(id);
            }
            (K::DataSource, DSR::OFFER) => {
                let mime = r.take_str()?;
                let ds = self.client_mut(cid).data_sources.get_mut(&obj).unwrap();
                if ds.mime_types.len() < MAX_MIME_TYPES && !ds.mime_types.contains(&mime) {
                    ds.mime_types.push(mime);
                }
            }
            (K::DataSource, DSR::DESTROY) => {
                r.done()?;
                self.client_mut(cid).destroy(obj);
                if self
                    .clipboard
                    .as_ref()
                    .is_some_and(|s| s.source_client == cid && s.source_id == obj)
                {
                    self.clipboard = None;
                    if let Some((fc, _)) = self.seat_focus.keyboard_focus
                        && let Some(fs) = self.clients.get_mut(&fc)
                    {
                        fs.deliver_selection_offers(None);
                    }
                }
            }
            (K::DataSource, DSR::SET_ACTIONS) => {
                let a = r.take_u32()?;
                ensure!(
                    (a & !0x7) == 0,
                    obj,
                    wl_data_source::error::INVALID_ACTION_MASK
                );
                self.client_mut(cid)
                    .data_sources
                    .get_mut(&obj)
                    .unwrap()
                    .dnd_actions = a;
            }
            (K::DataDevice, DDR::START_DRAG) => {
                let (src, orig, icon, _s) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
                r.done()?;
                let c = self.client(cid);
                if src != 0 {
                    c.check_obj(obj, src, K::DataSource)?;
                }
                c.check_obj(obj, orig, K::Surface)?;
                if icon != 0 {
                    c.check_obj(obj, icon, K::Surface)?;
                }
            }
            (K::DataDevice, DDR::SET_SELECTION) => {
                let (source, serial) = r.take_u32_2()?;
                let new_mimes = if source == 0 {
                    Vec::new()
                } else {
                    let c = self.client(cid);
                    c.check_obj(obj, source, K::DataSource)?;
                    c.data_sources
                        .get(&source)
                        .map(|d| d.mime_types.clone())
                        .unwrap_or_default()
                };
                if self
                    .seat_focus
                    .keyboard_focus
                    .is_none_or(|(fc, _)| fc != cid)
                {
                    return Ok(());
                }
                if let Some(prev) = self.clipboard.take()
                    && (prev.source_client != cid || prev.source_id != source)
                    && let Some(pc) = self.clients.get_mut(&prev.source_client)
                    && pc.objects.contains_key(&prev.source_id)
                {
                    pc.send_empty(prev.source_id, wl_data_source::evt::CANCELLED);
                }
                self.selection_gen = self.selection_gen.wrapping_add(1).max(1);
                if source != 0 {
                    self.clipboard = Some(ClipboardSelection {
                        generation: self.selection_gen,
                        source_client: cid,
                        source_id: source,
                        mime_types: new_mimes.clone(),
                        serial,
                    });
                }
                self.events.push(ServerEvent::ClipboardSelectionChanged {
                    client_id: cid,
                    source_id: source,
                    mime_types: new_mimes,
                });
                let sel = self.clipboard.clone();
                self.client_mut(cid).deliver_selection_offers(sel.as_ref());
            }
            (K::DataDevice, DDR::RELEASE) | (K::DataOffer, DOR::DESTROY) => {
                r.done()?;
                self.client_mut(cid).destroy(obj);
            }
            (K::DataOffer, DOR::ACCEPT) => {
                let _ = (r.u32()?, r.opt_str()?);
                r.done()?;
            }
            (K::DataOffer, DOR::RECEIVE) => {
                let (mime, fd) = (r.str()?, r.fd(INV_METH)?);
                r.done()?;
                if self
                    .seat_focus
                    .keyboard_focus
                    .is_some_and(|(fc, _)| fc == cid)
                    && let Some(off) = self.client(cid).data_offers.get(&obj).cloned()
                    && off.valid
                    && self
                        .clipboard
                        .as_ref()
                        .is_some_and(|s| s.generation == off.selection_gen)
                    && off.mime_types.contains(&mime)
                    && let Some(sc) = self.clients.get_mut(&off.source_client)
                    && sc.objects.contains_key(&off.source_id)
                {
                    sc.send(off.source_id, wl_data_source::evt::SEND, |w| {
                        w.put_string(&mime)?;
                        w.put_fd(fd)
                    });
                }
            }
            (K::DataOffer, DOR::FINISH) => r.done()?,
            (K::DataOffer, DOR::SET_ACTIONS) => {
                let (a, p) = r.take_u32_2()?;
                ensure!(
                    (a & !0x7) == 0 && (p & !0x7) == 0,
                    obj,
                    wl_data_offer::error::INVALID_ACTION_MASK
                );
            }
            _ => return Err(r.bad("unknown data_device opcode")),
        }
        Ok(())
    }

    fn on_xdg_base(&mut self, cid: ClientId, kind: ObjectKind, op: u16, r: Req<'_>) -> ProtoRes {
        use ObjectKind as K;
        use xdg_positioner::{error as PE, req as PR};
        use xdg_wm_base::{error as WE, req as WR};
        let (obj, ver) = (r.obj, r.ver);
        let c = self.client_mut(cid);
        match (kind, op) {
            (K::XdgWmBase, WR::DESTROY) => {
                r.done()?;
                ensure!(c.xdg_surfaces.is_empty(), obj, WE::DEFUNCT_SURFACES);
                c.destroy(obj);
            }
            (K::XdgWmBase, WR::CREATE_POSITIONER) => {
                let id = r.take_u32()?;
                c.add_obj(obj, id, K::XdgPositioner, ver)?;
                c.positioners.insert(id, XdgPositionerState::default());
            }
            (K::XdgWmBase, WR::GET_XDG_SURFACE) => {
                let (xdg_id, surf_id) = r.take_u32_2()?;
                c.check_obj(obj, surf_id, K::Surface)?;
                ensure!(!c.surface_to_xdg.contains_key(&surf_id), obj, WE::ROLE);
                let s = c.surfaces.get(&surf_id).unwrap();
                let is_cur = matches!(s.role, SurfaceRole::Cursor | SurfaceRole::DestroyedCursor);
                ensure!(!is_cur, obj, WE::ROLE);
                let has_buf = s.committed.buffer_id.is_some()
                    || (s.pending.buffer_attached && s.pending.buffer_id.is_some());
                ensure!(!has_buf, obj, WE::INVALID_SURFACE_STATE);
                c.add_obj(obj, xdg_id, K::XdgSurface, ver)?;
                c.xdg_surfaces
                    .insert(xdg_id, XdgSurfaceState::new(xdg_id, surf_id));
                c.surface_to_xdg.insert(surf_id, xdg_id);
            }
            (K::XdgWmBase, WR::PONG) => {
                let serial = r.take_u32()?;
                if let Some(pos) = c.pending_pings.iter().position(|&s| s == serial) {
                    c.pending_pings.remove(pos);
                }
            }
            (K::XdgPositioner, PR::DESTROY) => {
                r.done()?;
                c.destroy(obj);
            }
            (K::XdgPositioner, PR::SET_SIZE) => {
                let (w, h) = r.take_i32_2()?;
                ensure!(w > 0 && h > 0, obj, PE::INVALID_INPUT);
                c.positioners.get_mut(&obj).unwrap().size = (w, h);
            }
            (K::XdgPositioner, PR::SET_ANCHOR_RECT) => {
                let rect = r.take_rect()?;
                ensure!(rect.width > 0 && rect.height > 0, obj, PE::INVALID_INPUT);
                c.positioners.get_mut(&obj).unwrap().anchor_rect = rect;
            }
            (
                K::XdgPositioner,
                PR::SET_ANCHOR | PR::SET_GRAVITY | PR::SET_CONSTRAINT_ADJUSTMENT,
            ) => {
                let v = r.take_u32()?;
                ensure!(
                    op == PR::SET_CONSTRAINT_ADJUSTMENT || v <= 8,
                    obj,
                    PE::INVALID_INPUT
                );
                let p = c.positioners.get_mut(&obj).unwrap();
                match op {
                    PR::SET_ANCHOR => p.anchor = v,
                    PR::SET_GRAVITY => p.gravity = v,
                    _ => p.constraint_adjustment = v,
                }
            }
            (K::XdgPositioner, PR::SET_OFFSET) => {
                c.positioners.get_mut(&obj).unwrap().offset = r.take_i32_2()?
            }
            (K::XdgPositioner, PR::SET_REACTIVE) => {
                r.done()?;
                c.positioners.get_mut(&obj).unwrap().reactive = true;
            }
            (K::XdgPositioner, PR::SET_PARENT_SIZE) => drop(r.take_i32_2()?),
            (K::XdgPositioner, PR::SET_PARENT_CONFIGURE) => drop(r.take_u32()?),
            _ => return Err(r.bad("unknown xdg_wm_base/positioner opcode")),
        }
        Ok(())
    }

    fn on_xdg_surface(&mut self, cid: ClientId, op: u16, mut r: Req<'_>) -> ProtoRes {
        use xdg_surface::{error as E, req as R};
        use xdg_wm_base::error as WE;
        let (obj, ver) = (r.obj, r.ver);
        let c = self.client_mut(cid);
        match op {
            R::DESTROY => {
                r.done()?;
                let xs = c.xdg_surfaces.get(&obj).unwrap();
                ensure!(
                    xs.toplevel_id.is_none() && xs.popup_id.is_none(),
                    obj,
                    E::DEFUNCT_ROLE_OBJECT
                );
                let s = xs.surface_id;
                c.surface_to_xdg.remove(&s);
                c.xdg_surfaces.remove(&obj);
                c.destroy(obj);
            }
            R::GET_TOPLEVEL => {
                let tl_id = r.take_u32()?;
                let xs = c.xdg_surfaces.get(&obj).unwrap();
                ensure!(
                    xs.toplevel_id.is_none() && xs.popup_id.is_none(),
                    obj,
                    E::ALREADY_CONSTRUCTED
                );
                let surf_id = xs.surface_id;
                ensure!(
                    c.surfaces
                        .get(&surf_id)
                        .is_some_and(|s| s.role.can_be_toplevel()),
                    obj,
                    WE::ROLE
                );
                c.add_obj(obj, tl_id, ObjectKind::XdgToplevel, ver)?;
                c.xdg_surfaces.get_mut(&obj).unwrap().toplevel_id = Some(tl_id);
                if let Some(s) = c.surfaces.get_mut(&surf_id) {
                    s.role = SurfaceRole::XdgToplevel(tl_id);
                }
                c.toplevels
                    .insert(tl_id, XdgToplevelState::new(tl_id, obj, surf_id));
            }
            R::GET_POPUP => {
                let (pop_id, parent_id, pos_id) = (r.u32()?, r.u32()?, r.u32()?);
                r.done()?;
                ensure!(
                    parent_id != 0 && parent_id != obj,
                    obj,
                    WE::INVALID_POPUP_PARENT
                );
                c.check_obj(obj, parent_id, ObjectKind::XdgSurface)?;
                let parent_of = |id| {
                    c.xdg_surfaces
                        .get(&id)?
                        .popup_id
                        .and_then(|p| c.popups.get(&p))
                        .map(|p| p.parent_xdg_surface)
                };
                ensure!(
                    !has_cycle(Some(parent_id), obj, parent_of),
                    obj,
                    WE::INVALID_POPUP_PARENT
                );
                c.check_obj(obj, pos_id, ObjectKind::XdgPositioner)?;
                let pos = *c.positioners.get(&pos_id).unwrap();
                ensure!(pos.is_complete(), obj, WE::INVALID_POSITIONER);
                let xs = c.xdg_surfaces.get(&obj).unwrap();
                ensure!(
                    xs.toplevel_id.is_none() && xs.popup_id.is_none(),
                    obj,
                    E::ALREADY_CONSTRUCTED
                );
                let surf_id = xs.surface_id;
                ensure!(
                    c.surfaces
                        .get(&surf_id)
                        .is_some_and(|s| s.role.can_be_popup()),
                    obj,
                    WE::ROLE
                );
                let mut root_xdg = parent_id;
                while let Some(next) = parent_of(root_xdg) {
                    root_xdg = next;
                }
                let geom = pos.computed_geometry();
                c.add_obj(obj, pop_id, ObjectKind::XdgPopup, ver)?;
                c.xdg_surfaces.get_mut(&obj).unwrap().popup_id = Some(pop_id);
                if let Some(s) = c.surfaces.get_mut(&surf_id) {
                    s.role = SurfaceRole::XdgPopup(pop_id);
                }
                c.popup_stacks.entry(root_xdg).or_default().push(pop_id);
                c.popups.insert(
                    pop_id,
                    XdgPopupState {
                        popup_id: pop_id,
                        xdg_surface_id: obj,
                        root_xdg_surface: root_xdg,
                        surface_id: surf_id,
                        parent_xdg_surface: parent_id,
                        geometry: geom,
                        grabbed: false,
                    },
                );
                self.events.push(ServerEvent::PopupCreated {
                    client_id: cid,
                    popup_id: pop_id,
                    surface_id: surf_id,
                    parent_xdg_surface: parent_id,
                    geometry: geom,
                });
            }
            R::SET_WINDOW_GEOMETRY => {
                let rect = r.take_rect()?;
                ensure!(rect.width > 0 && rect.height > 0, obj, E::INVALID_SIZE);
                c.xdg_surfaces
                    .get_mut(&obj)
                    .unwrap()
                    .pending_window_geometry = Some(rect);
            }
            R::ACK_CONFIGURE => {
                let serial = r.take_u32()?;
                ensure!(
                    c.xdg_surfaces.get_mut(&obj).unwrap().ack_configure(serial),
                    obj,
                    E::INVALID_SERIAL
                );
            }
            _ => return Err(r.bad("unknown xdg_surface opcode")),
        }
        Ok(())
    }

    fn on_xdg_toplevel(&mut self, cid: ClientId, op: u16, mut r: Req<'_>) -> ProtoRes {
        use xdg_toplevel::{error as E, req as R};
        let obj = r.obj;
        let c = self.client_mut(cid);
        let mut ev = None;
        match op {
            R::DESTROY => {
                r.done()?;
                let has_deco = c.toplevels.get(&obj).unwrap().decoration_id.is_some();
                ensure!(!has_deco, obj, zxdg_toplevel_decoration_v1::error::ORPHANED);
                let tl = c.toplevels.remove(&obj).unwrap();
                if let Some(xs) = c.xdg_surfaces.get_mut(&tl.xdg_surface_id) {
                    xs.toplevel_id = None;
                }
                if let Some(s) = c.surfaces.get_mut(&tl.surface_id) {
                    (s.role, s.mapped) = (SurfaceRole::DestroyedToplevel, false);
                }
                c.destroy(obj);
                ev = Some(ServerEvent::ToplevelClosed {
                    client_id: cid,
                    toplevel_id: obj,
                });
            }
            R::SET_PARENT => {
                let p = r.take_u32()?;
                if p != 0 {
                    c.check_obj(obj, p, ObjectKind::XdgToplevel)?;
                    let cyc = has_cycle(Some(p), obj, |id| {
                        c.toplevels.get(&id).and_then(|t| t.parent)
                    });
                    ensure!(!cyc, obj, E::INVALID_PARENT);
                }
                c.toplevels.get_mut(&obj).unwrap().parent = (p != 0).then_some(p);
            }
            R::SET_TITLE | R::SET_APP_ID => {
                let text = r.take_str()?;
                let t = c.toplevels.get_mut(&obj).unwrap();
                *(if op == R::SET_TITLE {
                    &mut t.title
                } else {
                    &mut t.app_id
                }) = text;
                ev = Some(ServerEvent::ToplevelMetadataChanged {
                    client_id: cid,
                    toplevel_id: obj,
                    title: t.title.clone(),
                    app_id: t.app_id.clone(),
                });
            }
            R::SHOW_WINDOW_MENU => {
                let (seat, _, _, _) = (r.u32()?, r.u32()?, r.i32()?, r.i32()?);
                r.done()?;
                c.check_obj(obj, seat, ObjectKind::Seat)?;
            }
            R::MOVE => {
                let (seat, serial) = r.take_u32_2()?;
                c.check_obj(obj, seat, ObjectKind::Seat)?;
                ev = Some(ServerEvent::ToplevelMoveRequested {
                    client_id: cid,
                    toplevel_id: obj,
                    serial,
                });
            }
            R::RESIZE => {
                let (seat, serial, edges) = (r.u32()?, r.u32()?, r.u32()?);
                r.done()?;
                c.check_obj(obj, seat, ObjectKind::Seat)?;
                ensure!(
                    matches!(edges, 0 | 1 | 2 | 4 | 5 | 6 | 8 | 9 | 10),
                    obj,
                    E::INVALID_RESIZE_EDGE
                );
                ev = Some(ServerEvent::ToplevelResizeRequested {
                    client_id: cid,
                    toplevel_id: obj,
                    serial,
                    edges,
                });
            }
            R::SET_MAX_SIZE | R::SET_MIN_SIZE => {
                let (w, h) = r.take_i32_2()?;
                ensure!(w >= 0 && h >= 0, obj, E::INVALID_SIZE);
                let tl = c.toplevels.get_mut(&obj).unwrap();
                *(if op == R::SET_MAX_SIZE {
                    &mut tl.pending_max_size
                } else {
                    &mut tl.pending_min_size
                }) = Some((w, h));
            }
            R::SET_MAXIMIZED
            | R::UNSET_MAXIMIZED
            | R::SET_FULLSCREEN
            | R::UNSET_FULLSCREEN
            | R::SET_MINIMIZED => {
                if op == R::SET_FULLSCREEN {
                    let out = r.u32()?;
                    if out != 0 {
                        c.check_obj(obj, out, ObjectKind::Output)?;
                    }
                }
                r.done()?;
                let t = c.toplevels.get_mut(&obj).unwrap();
                match op {
                    R::SET_MAXIMIZED => t.maximized = true,
                    R::UNSET_MAXIMIZED => t.maximized = false,
                    R::SET_FULLSCREEN => t.fullscreen = true,
                    R::UNSET_FULLSCREEN => t.fullscreen = false,
                    _ => t.minimized = true,
                }
                ev = Some(ServerEvent::ToplevelStateRequested {
                    client_id: cid,
                    toplevel_id: obj,
                    maximized: t.maximized,
                    fullscreen: t.fullscreen,
                    minimized: t.minimized,
                });
            }
            _ => return Err(r.bad("unknown xdg_toplevel opcode")),
        }
        if let Some(e) = ev {
            self.events.push(e);
        }
        Ok(())
    }

    fn on_xdg_popup(&mut self, cid: ClientId, op: u16, r: Req<'_>) -> ProtoRes {
        use xdg_popup::req as R;
        use xdg_wm_base::error as WE;
        let obj = r.obj;
        match op {
            R::DESTROY => {
                r.done()?;
                let c = self.client_mut(cid);
                let root = c.popups.get(&obj).unwrap().root_xdg_surface;
                let top = c.popup_stacks.get(&root).and_then(|st| st.last());
                ensure!(top == Some(&obj), obj, WE::NOT_THE_TOPMOST_POPUP);
                if let Some(st) = c.popup_stacks.get_mut(&root) {
                    st.pop();
                    if st.is_empty() {
                        c.popup_stacks.remove(&root);
                    }
                }
                let pop = c.popups.remove(&obj).unwrap();
                if let Some(xs) = c.xdg_surfaces.get_mut(&pop.xdg_surface_id) {
                    xs.popup_id = None;
                }
                if let Some(s) = c.surfaces.get_mut(&pop.surface_id) {
                    (s.role, s.mapped) = (SurfaceRole::DestroyedPopup, false);
                }
                c.destroy(obj);
            }
            R::GRAB => {
                let (seat, serial) = r.take_u32_2()?;
                let c = self.client_mut(cid);
                c.check_obj(obj, seat, ObjectKind::Seat)?;
                let xdg = c.popups.get(&obj).unwrap().xdg_surface_id;
                let done = c
                    .xdg_surfaces
                    .get(&xdg)
                    .is_some_and(|x| x.initial_commit_done);
                ensure!(!done && serial != 0, obj, xdg_popup::error::INVALID_GRAB);
                c.popups.get_mut(&obj).unwrap().grabbed = true;
            }
            R::REPOSITION => {
                let (pos_id, token) = r.take_u32_2()?;
                let serial = self.next_serial();
                let c = self.client_mut(cid);
                c.check_obj(obj, pos_id, ObjectKind::XdgPositioner)?;
                let pos = *c.positioners.get(&pos_id).unwrap();
                ensure!(pos.is_complete(), obj, WE::INVALID_POSITIONER);
                let geom = pos.computed_geometry();
                let pop = c.popups.get_mut(&obj).unwrap();
                pop.geometry = geom;
                let xdg_id = pop.xdg_surface_id;
                c.send_u32(obj, xdg_popup::evt::REPOSITIONED, token);
                c.send_popup_cfg(obj, xdg_id, geom, serial);
            }
            _ => return Err(r.bad("unknown xdg_popup opcode")),
        }
        Ok(())
    }

    fn on_dmabuf(&mut self, cid: ClientId, kind: ObjectKind, op: u16, mut r: Req<'_>) -> ProtoRes {
        use ObjectKind as K;
        use zwp_linux_buffer_params_v1::{error as E, req as PR};
        let (obj, ver) = (r.obj, r.ver);
        match (kind, op) {
            (K::LinuxDmabuf, zwp_linux_dmabuf_v1::req::DESTROY)
            | (K::LinuxBufferParams, PR::DESTROY) => {
                r.done()?;
                self.client_mut(cid).destroy(obj);
            }
            (K::LinuxDmabuf, zwp_linux_dmabuf_v1::req::CREATE_PARAMS) => {
                let id = r.take_u32()?;
                let c = self.client_mut(cid);
                c.add_obj(obj, id, K::LinuxBufferParams, ver)?;
                c.dmabuf_params.insert(id, DmabufParamsState::default());
            }
            (K::LinuxBufferParams, PR::ADD) => {
                let (fd, idx, off, stride, mhi, mlo) = (
                    r.fd(INV_METH)?,
                    r.u32()?,
                    r.u32()?,
                    r.u32()?,
                    r.u32()?,
                    r.u32()?,
                );
                r.done()?;
                ensure!((idx as usize) < MAX_DMABUF_PLANES, obj, E::PLANE_IDX);
                let p = self.client_mut(cid).dmabuf_params.get_mut(&obj).unwrap();
                ensure!(!p.used, obj, E::ALREADY_USED);
                ensure!(
                    !p.planes.iter().any(|x| x.plane_idx == idx),
                    obj,
                    E::PLANE_SET
                );
                let mod_ok = p
                    .planes
                    .first()
                    .is_none_or(|f| (f.modifier_hi, f.modifier_lo) == (mhi, mlo));
                ensure!(mod_ok, obj, E::INVALID_FORMAT);
                p.planes.push(DmabufPlane {
                    fd,
                    plane_idx: idx,
                    offset: off,
                    stride,
                    modifier_hi: mhi,
                    modifier_lo: mlo,
                });
            }
            (K::LinuxBufferParams, PR::CREATE | PR::CREATE_IMMED) => {
                let immed = (op == PR::CREATE_IMMED).then(|| r.u32()).transpose()?;
                let (w, h, format, flags) = (r.i32()?, r.i32()?, r.u32()?, r.u32()?);
                r.done()?;
                ensure!(w > 0 && h > 0, obj, E::INVALID_DIMENSIONS);
                ensure!(
                    ALLOWED_DMABUF_FORMATS.contains(&format),
                    obj,
                    E::INVALID_FORMAT
                );
                let uid = self.next_buf_uid();
                let c = self.client_mut(cid);
                let p = c.dmabuf_params.get_mut(&obj).unwrap();
                ensure!(!p.used, obj, E::ALREADY_USED);
                let mut planes = core::mem::take(&mut p.planes);
                planes.sort_by_key(|pl| pl.plane_idx);
                let expected = if format == DRM_NV12 { 2 } else { 1 };
                ensure!(planes.len() == expected, obj, E::INCOMPLETE);
                for (i, pl) in planes.iter().enumerate() {
                    ensure!(pl.plane_idx as usize == i, obj, E::INCOMPLETE);
                    let (plane_h, min_row) = match (format == DRM_NV12, i) {
                        (true, 0) => (h as u64, Some(w as u32)),
                        (true, _) => (
                            (h as u64).div_ceil(2),
                            (w as u32).div_ceil(2).checked_mul(2),
                        ),
                        (false, _) => (h as u64, (w as u32).checked_mul(4)),
                    };
                    let min_row = min_row.ok_or((obj, E::OUT_OF_BOUNDS, "overflow"))?;
                    let end = (pl.stride as u64)
                        .checked_mul(plane_h)
                        .and_then(|n| n.checked_add(pl.offset as u64))
                        .filter(|&e| e <= i64::MAX as u64)
                        .ok_or((obj, E::OUT_OF_BOUNDS, "plane overflow"))?;
                    ensure!(pl.stride >= min_row, obj, E::OUT_OF_BOUNDS);
                    if let WireFd::Os(ref fd) = pl.fd {
                        let sz = fstat_backing_size(fd.as_raw_fd())
                            .map_err(|_| (obj, E::OUT_OF_BOUNDS, "bad plane fd"))?;
                        ensure!(sz.is_none_or(|s| end <= s), obj, E::OUT_OF_BOUNDS);
                    }
                }
                p.used = true;
                let spec = DmabufBufferSpec {
                    width: w as u32,
                    height: h as u32,
                    format,
                    flags,
                    planes,
                };
                let target = if let Some(buf_id) = immed {
                    c.add_obj(obj, buf_id, K::Buffer, ver)?;
                    Some((buf_id, false))
                } else {
                    c.alloc_server_id(K::Buffer, ver).map(|id| (id, true))
                };
                if let Some((buf_id, notify)) = target {
                    c.buffers.insert(
                        buf_id,
                        SurfaceBuffer {
                            uid,
                            buffer_id: buf_id,
                            backing: BufferBacking::Dmabuf(spec),
                            released: true,
                        },
                    );
                    if notify {
                        c.send_u32(obj, zwp_linux_buffer_params_v1::evt::CREATED, buf_id);
                    }
                } else {
                    c.send_empty(obj, zwp_linux_buffer_params_v1::evt::FAILED);
                }
            }
            _ => return Err(r.bad("unknown dmabuf opcode")),
        }
        Ok(())
    }

    fn on_scale_or_deco(
        &mut self,
        cid: ClientId,
        kind: ObjectKind,
        op: u16,
        r: Req<'_>,
    ) -> ProtoRes {
        use ObjectKind as K;
        use wp_fractional_scale_manager_v1::{error as FSE, req as FSR};
        use zxdg_decoration_manager_v1::req as DMR;
        use zxdg_toplevel_decoration_v1::{error as DE, evt as DV, req as DR};
        let (obj, ver) = (r.obj, r.ver);
        let c = self.client_mut(cid);
        match (kind, op) {
            (K::FractionalScaleManager, FSR::DESTROY)
            | (K::XdgDecorationManager, DMR::DESTROY)
            | (K::FractionalScale, wp_fractional_scale_v1::req::DESTROY)
            | (K::XdgToplevelDecoration, DR::DESTROY) => {
                r.done()?;
                c.destroy(obj);
            }
            (K::FractionalScaleManager, FSR::GET_FRACTIONAL_SCALE) => {
                let (id, sid) = r.take_u32_2()?;
                c.check_obj(obj, sid, K::Surface)?;
                let s = c.surfaces.get(&sid).unwrap();
                ensure!(
                    s.fractional_scale_id.is_none(),
                    obj,
                    FSE::FRACTIONAL_SCALE_EXISTS
                );
                let scale = s.preferred_scale_120;
                c.add_obj(obj, id, K::FractionalScale, ver)?;
                c.surfaces.get_mut(&sid).unwrap().fractional_scale_id = Some(id);
                c.fractional_scale_to_surface.insert(id, sid);
                c.send_u32(id, wp_fractional_scale_v1::evt::PREFERRED_SCALE, scale);
            }
            (K::XdgDecorationManager, DMR::GET_TOPLEVEL_DECORATION) => {
                let (id, tl_id) = r.take_u32_2()?;
                c.check_obj(obj, tl_id, K::XdgToplevel)?;
                ensure!(
                    c.toplevels.get(&tl_id).unwrap().decoration_id.is_none(),
                    obj,
                    DE::ALREADY_CONSTRUCTED
                );
                c.add_obj(obj, id, K::XdgToplevelDecoration, ver)?;
                c.toplevels.get_mut(&tl_id).unwrap().decoration_id = Some(id);
                c.decoration_to_toplevel.insert(id, tl_id);
                c.send_u32(id, DV::CONFIGURE, DecorationMode::ServerSide as u32);
            }
            (K::XdgToplevelDecoration, DR::SET_MODE | DR::UNSET_MODE) => {
                let mode = if op == DR::SET_MODE {
                    DecorationMode::from_wl(r.take_u32()?).ok_or((
                        obj,
                        DE::INVALID_MODE,
                        "bad mode",
                    ))?
                } else {
                    r.done()?;
                    DecorationMode::ServerSide
                };
                let &tl_id =
                    c.decoration_to_toplevel
                        .get(&obj)
                        .ok_or((obj, DE::ORPHANED, "orphaned"))?;
                if let Some(tl) = c.toplevels.get_mut(&tl_id) {
                    tl.decoration_mode = mode;
                }
                c.send_u32(obj, DV::CONFIGURE, mode as u32);
                if op == DR::SET_MODE {
                    self.events.push(ServerEvent::DecorationModeRequested {
                        client_id: cid,
                        toplevel_id: tl_id,
                        mode,
                    });
                }
            }
            _ => return Err(r.bad("unknown scale/decoration opcode")),
        }
        Ok(())
    }

    fn on_ptr_constraints(
        &mut self,
        cid: ClientId,
        kind: ObjectKind,
        op: u16,
        mut r: Req<'_>,
    ) -> ProtoRes {
        use ObjectKind as K;
        use zwp_pointer_constraints_v1::{error as E, lifetime as L, req as R};
        let (obj, ver) = (r.obj, r.ver);
        let c = self.client_mut(cid);
        if kind == K::PointerConstraints {
            match op {
                R::DESTROY => {
                    r.done()?;
                    c.destroy(obj);
                }
                R::LOCK_POINTER | R::CONFINE_POINTER => {
                    let (id, sid, pid, rid, life) =
                        (r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?);
                    r.done()?;
                    ensure!(
                        matches!(life, L::ONESHOT | L::PERSISTENT),
                        obj,
                        wl_display::error::INVALID_METHOD
                    );
                    let (ck, ok) = if op == R::LOCK_POINTER {
                        (ConstraintKind::Locked, K::LockedPointer)
                    } else {
                        (ConstraintKind::Confined, K::ConfinedPointer)
                    };
                    c.check_obj(obj, sid, K::Surface)?;
                    c.check_obj(obj, pid, K::Pointer)?;
                    let region = c.opt_region(obj, rid)?;
                    ensure!(
                        c.surfaces.get(&sid).unwrap().pointer_constraint.is_none(),
                        obj,
                        E::ALREADY_CONSTRAINED
                    );
                    c.add_obj(obj, id, ok, ver)?;
                    c.surfaces.get_mut(&sid).unwrap().pointer_constraint =
                        Some(PointerConstraintState {
                            kind: ck,
                            object_id: id,
                            pointer_id: pid,
                            lifetime: life,
                            region,
                            ..Default::default()
                        });
                    c.constraint_to_surface.insert(id, sid);
                    self.events.push(ServerEvent::PointerConstraintCreated {
                        client_id: cid,
                        surface_id: sid,
                        object_id: id,
                        kind: ck,
                    });
                }
                _ => return Err(r.bad("unknown pointer_constraints opcode")),
            }
            return Ok(());
        }
        let locked = kind == K::LockedPointer;
        let reg_op = if locked {
            zwp_locked_pointer_v1::req::SET_REGION
        } else {
            zwp_confined_pointer_v1::req::SET_REGION
        };
        if op == 0 {
            r.done()?;
            c.destroy(obj);
        } else if locked && op == zwp_locked_pointer_v1::req::SET_CURSOR_POSITION_HINT {
            let hint = (r.fixed()?, r.fixed()?);
            r.done()?;
            if let Some(pc) = c.constraint_mut(obj) {
                pc.pending_cursor_hint = Some(hint);
            }
        } else if op == reg_op {
            let reg = c.opt_region(obj, r.take_u32()?)?;
            if let Some(pc) = c.constraint_mut(obj) {
                pc.pending_region = Some(reg);
            }
        } else {
            return Err(r.bad("unknown pointer constraint opcode"));
        }
        Ok(())
    }

    fn on_text_input(
        &mut self,
        cid: ClientId,
        kind: ObjectKind,
        op: u16,
        mut r: Req<'_>,
    ) -> ProtoRes {
        use ObjectKind as K;
        use zwp_text_input_v3::req as R;
        let (obj, ver) = (r.obj, r.ver);
        let focused = self
            .seat_focus
            .keyboard_focus
            .filter(|(fc, _)| *fc == cid)
            .map(|(_, s)| s);
        let c = self.client_mut(cid);
        if kind == K::TextInputManager {
            match op {
                zwp_text_input_manager_v3::req::DESTROY => {
                    r.done()?;
                    c.destroy(obj);
                }
                zwp_text_input_manager_v3::req::GET_TEXT_INPUT => {
                    let (id, seat) = r.take_u32_2()?;
                    c.check_obj(obj, seat, K::Seat)?;
                    c.add_obj(obj, id, K::TextInput, ver)?;
                    if let Some(sid) = focused {
                        c.send_u32(id, zwp_text_input_v3::evt::ENTER, sid);
                    }
                    c.text_inputs.insert(
                        id,
                        TextInputState {
                            focused_surface: focused,
                            ..Default::default()
                        },
                    );
                }
                _ => return Err(r.bad("unknown text_input_mgr opcode")),
            }
            return Ok(());
        }
        let mut committed_enabled = None;
        if op == R::DESTROY {
            r.done()?;
            c.destroy(obj);
            return Ok(());
        }
        let ti = c.text_inputs.get_mut(&obj).unwrap();
        match op {
            R::ENABLE => {
                r.done()?;
                if ti.focused_surface.is_some() {
                    ti.pending.enabled = true;
                }
            }
            R::DISABLE => {
                r.done()?;
                ti.reset_pending();
            }
            R::SET_SURROUNDING_TEXT => {
                let (text, cursor, anchor) = (r.str()?, r.i32()?, r.i32()?);
                r.done()?;
                (
                    ti.pending.surrounding_text,
                    ti.pending.cursor,
                    ti.pending.anchor,
                ) = (text, cursor, anchor);
            }
            R::SET_TEXT_CHANGE_CAUSE => ti.pending.change_cause = r.take_u32()?,
            R::SET_CONTENT_TYPE => {
                (ti.pending.content_hint, ti.pending.content_purpose) = r.take_u32_2()?;
            }
            R::SET_CURSOR_RECTANGLE => ti.pending.cursor_rect = r.take_rect()?,
            R::COMMIT => {
                r.done()?;
                if ti.focused_surface.is_none() {
                    return Ok(());
                }
                let txt = &ti.pending.surrounding_text;
                let ok_off = |o: i32| {
                    usize::try_from(o)
                        .ok()
                        .is_some_and(|u| u <= txt.len() && txt.is_char_boundary(u))
                };
                ensure!(
                    ok_off(ti.pending.cursor) && ok_off(ti.pending.anchor),
                    obj,
                    INV_METH
                );
                ti.commit();
                let (serial, enabled) = (ti.commit_serial, ti.committed.enabled);
                c.send_u32(obj, zwp_text_input_v3::evt::DONE, serial);
                committed_enabled = Some(enabled);
            }
            _ => return Err(r.bad("unknown text_input opcode")),
        }
        if let Some(enabled) = committed_enabled {
            self.events.push(ServerEvent::TextInputCommitted {
                client_id: cid,
                text_input_id: obj,
                enabled,
            });
        }
        Ok(())
    }

    // --- Compositor-to-Client Event Helpers ---

    pub fn send_frame_done_now<C: Clock>(
        &mut self,
        clock: &C,
        cid: ClientId,
        surf_id: u32,
    ) -> Result<usize> {
        self.send_frame_done(cid, surf_id, (clock.now_monotonic_ns() / 1_000_000) as u32)
    }

    pub fn send_frame_done(&mut self, cid: ClientId, surf_id: u32, time_ms: u32) -> Result<usize> {
        let c = self.clients.get_mut(&cid).ok_or(Error::NotFound)?;
        let s = c.surfaces.get_mut(&surf_id).ok_or(Error::NotFound)?;
        let cbs = core::mem::take(&mut s.committed.frame_callbacks);
        let count = cbs.len();
        for cb in cbs {
            if c.objects.contains_key(&cb) {
                c.send_u32(cb, wl_callback::evt::DONE, time_ms);
                c.destroy(cb);
            }
        }
        Ok(count)
    }

    pub fn send_buffer_release(&mut self, cid: ClientId, buf_id: u32) -> Result<()> {
        let c = self.clients.get_mut(&cid).ok_or(Error::NotFound)?;
        let uid = c.buffers.get(&buf_id).ok_or(Error::NotFound)?.uid;
        if c.is_buffer_referenced(uid) {
            return Ok(());
        }
        let buf = c.buffers.get_mut(&buf_id).ok_or(Error::NotFound)?;
        if buf.released {
            return Ok(());
        }
        buf.released = true;
        c.tx.message(buf_id, wl_buffer::evt::RELEASE, |_| Ok(()))
    }

    pub fn send_toplevel_configure(
        &mut self,
        cid: ClientId,
        tl_id: u32,
        w: i32,
        h: i32,
        states: &[u32],
    ) -> Result<u32> {
        let serial = self.next_serial();
        let c = self.clients.get_mut(&cid).ok_or(Error::NotFound)?;
        let xdg_id = c
            .toplevels
            .get(&tl_id)
            .ok_or(Error::NotFound)?
            .xdg_surface_id;
        let initial = c
            .xdg_surfaces
            .get(&xdg_id)
            .is_some_and(|xs| xs.last_acked_serial.is_none());
        if c.obj_ver(tl_id) >= 5 && initial {
            use xdg_toplevel::wm_capabilities as C;
            c.tx.message(tl_id, xdg_toplevel::evt::WM_CAPABILITIES, |mw| {
                mw.put_u32_array(&[C::WINDOW_MENU, C::MAXIMIZE, C::FULLSCREEN, C::MINIMIZE])
            })?;
        }
        c.tx.message(tl_id, xdg_toplevel::evt::CONFIGURE, |mw| {
            mw.put_i32(w);
            mw.put_i32(h);
            mw.put_u32_array(states)
        })?;
        c.tx.message(xdg_id, xdg_surface::evt::CONFIGURE, |mw| {
            mw.put_u32(serial);
            Ok(())
        })?;
        if let Some(xs) = c.xdg_surfaces.get_mut(&xdg_id) {
            xs.push_configure_serial(serial);
        }
        Ok(serial)
    }

    pub fn send_toplevel_close(&mut self, cid: ClientId, tl_id: u32) -> Result<()> {
        let c = self.clients.get_mut(&cid).ok_or(Error::NotFound)?;
        let _ = c.toplevels.get(&tl_id).ok_or(Error::NotFound)?;
        c.tx.message(tl_id, xdg_toplevel::evt::CLOSE, |_| Ok(()))
    }

    pub fn send_wm_ping(&mut self, cid: ClientId, wm_id: u32) -> Result<u32> {
        let serial = self.next_serial();
        let c = self.clients.get_mut(&cid).ok_or(Error::NotFound)?;
        if c.objects.get(&wm_id).map(|e| e.kind) != Some(ObjectKind::XdgWmBase) {
            return Err(Error::NotFound);
        }
        c.send_u32(wm_id, xdg_wm_base::evt::PING, serial);
        c.pending_pings.push_back(serial);
        Ok(serial)
    }

    fn fanout(
        &mut self,
        cid: ClientId,
        is_ptr: bool,
        op: u16,
        f: impl Fn(&mut MsgWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        if let Some(c) = self.clients.get_mut(&cid) {
            let ids = if is_ptr {
                c.pointers.clone()
            } else {
                c.keyboards.clone()
            };
            for id in ids {
                if let Err(e) = c.tx.message(id, op, &f) {
                    c.protocol_error = true;
                    return Err(e);
                }
                if is_ptr && c.obj_ver(id) >= 5 {
                    c.send_empty(id, wl_pointer::evt::FRAME);
                }
            }
        }
        Ok(())
    }

    fn fanout_u32s(&mut self, cid: ClientId, is_ptr: bool, op: u16, vals: &[u32]) -> Result<()> {
        self.fanout(cid, is_ptr, op, |w| {
            for &v in vals {
                w.put_u32(v);
            }
            Ok(())
        })
    }

    fn clear_keyboard_focus_on(&mut self, old_c: ClientId, old_s: u32, clear_offers: bool) {
        let s = self.next_serial();
        let _ = self.fanout_u32s(old_c, false, wl_keyboard::evt::LEAVE, &[s, old_s]);
        if let Some(oc) = self.clients.get_mut(&old_c) {
            oc.notify_text_input_focus(false, old_s);
            if clear_offers {
                oc.deliver_selection_offers(None);
            }
        }
    }

    pub fn clear_keyboard_focus(&mut self) {
        if let Some((c, s)) = self.seat_focus.keyboard_focus.take() {
            self.clear_keyboard_focus_on(c, s, true);
        }
    }

    pub fn set_keyboard_focus(&mut self, cid: ClientId, surf_id: u32) -> Result<u32> {
        if !self
            .clients
            .get(&cid)
            .is_some_and(|c| c.surfaces.contains_key(&surf_id))
        {
            return Err(Error::NotFound);
        }
        let prev = self.seat_focus.keyboard_focus;
        if let Some((old_c, old_s)) = prev
            && (old_c, old_s) != (cid, surf_id)
        {
            self.clear_keyboard_focus_on(old_c, old_s, old_c != cid);
        }
        let serial = self.next_serial();
        let (pressed, mods) = (
            self.seat_focus.pressed_keys.clone(),
            self.seat_focus.modifiers,
        );
        self.seat_focus.keyboard_focus = Some((cid, surf_id));
        self.fanout(cid, false, wl_keyboard::evt::ENTER, |w| {
            w.put_u32(serial);
            w.put_object(surf_id);
            w.put_u32_array(&pressed)
        })?;
        let m = [
            serial,
            mods.depressed,
            mods.latched,
            mods.locked,
            mods.group,
        ];
        self.fanout_u32s(cid, false, wl_keyboard::evt::MODIFIERS, &m)?;
        let sel = self.clipboard.clone();
        if let Some(nc) = self.clients.get_mut(&cid) {
            if prev.map(|(c, _)| c) != Some(cid) {
                nc.deliver_selection_offers(sel.as_ref());
            }
            nc.notify_text_input_focus(true, surf_id);
        }
        Ok(serial)
    }

    fn fanout_focused(&mut self, is_ptr: bool, op: u16, vals: &[u32]) -> Result<()> {
        let focus = if is_ptr {
            self.seat_focus.pointer_focus
        } else {
            self.seat_focus.keyboard_focus
        };
        if let Some((cid, _)) = focus {
            self.fanout_u32s(cid, is_ptr, op, vals)?;
        }
        Ok(())
    }

    pub fn send_key(&mut self, time_ms: u32, key: u32, state: KeyState) -> Result<u32> {
        let keys = &mut self.seat_focus.pressed_keys;
        match state {
            KeyState::Pressed if !keys.contains(&key) => keys.push(key),
            KeyState::Released => keys.retain(|&k| k != key),
            KeyState::Pressed => {}
        }
        let s = self.next_serial();
        self.fanout_focused(
            false,
            wl_keyboard::evt::KEY,
            &[s, time_ms, key, state as u32],
        )?;
        Ok(s)
    }

    pub fn send_modifiers(&mut self, m: ModifiersState) -> Result<u32> {
        self.seat_focus.modifiers = m;
        let s = self.next_serial();
        let v = [s, m.depressed, m.latched, m.locked, m.group];
        self.fanout_focused(false, wl_keyboard::evt::MODIFIERS, &v)?;
        Ok(s)
    }

    pub fn clear_pointer_focus(&mut self) {
        if let Some((c, s)) = self.seat_focus.pointer_focus.take() {
            let ser = self.next_serial();
            let _ = self.fanout_u32s(c, true, wl_pointer::evt::LEAVE, &[ser, s]);
        }
    }

    pub fn request_clipboard_transfer(&mut self, mime: &str, fd: WireFd) -> Result<u64> {
        let sel = self.clipboard.clone().ok_or(Error::NotFound)?;
        if !sel.mime_types.iter().any(|m| m == mime) {
            return Err(Error::InvalidInput);
        }
        let c = self
            .clients
            .get_mut(&sel.source_client)
            .ok_or(Error::NotFound)?;
        if !c.objects.contains_key(&sel.source_id) {
            return Err(Error::NotFound);
        }
        c.tx.message(sel.source_id, wl_data_source::evt::SEND, |w| {
            w.put_string(mime)?;
            w.put_fd(fd)
        })?;
        Ok(sel.generation)
    }

    pub fn set_pointer_focus(
        &mut self,
        cid: ClientId,
        surf_id: u32,
        sx: WlFixed,
        sy: WlFixed,
    ) -> Result<u32> {
        if self.surface(cid, surf_id).is_none() {
            return Err(Error::NotFound);
        }
        if self.seat_focus.pointer_focus != Some((cid, surf_id)) {
            self.clear_pointer_focus();
        }
        let s = self.next_serial();
        self.seat_focus.pointer_focus = Some((cid, surf_id));
        self.seat_focus.pointer_pos = (sx, sy);
        self.fanout_u32s(
            cid,
            true,
            wl_pointer::evt::ENTER,
            &[s, surf_id, sx.raw() as u32, sy.raw() as u32],
        )?;
        Ok(s)
    }

    pub fn send_pointer_motion(&mut self, time_ms: u32, sx: WlFixed, sy: WlFixed) -> Result<()> {
        self.seat_focus.pointer_pos = (sx, sy);
        let v = [time_ms, sx.raw() as u32, sy.raw() as u32];
        self.fanout_focused(true, wl_pointer::evt::MOTION, &v)
    }

    pub fn send_pointer_button(
        &mut self,
        time_ms: u32,
        button: u32,
        state: ButtonState,
    ) -> Result<u32> {
        let s = self.next_serial();
        let v = [s, time_ms, button, state as u32];
        self.fanout_focused(true, wl_pointer::evt::BUTTON, &v)?;
        Ok(s)
    }

    pub fn send_pointer_axis(
        &mut self,
        time_ms: u32,
        axis: PointerAxis,
        value: WlFixed,
    ) -> Result<()> {
        self.fanout_focused(
            true,
            wl_pointer::evt::AXIS,
            &[time_ms, axis as u32, value.raw() as u32],
        )
    }

    pub fn activate_pointer_constraint(&mut self, cid: ClientId, surf_id: u32) -> Result<bool> {
        self.set_constraint_active(cid, surf_id, true)
    }
    pub fn deactivate_pointer_constraint(&mut self, cid: ClientId, surf_id: u32) -> Result<bool> {
        self.set_constraint_active(cid, surf_id, false)
    }
    fn set_constraint_active(&mut self, cid: ClientId, surf_id: u32, active: bool) -> Result<bool> {
        let c = self.clients.get_mut(&cid).ok_or(Error::NotFound)?;
        let pc = c
            .surfaces
            .get_mut(&surf_id)
            .ok_or(Error::NotFound)?
            .pointer_constraint
            .as_mut()
            .ok_or(Error::NotFound)?;
        if active && pc.exhausted {
            return Ok(false);
        }
        if pc.active == active {
            return Ok(false);
        }
        pc.active = active;
        if !active && pc.lifetime == zwp_pointer_constraints_v1::lifetime::ONESHOT {
            pc.exhausted = true;
        }
        let op = match (pc.kind, active) {
            (ConstraintKind::Locked, true) => zwp_locked_pointer_v1::evt::LOCKED,
            (ConstraintKind::Locked, false) => zwp_locked_pointer_v1::evt::UNLOCKED,
            (ConstraintKind::Confined, true) => zwp_confined_pointer_v1::evt::CONFINED,
            (ConstraintKind::Confined, false) => zwp_confined_pointer_v1::evt::UNCONFINED,
        };
        let oid = pc.object_id;
        c.send_empty(oid, op);
        Ok(true)
    }

    pub fn set_surface_fractional_scale(
        &mut self,
        cid: ClientId,
        surf_id: u32,
        scale_120: u32,
    ) -> Result<()> {
        if scale_120 == 0 {
            return Err(Error::InvalidInput);
        }
        let c = self.clients.get_mut(&cid).ok_or(Error::NotFound)?;
        let surf = c.surfaces.get_mut(&surf_id).ok_or(Error::NotFound)?;
        surf.preferred_scale_120 = scale_120;
        if let Some(fs_id) = surf.fractional_scale_id {
            c.send_u32(
                fs_id,
                wp_fractional_scale_v1::evt::PREFERRED_SCALE,
                scale_120,
            );
        }
        Ok(())
    }

    pub fn read_committed_surface_argb8888(
        &self,
        cid: ClientId,
        surf_id: u32,
    ) -> Result<(u32, u32, Vec<u8>)> {
        let surf = self.surface(cid, surf_id).ok_or(Error::NotFound)?;
        match surf.committed.buffer.as_ref().ok_or(Error::NotFound)? {
            CommittedBuffer::Shm {
                width,
                height,
                pixels,
            } => Ok((*width, *height, (**pixels).clone())),
            CommittedBuffer::Dmabuf { .. } => Err(Error::Unavailable),
        }
    }
}
