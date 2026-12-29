//! Platform Abstraction Layer (`kest-pal`) for Kest OS.
//!
//! Every Kest subsystem above `kest-pal` interacts with OS resources exclusively through the
//! 10 narrow traits in [`traits`], backed by [`LinuxPal`] on Linux/KVM and [`SimPal`] in
//! deterministic host simulation.

#![forbid(unsafe_code)]

pub mod linux;
pub mod sim;
pub mod traits;
pub mod types;

pub use linux::LinuxPal;
pub use sim::{FaultConfig, MAX_CHANNEL_QUEUE, SimFault, SimPal, SimRng, TraceEntry};
pub use traits::{AsyncIO, Clock, Display, Input, Ipc, Net, Pal, Power, Process, Sandbox, Storage};
pub use types::{
    BatteryState, BatteryStatus, ChannelId, DisplayMode, DisplayOutput, ExitStatus, InputEvent,
    IoEvent, IoInterest, IoSource, IoToken, NetInterface, OwnedCapabilityGrant, Pid, PowerAction,
    ProcessSpec, SandboxPolicy, Signal,
};
