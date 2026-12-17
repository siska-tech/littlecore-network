//! CYW43439 register map and protocol constants.
//!
//! Values are hardware/protocol facts as used by Embassy `cyw43` 0.7.0
//! (`src/consts.rs`, `src/lib.rs`; MIT OR Apache-2.0), which in turn derives
//! them from Infineon's wifi-host-driver (Apache-2.0). See
//! THIRD_PARTY_NOTICES.

#![allow(missing_docs)]

pub const FUNC_BUS: u32 = 0;
pub const FUNC_BACKPLANE: u32 = 1;
pub const FUNC_WLAN: u32 = 2;
pub const FUNC_BT: u32 = 3;

pub const REG_BUS_CTRL: u32 = 0x0;
pub const REG_BUS_RESPONSE_DELAY: u32 = 0x1;
pub const REG_BUS_STATUS_ENABLE: u32 = 0x2;
pub const REG_BUS_INTERRUPT: u32 = 0x04;
pub const REG_BUS_INTERRUPT_ENABLE: u32 = 0x06;
pub const REG_BUS_STATUS: u32 = 0x8;
pub const REG_BUS_TEST_RO: u32 = 0x14;
pub const REG_BUS_TEST_RW: u32 = 0x18;
pub const SPI_RESP_DELAY_F1: u32 = 0x1d;
pub const BACKPLANE_READ_PAD: u32 = 4;

pub const WORD_LENGTH_32: u32 = 0x1;
pub const HIGH_SPEED: u32 = 0x10;
pub const INTERRUPT_POLARITY_HIGH: u32 = 0x20;
pub const WAKE_UP: u32 = 0x80;
pub const STATUS_ENABLE: u32 = 0x01;
pub const INTR_WITH_STATUS: u32 = 0x02;

pub const STATUS_F2_RX_READY: u32 = 0x20;
pub const STATUS_F2_PKT_AVAILABLE: u32 = 0x100;
pub const STATUS_F2_PKT_LEN_MASK: u32 = 0x000F_FE00;
pub const STATUS_F2_PKT_LEN_SHIFT: u32 = 9;

pub const IRQ_DATA_UNAVAILABLE: u32 = 0x0001;
pub const IRQ_F2_F3_FIFO_RD_UNDERFLOW: u32 = 0x0002;
pub const IRQ_F2_F3_FIFO_WR_OVERFLOW: u32 = 0x0004;
pub const IRQ_COMMAND_ERROR: u32 = 0x0008;
pub const IRQ_DATA_ERROR: u32 = 0x0010;
pub const IRQ_F2_PACKET_AVAILABLE: u32 = 0x0020;
pub const IRQ_F1_OVERFLOW: u32 = 0x0080;
pub const IRQ_F1_INTR: u32 = 0x2000;

pub const REG_BACKPLANE_FUNCTION2_WATERMARK: u32 = 0x10008;
pub const REG_BACKPLANE_ADDRESS_LOW: u32 = 0x1000A;
pub const REG_BACKPLANE_ADDRESS_MID: u32 = 0x1000B;
pub const REG_BACKPLANE_ADDRESS_HIGH: u32 = 0x1000C;
pub const REG_BACKPLANE_CHIP_CLOCK_CSR: u32 = 0x1000E;
pub const REG_BACKPLANE_PULL_UP: u32 = 0x1000F;

pub const BACKPLANE_WINDOW_SIZE: u32 = 0x8000;
pub const BACKPLANE_ADDRESS_MASK: u32 = 0x7FFF;
pub const BACKPLANE_ADDRESS_32BIT_FLAG: u32 = 0x08000;
/// Largest single backplane transfer (bytes).
pub const BACKPLANE_MAX_TRANSFER: usize = 64;

pub const ALP_AVAIL_REQ: u32 = 0x08;
pub const ALP_AVAIL: u32 = 0x40;
pub const HT_AVAIL_REQ: u32 = 0x10;
pub const HT_AVAIL: u32 = 0x80;
pub const SPI_F2_WATERMARK: u32 = 0x20;

pub const AI_IOCTRL_OFFSET: u32 = 0x408;
pub const AI_IOCTRL_BIT_FGC: u32 = 0x2;
pub const AI_IOCTRL_BIT_CLOCK_EN: u32 = 0x1;
pub const AI_RESETCTRL_OFFSET: u32 = 0x800;
pub const AI_RESETCTRL_BIT_RESET: u32 = 1;

pub const TEST_PATTERN: u32 = 0x1234_5678;
pub const FEEDBEAD: u32 = 0xFEED_BEAD;

pub const CHIPCOMMON_BASE: u32 = 0x1800_0000;
pub const WRAPPER_REGISTER_OFFSET: u32 = 0x10_0000;
pub const ARM_CORE_BASE: u32 = 0x1800_3000 + WRAPPER_REGISTER_OFFSET;
pub const SOCSRAM_BASE: u32 = 0x1800_4000;
pub const SOCSRAM_WRAPPER_BASE: u32 = 0x1800_4000 + WRAPPER_REGISTER_OFFSET;
pub const SDIOD_CORE_BASE: u32 = 0x1800_2000;
pub const BLUETOOTH_BASE: u32 = 0x1900_0000;
pub const CHIP_RAM_SIZE: u32 = 512 * 1024;
pub const ATCM_RAM_BASE: u32 = 0;
pub const SDIO_INT_STATUS: u32 = 0x20;
pub const SDIO_INT_HOST_MASK: u32 = 0x24;
pub const I_HMB_SW_MASK: u32 = 0xF0;
pub const I_HMB_FC_CHANGE: u32 = 1 << 5;

/// CYW43439 chip id read from CHIPCOMMON.
pub const CHIP_ID_43439: u32 = 43439;

pub const CHANNEL_TYPE_CONTROL: u8 = 0;
pub const CHANNEL_TYPE_EVENT: u8 = 1;
pub const CHANNEL_TYPE_DATA: u8 = 2;
pub const BDC_VERSION: u8 = 2;
pub const BDC_VERSION_SHIFT: u8 = 4;

pub const IOCTL_CMD_UP: u32 = 2;
pub const IOCTL_CMD_DOWN: u32 = 3;
pub const IOCTL_CMD_SET_SSID: u32 = 26;
pub const IOCTL_CMD_DISASSOC: u32 = 52;
pub const IOCTL_CMD_GET_VAR: u32 = 262;
pub const IOCTL_CMD_SET_VAR: u32 = 263;

// Bluetooth shared-bus registers (cybt_shared_bus).
pub const BT2WLAN_PWRUP_WAKE: u32 = 3;
pub const BT2WLAN_PWRUP_ADDR: u32 = 0x64_0894;
pub const BT_CTRL_REG_ADDR: u32 = 0x1800_0c7c;
pub const HOST_CTRL_REG_ADDR: u32 = 0x1800_0d6c;
pub const WLAN_RAM_BASE_REG_ADDR: u32 = 0x1800_0d68;
pub const BTSDIO_REG_DATA_VALID_BITMASK: u32 = 1 << 1;
pub const BTSDIO_REG_BT_AWAKE_BITMASK: u32 = 1 << 8;
pub const BTSDIO_REG_WAKE_BT_BITMASK: u32 = 1 << 17;
pub const BTSDIO_REG_SW_RDY_BITMASK: u32 = 1 << 24;
pub const BTSDIO_REG_FW_RDY_BITMASK: u32 = 1 << 24;
pub const BTSDIO_FWBUF_SIZE: u32 = 0x1000;
pub const BTSDIO_OFFSET_HOST_WRITE_BUF: u32 = 0;
pub const BTSDIO_OFFSET_HOST_READ_BUF: u32 = BTSDIO_FWBUF_SIZE;
pub const BTSDIO_OFFSET_HOST2BT_IN: u32 = 0x2000;
pub const BTSDIO_OFFSET_HOST2BT_OUT: u32 = 0x2004;
pub const BTSDIO_OFFSET_BT2HOST_IN: u32 = 0x2008;
pub const BTSDIO_OFFSET_BT2HOST_OUT: u32 = 0x200C;

// --- TC1: ioctl numbers and security constants (Embassy cyw43 0.7.0
// `consts.rs`, MIT OR Apache-2.0; values from Infineon WHD `wlioctl.h`).

/// WLC_SET_INFRA.
pub const IOCTL_CMD_SET_INFRA: u32 = 20;
/// WLC_SET_AUTH.
pub const IOCTL_CMD_SET_AUTH: u32 = 22;
/// WLC_SET_CHANNEL.
pub const IOCTL_CMD_SET_CHANNEL: u32 = 30;
/// WLC_SET_ANTDIV.
pub const IOCTL_CMD_SET_ANTDIV: u32 = 64;
/// WLC_SET_PM.
pub const IOCTL_CMD_SET_PM: u32 = 86;
/// WLC_SET_GMODE.
pub const IOCTL_CMD_SET_GMODE: u32 = 110;
/// WLC_SET_AP.
pub const IOCTL_CMD_SET_AP: u32 = 118;
/// WLC_GET_RSSI.
pub const IOCTL_CMD_GET_RSSI: u32 = 127;
/// WLC_SET_WSEC.
pub const IOCTL_CMD_SET_WSEC: u32 = 134;
/// WLC_SET_BAND.
pub const IOCTL_CMD_SET_BAND: u32 = 142;
/// WLC_SET_WPA_AUTH.
pub const IOCTL_CMD_SET_WPA_AUTH: u32 = 165;
/// WLC_SET_WSEC_PMK.
pub const IOCTL_CMD_SET_WSEC_PMK: u32 = 268;

/// Cipher bits for WLC_SET_WSEC.
pub const WSEC_TKIP: u32 = 0x02;
/// AES (CCMP).
pub const WSEC_AES: u32 = 0x04;
/// 802.11 authentication: open system.
pub const AUTH_OPEN: u32 = 0x00;
/// SAE (WPA3).
pub const AUTH_SAE: u32 = 0x03;
/// Management frame protection.
pub const MFP_NONE: u32 = 0;
/// MFP capable.
pub const MFP_CAPABLE: u32 = 1;
/// MFP required.
pub const MFP_REQUIRED: u32 = 2;
/// WPA authentication modes.
pub const WPA_AUTH_DISABLED: u32 = 0x0000;
/// WPA-PSK.
pub const WPA_AUTH_WPA_PSK: u32 = 0x0004;
/// WPA2-PSK.
pub const WPA_AUTH_WPA2_PSK: u32 = 0x0080;
/// WPA3-SAE.
pub const WPA_AUTH_WPA3_SAE_PSK: u32 = 0x40000;
/// PSK passphrase length bounds (8..=63 ASCII, or 64 hex digits).
pub const MIN_PSK_LEN: usize = 8;
/// Upper bound.
pub const MAX_PSK_LEN: usize = 64;
