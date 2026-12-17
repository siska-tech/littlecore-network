//! Minimal firmware-free, hardware-free usage example for `tinyble` (TB2-E).
//!
//! Demonstrates a Flash-resident `static` GATT Battery Service table,
//! 8-byte per-connection ATT state (`Conn`), and in-place ATT request handling
//! (Exchange MTU + Read Request) with zero heap allocation.

use tinyble::gatt::{Attr, Conn, Reply, Server, Store, Uuid, Value, err, perm, props};

static TABLE: &[Attr] = &[
    // Handle 1: Battery Service (0x180F)
    Attr::Primary(Uuid::U16(0x180F)),
    // Handle 2: Battery Level Characteristic declaration (0x2A19)
    Attr::Characteristic { props: props::READ | props::NOTIFY, uuid: Uuid::U16(0x2A19) },
    // Handle 3: Dynamic value served by `BatteryStore`
    Attr::Value { uuid: Uuid::U16(0x2A19), perm: perm::READ, value: Value::Dynamic(0) },
];

struct BatteryStore {
    level: u8,
}

impl Store for BatteryStore {
    fn read(&mut self, id: u16, offset: usize, out: &mut [u8]) -> Result<usize, u8> {
        if id != 0 {
            return Err(err::INVALID_HANDLE);
        }
        if offset > 1 {
            return Err(err::INVALID_OFFSET);
        }
        if offset == 1 || out.is_empty() {
            return Ok(0);
        }
        if let Some(dst) = out.first_mut() {
            *dst = self.level;
            Ok(1)
        } else {
            Ok(0)
        }
    }

    fn write(&mut self, _id: u16, _offset: usize, _data: &[u8]) -> Result<(), u8> {
        Err(err::WRITE_NOT_PERMITTED)
    }
}

fn main() {
    let server = Server::new(TABLE, 64);
    let mut conn = Conn::default();
    let mut store = BatteryStore { level: 92 };
    let mut rsp = [0u8; 64];

    // 1. ATT Exchange MTU Request (client proposes 64)
    let mtu_req = [0x02, 64, 0];
    if let Reply::Send(n) = server.handle(&mut conn, &mtu_req, &mut rsp, &mut store)
        && let Some(wire) = rsp.get(..n)
    {
        println!("Exchange MTU reply ({n} B): {:02X?}, negotiated MTU={}", wire, conn.mtu);
    }

    // 2. ATT Read Request for handle 3 (Battery Level)
    let read_req = [0x0A, 0x03, 0x00];
    if let Reply::Send(n) = server.handle(&mut conn, &read_req, &mut rsp, &mut store)
        && let Some(wire) = rsp.get(..n)
    {
        println!("Read Battery Level reply ({n} B): {:02X?} (level={:?}%)", wire, wire.get(1));
    }
}
