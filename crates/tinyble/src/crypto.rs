//! The LE Secure Connections cryptographic toolbox (Core Specification
//! Vol 3 Part H §2.2): `e`, AES-CMAC, `f4`, `f5`, `f6`, `g2`, `ah`, and
//! P-256 ECDH. No primitive is implemented here: AES-128 is RustCrypto
//! `aes`, AES-CMAC is RustCrypto `cmac`, P-256 is RustCrypto `p256` — the
//! `aes` and `p256` versions LittleCore-Network uses.
//!
//! Byte order: every value here is in the specification's big-endian
//! notation (most significant octet first, as printed in Appendix D). SMP
//! PDUs carry the same values little-endian; [`crate::smp`] reverses them
//! at the boundary.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use cmac::{Cmac, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};

/// A 128-bit value, most significant octet first.
pub type B16 = [u8; 16];
/// A 256-bit value, most significant octet first.
pub type B32 = [u8; 32];

/// Security function `e`: AES-128 encryption of `data` under `key`.
pub fn e(key: &B16, data: &B16) -> B16 {
    let cipher = Aes128::new(key.into());
    let mut block = (*data).into();
    cipher.encrypt_block(&mut block);
    block.into()
}

/// AES-CMAC (RFC 4493) of the concatenation of `parts` under `key`.
pub fn cmac(key: &B16, parts: &[&[u8]]) -> B16 {
    let mut m = <Cmac<Aes128> as KeyInit>::new(key.into());
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// `f4(U, V, X, Z)`: confirm values.
pub fn f4(u: &B32, v: &B32, x: &B16, z: u8) -> B16 {
    cmac(x, &[u, v, &[z]])
}

/// Constant-time byte-slice comparison (no short-circuit on mismatch).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Zeroizes `buf` in place without dead-store elimination.
pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(buf);
}

/// `f5(W, N1, N2, A1, A2)`: (MacKey, LTK).
pub fn f5(w: &B32, n1: &B16, n2: &B16, a1: &[u8; 7], a2: &[u8; 7]) -> (B16, B16) {
    const SALT: B16 = [0x6C, 0x88, 0x83, 0x91, 0xAA, 0xF5, 0xA5, 0x38, 0x60, 0x37, 0x0B, 0xDB, 0x5A, 0x60, 0x83, 0xBE];
    let mut t = cmac(&SALT, &[w]);
    let half = |k: &B16, counter: u8| cmac(k, &[&[counter], b"btle", n1, n2, a1, a2, &[0x01, 0x00]]);
    let res = (half(&t, 0), half(&t, 1));
    zeroize(&mut t);
    res
}

/// `f6(W, N1, N2, R, IOcap, A1, A2)`: DHKey check values.
pub fn f6(w: &B16, n1: &B16, n2: &B16, r: &B16, io_cap: &[u8; 3], a1: &[u8; 7], a2: &[u8; 7]) -> B16 {
    cmac(w, &[n1, n2, r, io_cap, a1, a2])
}

/// `g2(U, V, X, Y)`: the six-digit numeric comparison value.
pub fn g2(u: &B32, v: &B32, x: &B16, y: &B16) -> u32 {
    let m = cmac(x, &[u, v, y]);
    u32::from_be_bytes([m[12], m[13], m[14], m[15]]) % 1_000_000
}

/// `ah(k, r)`: the resolvable-private-address hash.
pub fn ah(k: &B16, r: [u8; 3]) -> [u8; 3] {
    let mut p = [0u8; 16];
    p[13..].copy_from_slice(&r);
    let h = e(k, &p);
    [h[13], h[14], h[15]]
}

/// Whether `addr` (little-endian, as in HCI) is a resolvable private
/// address generated from `irk`.
pub fn resolves(irk: &B16, addr: &[u8; 6]) -> bool {
    if addr[5] & 0xC0 != 0x40 {
        return false;
    }
    let prand = [addr[5], addr[4], addr[3]];
    ct_eq(&ah(irk, prand), &[addr[2], addr[1], addr[0]])
}

/// A P-256 public key as (x, y), big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    /// X coordinate.
    pub x: B32,
    /// Y coordinate.
    pub y: B32,
}

/// The debug public key of Vol 3 Part H §2.3.5.6.1.
pub const DEBUG_PUBLIC_KEY: Point = Point {
    x: [
        0x20, 0xb0, 0x03, 0xd2, 0xf2, 0x97, 0xbe, 0x2c, 0x5e, 0x2c, 0x83, 0xa7, 0xe9, 0xf9, 0xa5, 0xb9, 0xef, 0xf4, 0x91, 0x11, 0xac, 0xf4, 0xfd, 0xdb, 0xcc, 0x03, 0x01, 0x48, 0x0e, 0x35, 0x9d, 0xe6,
    ],
    y: [
        0xdc, 0x80, 0x9c, 0x49, 0x65, 0x2a, 0xeb, 0x6d, 0x63, 0x32, 0x9a, 0xbf, 0x5a, 0x52, 0x15, 0x5c, 0x76, 0x63, 0x45, 0xc2, 0x8f, 0xed, 0x30, 0x24, 0x74, 0x1c, 0x8e, 0xd0, 0x15, 0x89, 0xd2, 0x8b,
    ],
};

/// A P-256 key pair for one pairing.
pub struct KeyPair {
    secret: SecretKey,
    /// The public key.
    pub public: Point,
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair").field("public", &self.public).finish_non_exhaustive()
    }
}

/// Why a key operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The seed is zero or not below the group order.
    Seed,
    /// The peer key is not a point on P-256 (or is the identity).
    NotOnCurve,
    /// The peer key is the debug key and debug keys are not allowed.
    DebugKey,
    /// The peer key equals the local public key (reflection).
    Reflected,
}

impl KeyPair {
    /// The key pair with secret scalar `seed` (32 random bytes from the
    /// caller's RNG; retry with fresh bytes on `Err(Seed)`).
    pub fn from_seed(seed: &B32) -> Result<Self, KeyError> {
        let secret = SecretKey::from_bytes(&(*seed).into()).map_err(|_| KeyError::Seed)?;
        let point = secret.public_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        match (bytes.get(1..33), bytes.get(33..65)) {
            (Some(a), Some(b)) => {
                x.copy_from_slice(a);
                y.copy_from_slice(b);
            }
            _ => return Err(KeyError::Seed),
        }
        Ok(Self { secret, public: Point { x, y } })
    }

    /// ECDH with a validated peer key: the DHKey (x coordinate), big-endian.
    pub fn dh_key(&self, peer: &Point, allow_debug: bool) -> Result<B32, KeyError> {
        // Compare X coordinates so curve-point negation `(x, p - y)` cannot
        // bypass reflection or debug-key checks while yielding the same DHKey.
        if ct_eq(&peer.x, &self.public.x) {
            return Err(KeyError::Reflected);
        }
        if !allow_debug && ct_eq(&peer.x, &DEBUG_PUBLIC_KEY.x) {
            return Err(KeyError::DebugKey);
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&peer.x);
        sec1[33..].copy_from_slice(&peer.y);
        let pk = PublicKey::from_sec1_bytes(&sec1).map_err(|_| KeyError::NotOnCurve)?;
        let shared = p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), pk.as_affine());
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.raw_secret_bytes().as_slice());
        Ok(out)
    }
}
