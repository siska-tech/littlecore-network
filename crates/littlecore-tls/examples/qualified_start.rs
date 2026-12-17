//! Type-check the application boundary. The application must obtain a
//! product-approved RNG and provide its own trust policy and transport.

use littlecore_rng::QualifiedRng;
use littlecore_tls::{Client, Error};

#[allow(dead_code)]
fn start_session<R: QualifiedRng>(client: &mut Client<'_>, rng: &mut R) -> Result<(), Error> {
    client.start(rng)
}

fn main() {}
