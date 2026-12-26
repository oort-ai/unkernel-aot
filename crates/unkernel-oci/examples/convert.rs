//! Converts an image to a file for `unkernel_aot::Image::open`:
//!
//! `cargo run --release -p unkernel-oci --features registry --example convert -- alpine:3.22 alpine.img`
//!
//! Instead of a name, it takes the path of an OCI layout or of what `docker
//! save` wrote.

use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [from, to] = &args[..] else { return Err("usage: convert IMAGE FILE".into()) };
    let image = if Path::new(from).exists() {
        unkernel_oci::Image::open(from, None)?
    } else {
        unkernel_oci::Registry::new().image(from)?
    };
    image.write_to(to)?;
    println!("{}", image.digest());
    Ok(())
}
