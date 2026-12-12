fn main() {
    println!("cargo:rustc-check-cfg=cfg(ossl350)");
    if let Ok(version) = std::env::var("DEP_OPENSSL_VERSION_NUMBER") {
        let version = u64::from_str_radix(&version, 16).expect("OpenSSL version is hexadecimal");
        if version >= 0x3050_0000 {
            println!("cargo:rustc-cfg=ossl350");
        }
    }
}
