fn main() {
    println!("cargo:rustc-check-cfg=cfg(ossl111)");
    println!("cargo:rustc-check-cfg=cfg(ossl300)");
    println!("cargo:rustc-check-cfg=cfg(libressl370)");
    println!("cargo:rustc-check-cfg=cfg(osslconf, values(\"OPENSSL_NO_CHACHA\"))");
    if let Ok(conf) = std::env::var("DEP_OPENSSL_CONF")
        && conf.split(',').any(|value| value == "OPENSSL_NO_CHACHA")
    {
        println!("cargo:rustc-cfg=osslconf=\"OPENSSL_NO_CHACHA\"");
    }
    if let Ok(version) = std::env::var("DEP_OPENSSL_VERSION_NUMBER") {
        let version = u64::from_str_radix(&version, 16).expect("OpenSSL version is hexadecimal");
        if version >= 0x1010_1000 {
            println!("cargo:rustc-cfg=ossl111");
        }
        if version >= 0x3000_0000 {
            println!("cargo:rustc-cfg=ossl300");
        }
    }
    if let Ok(version) = std::env::var("DEP_OPENSSL_LIBRESSL_VERSION_NUMBER") {
        let version = u64::from_str_radix(&version, 16).expect("LibreSSL version is hexadecimal");
        if version >= 0x3070_0000 {
            println!("cargo:rustc-cfg=libressl370");
        }
    }
}
