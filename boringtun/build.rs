use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=WOLFSSL_LIB_DIR");
    if let Ok(lib_dir) = std::env::var("WOLFSSL_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", lib_dir);
    }

    // Is the wolfSSL we are building against a FIPS build?
    //
    // This matters because the `fips` CARGO FEATURE and the wrapper's `fips`
    // MODULE are gated on different things. wolfssl-wolfcrypt's src/fips.rs
    // starts with #![cfg(fips)], a cfg its own build script sets only for a
    // FIPS library. Asking for this crate's fips feature against a non-FIPS
    // wolfSSL therefore referenced a module that had been configured out, and
    // the build failed with a bare "cannot find `fips` in `wolfssl_wolfcrypt`"
    // that said nothing about why. See WOLFGUARD-AGILITY-6ytx.32.
    //
    // Detected the same way the wrapper decides: by what the installed
    // options.h says, rather than by trusting the feature flag.
    println!("cargo::rustc-check-cfg=cfg(wolfssl_fips)");
    println!("cargo:rerun-if-env-changed=WOLFSSL_INCLUDE_DIR");

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("WOLFSSL_INCLUDE_DIR") {
        candidates.push(PathBuf::from(dir));
    }
    for dir in ["/usr/local/include", "/usr/include"] {
        candidates.push(PathBuf::from(dir));
    }

    for dir in candidates {
        let options = dir.join("wolfssl").join("options.h");
        println!("cargo:rerun-if-changed={}", options.display());
        let Ok(text) = std::fs::read_to_string(&options) else {
            continue;
        };
        // HAVE_FIPS is what the wrapper's fips module needs; a line that
        // defines it is enough, and a commented-out one does not count
        // because options.h is generated without comments on these.
        if text
            .lines()
            .any(|l| l.trim_start().starts_with("#define HAVE_FIPS"))
        {
            println!("cargo::rustc-cfg=wolfssl_fips");
        }
        break;
    }
}
