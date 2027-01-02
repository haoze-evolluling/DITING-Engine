use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(command: &mut Command, what: &str) {
    let status = command.status().unwrap_or_else(|error| {
        panic!("failed to launch {what}: {error}");
    });
    if !status.success() {
        panic!("{what} failed with status {status}");
    }
}

fn emit_search(dir: &Path) {
    println!("cargo:rustc-link-search=native={}", dir.display());
}

fn find_library(build_dir: &Path, target_env: &str) -> PathBuf {
    let candidates = if target_env == "msvc" {
        vec![
            build_dir.join("Release").join("diting_engine_cpp.lib"),
            build_dir.join("diting_engine_cpp.lib"),
        ]
    } else {
        vec![
            build_dir.join("libditing_engine_cpp.a"),
            build_dir.join("Release").join("libditing_engine_cpp.a"),
        ]
    };
    for candidate in &candidates {
        if candidate.is_file() {
            return candidate.parent().unwrap().to_path_buf();
        }
    }
    panic!(
        "diting_engine_cpp static library not found under {}",
        build_dir.display()
    );
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let root = manifest.parent().expect("workspace root").to_path_buf();
    let cpp_dir = root.join("cpp");
    println!("cargo:rerun-if-changed={}", cpp_dir.display());
    println!("cargo:rerun-if-env-changed=DITING_CPP_LIB_DIR");
    println!("cargo:rerun-if-env-changed=DITING_CPP_SKIP_LINK");
    println!("cargo:rerun-if-env-changed=CMAKE");
    println!("cargo:rerun-if-env-changed=CMAKE_GENERATOR");
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_ROOT");

    if env::var("DITING_CPP_SKIP_LINK").is_ok_and(|value| !value.trim().is_empty()) {
        return;
    }

    let target = env::var("TARGET").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());

    if let Ok(dir) = env::var("DITING_CPP_LIB_DIR") {
        if !dir.trim().is_empty() {
            emit_search(Path::new(&dir));
            emit_link_libs(&target_env, &target_os);
            return;
        }
    }

    let build_dir = root
        .join("target")
        .join(format!("cpp-static-{target}-{profile}"));
    let cmake = env::var("CMAKE").unwrap_or_else(|_| "cmake".to_string());
    let vs_generator = if target_env == "msvc" && env::var("CMAKE_GENERATOR").is_err() {
        detect_vs_generator(&cmake)
    } else {
        None
    };
    let marker = build_dir.join(".generator");
    let selected_generator = env::var("CMAKE_GENERATOR")
        .ok()
        .or_else(|| vs_generator.clone())
        .unwrap_or_default();
    if let Ok(previous) = std::fs::read_to_string(&marker) {
        if previous.trim() != selected_generator {
            let _ = std::fs::remove_dir_all(&build_dir);
        }
    }

    let mut configure = Command::new(&cmake);
    configure
        .arg("-S")
        .arg(&cpp_dir)
        .arg("-B")
        .arg(&build_dir)
        .arg("-DDITING_BUILD_TESTS=OFF")
        .arg("-DDITING_BUILD_SHARED=OFF")
        .arg("-DCMAKE_BUILD_TYPE=Release");
    if let Some(generator) = &vs_generator {
        configure.arg("-G").arg(generator);
    }
    if target_env == "msvc" && env::var("CMAKE_GENERATOR").is_err() {
        let platform = match target_arch.as_str() {
            "aarch64" => "ARM64",
            "x86" => "Win32",
            _ => "x64",
        };
        configure.arg("-A").arg(platform);
    }
    if target_os == "android" {
        let ndk = env::var("ANDROID_NDK_HOME")
            .or_else(|_| env::var("ANDROID_NDK_ROOT"))
            .expect("ANDROID_NDK_HOME or ANDROID_NDK_ROOT is required for Android builds");
        let toolchain = Path::new(&ndk)
            .join("build")
            .join("cmake")
            .join("android.toolchain.cmake");
        let abi = match target_arch.as_str() {
            "aarch64" => "arm64-v8a",
            "arm" => "armeabi-v7a",
            "x86_64" => "x86_64",
            "x86" => "x86",
            other => panic!("unsupported Android ABI architecture: {other}"),
        };
        configure
            .arg(format!("-DCMAKE_TOOLCHAIN_FILE={}", toolchain.display()))
            .arg(format!("-DANDROID_ABI={abi}"))
            .arg("-DANDROID_PLATFORM=android-24");
    }
    run(&mut configure, "cmake configure");
    let _ = std::fs::write(&marker, &selected_generator);

    let mut build = Command::new(&cmake);
    build
        .arg("--build")
        .arg(&build_dir)
        .arg("--config")
        .arg("Release")
        .arg("--target")
        .arg("diting_engine_cpp");
    run(&mut build, "cmake build");

    let lib_dir = find_library(&build_dir, &target_env);
    emit_search(&lib_dir);
    emit_link_libs(&target_env, &target_os);
}

fn detect_vs_generator(cmake: &str) -> Option<String> {
    let output = Command::new(cmake).arg("--help").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut best: Option<(u32, String)> = None;
    for line in text.lines() {
        let Some((left, _)) = line.split_once('=') else {
            continue;
        };
        let name = left.trim().trim_start_matches('*').trim();
        if !name.starts_with("Visual Studio ") {
            continue;
        }
        let version = name
            .split_whitespace()
            .nth(2)
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0);
        if best.as_ref().is_none_or(|(current, _)| version > *current) {
            best = Some((version, name.to_string()));
        }
    }
    best.map(|(_, name)| name)
}

fn emit_link_libs(target_env: &str, target_os: &str) {
    println!("cargo:rustc-link-lib=static=diting_engine_cpp");
    if target_os == "android" {
        println!("cargo:rustc-link-lib=c++_shared");
    } else if target_os == "macos" || target_os == "ios" {
        println!("cargo:rustc-link-lib=c++");
    } else if target_env != "msvc" {
        println!("cargo:rustc-link-lib=stdc++");
    }
}
