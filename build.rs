fn main() {
    slint_build::compile("ui/main.slint").unwrap();

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        // Önce crate yanındaki, sonra workspace kökündeki logo.ico'yu dene
        let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let candidates = [
            manifest.join("logo.ico"),
            manifest.join("../logo.ico"),
            manifest.join("../../logo.ico"),
        ];
        let icon = candidates.iter().find(|p| p.exists()).cloned()
            .unwrap_or_else(|| manifest.join("../../logo.ico"));
        res.set_icon(icon.to_string_lossy().as_ref());
        // Linux'tan mingw ile cross-compile için windres yolu
        if std::env::var("HOST").ok().as_deref() != std::env::var("TARGET").ok().as_deref() {
            res.set_windres_path("x86_64-w64-mingw32-windres");
            res.set_ar_path("x86_64-w64-mingw32-ar");
        }
        res.compile().expect("Windows icon resource derlenemedi (logo.ico)");
    }
}
