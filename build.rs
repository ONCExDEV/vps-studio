fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "VPS Studio");
        res.set("FileDescription", "VPS Studio");
        res.set("CompanyName", "ONCExDEV");
        res.set("LegalCopyright", "Copyright (C) 2026 ONCExDEV. Apache License 2.0.");
        let _ = res.compile();
    }
}
