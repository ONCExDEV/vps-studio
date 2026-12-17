fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "VPS Studio");
        res.set("FileDescription", "VPS Studio");
        let _ = res.compile();
    }
}
