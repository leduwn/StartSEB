fn main() {
    println!("cargo:rerun-if-changed=assets/app.manifest");
    println!("cargo:rerun-if-changed=assets/app.rc");
    let _ = embed_resource::compile("assets/app.rc", embed_resource::NONE);
}
