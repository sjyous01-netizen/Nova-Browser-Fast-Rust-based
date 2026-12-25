use std::path::Path;

fn main() {
    // Embed SQL migrations into the binary so runtime DB creation never
    // depends on files existing next to the exe.
    println!("cargo:rerun-if-changed=migrations/");
    let _ = Path::new("migrations").exists();
}
