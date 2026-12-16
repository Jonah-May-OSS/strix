use std::{env, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 1 || args[0] == "--help" || args[0] == "-h" {
        println!("Usage: strix-viewer RUN_DIRECTORY\nOpen the private URL printed below in your browser. Press Ctrl+C to stop.");
        if args.len() != 1 {
            return Err("expected one directory".into());
        }
        return Ok(());
    }
    strix_viewer::serve(Path::new(&args[0]))
}
