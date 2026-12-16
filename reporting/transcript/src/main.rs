use std::{env, io, path::Path};
use strix_transcript::replay;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 1 {
        return Err("usage: strix-transcript RUN_DIRECTORY".into());
    }
    replay(Path::new(&args[0]), io::BufWriter::new(io::stdout().lock()))
}
