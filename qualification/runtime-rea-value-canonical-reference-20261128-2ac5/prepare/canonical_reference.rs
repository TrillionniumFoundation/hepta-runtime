use std::io::{self, BufReader, BufWriter, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = BufReader::with_capacity(65536, io::stdin().lock());
    let value: serde_json::Value = serde_json::from_reader(input)?;
    let mut output = BufWriter::with_capacity(65536, io::stdout().lock());
    serde_json::to_writer(&mut output, &value)?;
    output.flush()?;
    Ok(())
}
