fn main() { for code in 1..=4095 { println!("{}\t{}", code, std::io::Error::from_raw_os_error(code)); } }
