//! Exact input/record plumbing for an unreleased official-test replay.
//! No model selection, optimizer, data split, RNG, or production authority.
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;
pub const DEV_N: usize = 1495;
pub const TEST_N: usize = 3498;
pub const POINTS: usize = 8;
pub const REPEATS: usize = 10;
pub const TICKS: usize = POINTS * REPEATS;
pub const BASE_NAMES: [&str; 13] = [
    "raw_raw", "raw_anchored", "anchored_anchored", "stitch_ols",
    "stitch_diagonal", "stitch_permuted", "stitch_gd_10", "stitch_gd_100",
    "stitch_gd_1000", "label_ridge", "label_ce_gd_10", "label_ce_gd_100",
    "label_ce_gd_1000",
];
pub const OPTIONAL_NAME: &str = "stitch_ols_q23_hia";

pub fn need(ok: bool, reason: &str) -> Result<()> {
    if !ok {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, reason).into());
    }
    Ok(())
}
pub fn bounded_read(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    need(m.is_file() && m.len() <= maximum, "bounded regular input")?;
    let b = fs::read(path)?;
    need(b.len() as u64 == m.len(), "complete bounded input")?;
    Ok(b)
}
pub fn u32be(b: &[u8], at: usize) -> Result<usize> {
    let a: [u8; 4] = b.get(at..at + 4).ok_or("u32 extent")?.try_into()?;
    Ok(u32::from_be_bytes(a) as usize)
}
pub fn f32le(b: &[u8], at: usize) -> Result<f32> {
    let a: [u8; 4] = b.get(at..at + 4).ok_or("f32 extent")?.try_into()?;
    Ok(f32::from_le_bytes(a))
}
pub fn f64le(b: &[u8], at: usize) -> Result<f64> {
    let a: [u8; 8] = b.get(at..at + 8).ok_or("f64 extent")?.try_into()?;
    Ok(f64::from_le_bytes(a))
}
pub fn create_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    need(fs::read(path)? == bytes, "new output full-byte readback")
}
pub fn publish_gate(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension("pending");
    create_bytes(&temporary, bytes)?;
    // A hard link publishes only the complete fsynced file and fails if the
    // final marker already exists. The pending inode is retained as evidence.
    fs::hard_link(&temporary, path)?;
    Ok(())
}
pub fn json_string(text: &str) -> String {
    let mut s = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 32 => s.push_str(&format!("\\u{:04x}", c as u32)),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

pub struct Dataset {
    pub unique: Vec<[[f32; 5]; POINTS]>,
    pub labels: Vec<u8>,
}
impl Dataset {
    pub fn repeated_f64(&self, row: usize) -> Vec<[f64; 5]> {
        (0..TICKS).map(|tick| self.unique[row][tick / REPEATS].map(f64::from)).collect()
    }
    pub fn encoded(&self) -> Vec<u8> {
        let mut b = b"HCSNI01\0".to_vec();
        for n in [self.labels.len(), POINTS, REPEATS] {
            b.extend_from_slice(&(n as u32).to_be_bytes());
        }
        for row in &self.unique {
            for point in row {
                for value in point {
                    b.extend_from_slice(&value.to_le_bytes());
                }
            }
        }
        b.extend_from_slice(&self.labels);
        b
    }
}

/// The original NumPy codec performs F32 division, subtraction, then F32 diff.
/// Position F32 words come from the pinned original development encoding.
pub fn normalize(rows: &[[u8; 17]], position: &[f32; POINTS]) -> Result<Dataset> {
    let mut unique = Vec::with_capacity(rows.len());
    let mut labels = Vec::with_capacity(rows.len());
    for row in rows {
        need(row[..16].iter().all(|x| *x <= 100) && row[16] < 10, "original integer input domains")?;
        let mut xy = [[0.0_f32; 2]; POINTS];
        for i in 0..POINTS {
            for j in 0..2 {
                let divided = f32::from(row[i * 2 + j]) / 50.0_f32;
                xy[i][j] = divided - 1.0_f32;
            }
        }
        let one = std::array::from_fn(|i| [
            xy[i][0], xy[i][1],
            if i == 0 { 0.0_f32 } else { xy[i][0] - xy[i - 1][0] },
            if i == 0 { 0.0_f32 } else { xy[i][1] - xy[i - 1][1] },
            position[i],
        ]);
        unique.push(one);
        labels.push(row[16]);
    }
    Ok(Dataset { unique, labels })
}

pub fn original_dev(input: &Path, raw_rows: &Path) -> Result<(Dataset, [f32; POINTS])> {
    let saved = bounded_read(input, 1024 * 1024)?;
    need(saved.len() == 20 + DEV_N * POINTS * 5 * 4 + DEV_N
         && saved.get(..8) == Some(b"HCSNI01\0"), "original development encoding length/magic")?;
    need((u32be(&saved, 8)?, u32be(&saved, 12)?, u32be(&saved, 16)?) == (DEV_N, POINTS, REPEATS),
         "original development dimensions")?;
    let mut position = [0.0_f32; POINTS];
    for (i, value) in position.iter_mut().enumerate() {
        *value = f32le(&saved, 20 + (i * 5 + 4) * 4)?;
        need(value.is_finite(), "finite original position word")?;
    }
    let raw = bounded_read(raw_rows, 1024 * 1024)?;
    need(raw.len() == 16 + DEV_N * 17 && raw.get(..8) == Some(b"HCDRAW01"), "fixed raw development bytes")?;
    need((u32be(&raw, 8)?, u32be(&raw, 12)?) == (DEV_N, 17), "raw development dimensions")?;
    let rows: Vec<[u8; 17]> = raw[16..].chunks_exact(17).map(|r| r.try_into().expect("fixed row extent")).collect();
    let data = normalize(&rows, &position)?;
    // Includes all 59,800 F32 words, all 1,495 labels, and the complete header.
    need(data.encoded() == saved, "complete original F32 codec reproduction before any model")?;
    Ok((data, position))
}

/// This is called only after every frozen arm passes the complete dev gate.
pub fn parse_official_test(path: &Path, position: &[f32; POINTS]) -> Result<Dataset> {
    let bytes = bounded_read(path, 2 * 1024 * 1024)?;
    let text = std::str::from_utf8(&bytes)?;
    need(text.is_ascii(), "official integer CSV is ASCII")?;
    let mut rows = Vec::with_capacity(TEST_N);
    for line in text.lines() {
        if line.trim().is_empty() { continue; } // Explicit CSV whitespace rule, not record filtering.
        let parts: Vec<&str> = line.split(',').collect();
        need(parts.len() == 17 && rows.len() < TEST_N, "fixed 17-field record and row maximum")?;
        let mut row = [0_u8; 17];
        for (i, token) in parts.iter().enumerate() {
            let token = token.trim();
            need(!token.is_empty() && token.bytes().all(|x| x.is_ascii_digit()), "unsigned integer CSV field")?;
            let value = token.parse::<u16>()?;
            need(value <= if i == 16 { 9 } else { 100 }, "original test coordinate/label domain")?;
            row[i] = value as u8;
        }
        rows.push(row);
    }
    need(rows.len() == TEST_N, "expected official test row count; not verified before release")?;
    normalize(&rows, position)
}

pub struct DevReference {
    component: Vec<u8>,
    logits13: Vec<u8>,
}
impl DevReference {
    pub fn read(component: &Path, logits13: &Path, labels: &[u8]) -> Result<Self> {
        let c = bounded_read(component, 2 * 1024 * 1024)?;
        let l = bounded_read(logits13, 2 * 1024 * 1024)?;
        need(c.len() == 24 + DEV_N + DEV_N * 4 * 18 * 8 && c.get(..8) == Some(b"HCSNC01\0"), "old component binary")?;
        need([u32be(&c, 8)?, u32be(&c, 12)?, u32be(&c, 16)?, u32be(&c, 20)?] == [DEV_N, 4, 8, 10]
             && &c[24..24 + DEV_N] == labels, "original component label and dimensions")?;
        need(l.len() == 20 + DEV_N * 13 * 10 * 8 && l.get(..8) == Some(b"HCSNDR01"), "saved thirteen-arm logit extent")?;
        need([u32be(&l, 8)?, u32be(&l, 12)?, u32be(&l, 16)?] == [DEV_N, 13, 10], "saved reference dimensions")?;
        Ok(Self { component: c, logits13: l })
    }
    pub fn features(&self, row: usize, anchored: bool) -> Result<[f64; 8]> {
        let arm = if anchored { 3 } else { 0 };
        let mut f = [0.0; 8];
        for (j, x) in f.iter_mut().enumerate() {
            *x = f64le(&self.component, 24 + DEV_N + ((row * 4 + arm) * 18 + j) * 8)?;
            need(x.is_finite(), "finite saved original feature")?;
        }
        Ok(f)
    }
    pub fn logits(&self, row: usize, arm: usize) -> Result<[f64; 10]> {
        need(arm < 13, "saved reference is exactly original thirteen arms")?;
        let mut logits = [0.0; 10];
        for (j, x) in logits.iter_mut().enumerate() {
            *x = f64le(&self.logits13, 20 + ((row * 13 + arm) * 10 + j) * 8)?;
            need(x.is_finite(), "finite saved reference logit")?;
        }
        Ok(logits)
    }
}

pub fn saved_record_writer(path: &Path, labels: &[u8], arms: usize) -> Result<BufWriter<fs::File>> {
    let mut output = BufWriter::new(OpenOptions::new().create_new(true).write(true).open(path)?);
    output.write_all(b"HCSNC01\0")?;
    for n in [labels.len(), arms, 8, 10] {
        output.write_all(&(n as u32).to_be_bytes())?;
    }
    output.write_all(labels)?;
    Ok(output)
}
