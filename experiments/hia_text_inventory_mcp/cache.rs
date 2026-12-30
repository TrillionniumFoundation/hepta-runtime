// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Included in the pinned backend module. Retain one object, never the source.

#[derive(Default)]
pub struct Slot {
	generation: u64,
	current: Option<Artifact>,
}

struct Artifact {
	metadata: Value,
	bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
	generation: u64,
	source_sha256: String,
	sha256: String,
	offset: usize,
	length: Option<usize>,
}

impl Page {
	pub fn parse(args: Value) -> Result<Self> {
		ensure!(args.as_object().is_some_and(|a| !a.values().any(Value::is_null)));
		let page: Self = serde_json::from_value(args)?;
		ensure!((1..=9007199254740991).contains(&page.generation));
		for hash in [&page.source_sha256, &page.sha256] {
			ensure!(hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
		}
		ensure!(page.offset < IMAGE && (1..=PAGE).contains(&page.length.unwrap_or(PAGE)));
		Ok(page)
	}
}

impl Slot {
	pub fn clear(&mut self) {
		self.current = None;
	}

	fn store(&mut self, request: &Assembly, bytes: Vec<u8>) -> Result<CallToolResult> {
		let format = request.format(&bytes)?;
		ensure!(self.generation < 9007199254740991 && !bytes.is_empty() && bytes.len() <= IMAGE);
		self.generation += 1;
		let metadata = json!({
			"status": "assembled", "generation": self.generation,
			"target": TARGET, "mode": request.mode, "format": format,
			"entrypoint": request.route().0, "entrypoint_sha256": pinned(request.route().0)?,
			"exports": request.exports, "max_bytes_per_buffer": request.max_bytes_per_buffer,
			"source_sha256": sha(request.source.as_bytes()), "toolchain_sha256": sha(FILES.as_bytes()),
			"emitter_sha256": pinned("emit")?, "sha256": sha(&bytes), "total_bytes": bytes.len(),
			"executed": false, "proof_included": false
		});
		let artifact = Artifact { metadata, bytes };
		let first = artifact.page(0, request.length.unwrap_or(PAGE));
		self.current = Some(artifact);
		Ok(first)
	}

	pub fn read(&self, request: Page) -> CallToolResult {
		let Some(item) = &self.current else {
			return rejected("no_matching_artifact");
		};
		if self.generation != request.generation
			|| item.metadata["source_sha256"] != request.source_sha256
			|| item.metadata["sha256"] != request.sha256
		{
			return rejected("no_matching_artifact");
		}
		item.page(request.offset, request.length.unwrap_or(PAGE))
	}
}

impl Artifact {
	fn page(&self, start: usize, length: usize) -> CallToolResult {
		if start >= self.bytes.len() {
			return rejected("offset_out_of_range");
		}
		let end = (start + length).min(self.bytes.len());
		let mut page = self.metadata.clone();
		page["offset"] = json!(start);
		page["bytes_hex"] = json!(hex(&self.bytes[start..end]));
		page["next_offset"] = json!((end < self.bytes.len()).then_some(end));
		CallToolResult::structured(page)
	}
}
