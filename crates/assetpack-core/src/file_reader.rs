use std::{
  collections::BTreeSet,
  io::{self, BufReader, Cursor, Write},
};

use sha3::{Digest, Sha3_256};

use crate::{
  AsyncObjectSource, Error, Hash32, ObjectKind, RecipeData, Result, TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE, TransformDecoderRegistry,
  parse_recipe, recipe::preflight_recipe_limits,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileReadLimits {
  pub max_chunk_count: u64,
  pub max_stored_stream_bytes: u64,
  pub max_original_file_bytes: u64,
}

impl Default for FileReadLimits {
  fn default() -> Self {
    Self {
      max_chunk_count: 1_000_000,
      max_stored_stream_bytes: 256 * 1024 * 1024,
      max_original_file_bytes: 256 * 1024 * 1024,
    }
  }
}

pub struct FileReader<'a, S: ?Sized> {
  source: &'a S,
  decoders: &'a TransformDecoderRegistry,
  limits: FileReadLimits,
}

impl<'a, S: crate::ObjectSource + ?Sized> FileReader<'a, S> {
  pub fn new(source: &'a S, decoders: &'a TransformDecoderRegistry, limits: FileReadLimits) -> Self {
    Self { source, decoders, limits }
  }

  pub fn resolve_closure(&self, recipe_hash: Hash32) -> Result<BTreeSet<Hash32>> {
    let recipe = self.load_recipe(recipe_hash)?;
    let mut hashes = BTreeSet::from([recipe_hash]);
    for (hash, expected_len) in &recipe.chunks {
      let object = self.source.read_object(hash)?.ok_or(Error::ObjectNotFound)?;
      validate_chunk(&object.hash, object.kind, object.bytes.len() as u64, u64::from(*expected_len))?;
      hashes.insert(*hash);
    }
    Ok(hashes)
  }

  pub fn read_stored_stream(&self, recipe_hash: Hash32) -> Result<Vec<u8>> {
    let recipe = self.load_recipe(recipe_hash)?;
    self.read_stored_for_recipe(&recipe)
  }

  pub fn restore_file(&self, recipe_hash: Hash32, output: &mut dyn Write) -> Result<()> {
    self.restore_file_verified(recipe_hash, output).map(|_| ())
  }

  pub fn restore_file_verified(&self, recipe_hash: Hash32, output: &mut dyn Write) -> Result<Hash32> {
    let recipe = self.load_recipe(recipe_hash)?;
    decode_recipe_streaming(self.decoders, self.source, &recipe, output)?;
    Ok(recipe.original_file_hash)
  }

  pub fn read_file(&self, recipe_hash: Hash32) -> Result<Vec<u8>> {
    self.read_file_verified(recipe_hash).map(|(bytes, _)| bytes)
  }

  pub fn read_file_verified(&self, recipe_hash: Hash32) -> Result<(Vec<u8>, Hash32)> {
    let recipe = self.load_recipe(recipe_hash)?;
    if recipe.transform_id == TRANSFORM_ID_NONE && recipe.transform_version == TRANSFORM_VERSION_NONE && recipe.chunks.len() == 1 {
      self.decoders.get(recipe.transform_id, recipe.transform_version)?;
      let (chunk_hash, expected_len) = recipe.chunks[0];
      let object = self.source.read_object(&chunk_hash)?.ok_or(Error::ObjectNotFound)?;
      return verify_single_untransformed_chunk(object, chunk_hash, expected_len, &recipe);
    }
    let bytes = read_decoded_file_streaming(self.decoders, self.source, &recipe)?;
    Ok((bytes, recipe.original_file_hash))
  }

  fn load_recipe(&self, recipe_hash: Hash32) -> Result<RecipeData> {
    let object = self.source.read_object(&recipe_hash)?.ok_or(Error::ObjectNotFound)?;
    load_recipe_from_object(object, recipe_hash, self.limits)
  }

  fn read_stored_for_recipe(&self, recipe: &RecipeData) -> Result<Vec<u8>> {
    let mut stored = Vec::new();
    for (hash, expected_len) in &recipe.chunks {
      let object = self.source.read_object(hash)?.ok_or(Error::ObjectNotFound)?;
      validate_chunk(&object.hash, object.kind, object.bytes.len() as u64, u64::from(*expected_len))?;
      append_chunk(&mut stored, &object.bytes, recipe.stored_stream_size)?;
    }
    Ok(stored)
  }
}

pub struct AsyncFileReader<'a, S: ?Sized> {
  source: &'a S,
  decoders: &'a TransformDecoderRegistry,
  limits: FileReadLimits,
}

impl<'a, S: AsyncObjectSource + ?Sized> AsyncFileReader<'a, S> {
  pub fn new(source: &'a S, decoders: &'a TransformDecoderRegistry, limits: FileReadLimits) -> Self {
    Self { source, decoders, limits }
  }

  pub async fn resolve_closure(&self, recipe_hash: Hash32) -> Result<BTreeSet<Hash32>> {
    let recipe = self.load_recipe(recipe_hash).await?;
    let mut hashes = BTreeSet::from([recipe_hash]);
    for (hash, expected_len) in &recipe.chunks {
      let object = self.source.read_object(hash).await?.ok_or(Error::ObjectNotFound)?;
      validate_chunk(&object.hash, object.kind, object.bytes.len() as u64, u64::from(*expected_len))?;
      hashes.insert(*hash);
    }
    Ok(hashes)
  }

  pub async fn read_stored_stream(&self, recipe_hash: Hash32) -> Result<Vec<u8>> {
    let recipe = self.load_recipe(recipe_hash).await?;
    self.read_stored_for_recipe(&recipe).await
  }

  pub async fn restore_file(&self, recipe_hash: Hash32, output: &mut dyn Write) -> Result<()> {
    self.restore_file_verified(recipe_hash, output).await.map(|_| ())
  }

  pub async fn restore_file_verified(&self, recipe_hash: Hash32, output: &mut dyn Write) -> Result<Hash32> {
    let recipe = self.load_recipe(recipe_hash).await?;
    let stored = self.read_stored_for_recipe(&recipe).await?;
    decode_recipe(self.decoders, &recipe, stored, output)?;
    Ok(recipe.original_file_hash)
  }

  pub async fn read_file(&self, recipe_hash: Hash32) -> Result<Vec<u8>> {
    self.read_file_verified(recipe_hash).await.map(|(bytes, _)| bytes)
  }

  pub async fn read_file_verified(&self, recipe_hash: Hash32) -> Result<(Vec<u8>, Hash32)> {
    let recipe = self.load_recipe(recipe_hash).await?;
    if recipe.transform_id == TRANSFORM_ID_NONE && recipe.transform_version == TRANSFORM_VERSION_NONE && recipe.chunks.len() == 1 {
      self.decoders.get(recipe.transform_id, recipe.transform_version)?;
      let (chunk_hash, expected_len) = recipe.chunks[0];
      let object = self.source.read_object(&chunk_hash).await?.ok_or(Error::ObjectNotFound)?;
      return verify_single_untransformed_chunk(object, chunk_hash, expected_len, &recipe);
    }
    let stored = self.read_stored_for_recipe(&recipe).await?;
    let bytes = read_decoded_file(self.decoders, &recipe, stored)?;
    Ok((bytes, recipe.original_file_hash))
  }

  async fn load_recipe(&self, recipe_hash: Hash32) -> Result<RecipeData> {
    let object = self.source.read_object(&recipe_hash).await?.ok_or(Error::ObjectNotFound)?;
    load_recipe_from_object(object, recipe_hash, self.limits)
  }

  async fn read_stored_for_recipe(&self, recipe: &RecipeData) -> Result<Vec<u8>> {
    let mut stored = Vec::new();
    for (hash, expected_len) in &recipe.chunks {
      let object = self.source.read_object(hash).await?.ok_or(Error::ObjectNotFound)?;
      validate_chunk(&object.hash, object.kind, object.bytes.len() as u64, u64::from(*expected_len))?;
      append_chunk(&mut stored, &object.bytes, recipe.stored_stream_size)?;
    }
    Ok(stored)
  }
}

fn load_recipe_from_object(object: crate::VerifiedObject, recipe_hash: Hash32, limits: FileReadLimits) -> Result<RecipeData> {
  if object.kind != ObjectKind::Recipe {
    return Err(Error::ObjectKindMismatch {
      hash: recipe_hash,
      expected: ObjectKind::Recipe,
      actual: object.kind,
    });
  }
  let (original_file_size, chunk_count) =
    preflight_recipe_limits(&object.bytes).map_err(|error| Error::InvalidRecipe(error.to_string()))?;
  check_limit("chunk count", limits.max_chunk_count, u64::from(chunk_count))?;
  check_limit("original file bytes", limits.max_original_file_bytes, original_file_size)?;
  let recipe = parse_recipe(&object.bytes).map_err(|error| Error::InvalidRecipe(error.to_string()))?;
  check_limit("stored stream bytes", limits.max_stored_stream_bytes, recipe.stored_stream_size)?;
  Ok(recipe)
}

fn append_chunk(stored: &mut Vec<u8>, bytes: &[u8], expected_total: u64) -> Result<()> {
  let requested = stored
    .len()
    .checked_add(bytes.len())
    .and_then(|length| u64::try_from(length).ok())
    .ok_or(Error::FileReadAllocationFailed {
      buffer: "stored stream",
      requested: expected_total,
    })?;
  stored.try_reserve(bytes.len()).map_err(|_| Error::FileReadAllocationFailed {
    buffer: "stored stream",
    requested,
  })?;
  stored.extend_from_slice(bytes);
  Ok(())
}

fn validate_chunk(hash: &Hash32, kind: ObjectKind, actual_len: u64, expected_len: u64) -> Result<()> {
  if kind != ObjectKind::Chunk {
    return Err(Error::ObjectKindMismatch {
      hash: *hash,
      expected: ObjectKind::Chunk,
      actual: kind,
    });
  }
  if actual_len != expected_len {
    return Err(Error::RecipeChunkLengthMismatch {
      hash: *hash,
      expected: expected_len,
      actual: actual_len,
    });
  }
  Ok(())
}

/// Fast path for single-chunk untransformed recipes: verifies `object.bytes`
/// against `chunk_hash` (and `original_file_hash`) in place and returns the
/// original `Vec<u8>` without copying it through a buffering writer.
fn verify_single_untransformed_chunk(
  object: crate::VerifiedObject,
  chunk_hash: Hash32,
  expected_len: u32,
  recipe: &RecipeData,
) -> Result<(Vec<u8>, Hash32)> {
  if object.hash != chunk_hash {
    return Err(Error::ObjectHashMismatch {
      expected: chunk_hash,
      actual: object.hash,
    });
  }
  let actual_len = object.bytes.len() as u64;
  validate_chunk(&object.hash, object.kind, actual_len, u64::from(expected_len))?;
  let actual_hash = Hash32::sha3_256(&object.bytes);
  if actual_hash != chunk_hash {
    return Err(Error::ObjectHashMismatch {
      expected: chunk_hash,
      actual: actual_hash,
    });
  }
  if recipe.stored_stream_size != u64::from(expected_len) {
    return Err(Error::InvalidRecipe(format!(
      "stored stream size mismatch: expected {}, got {}",
      recipe.stored_stream_size, expected_len
    )));
  }
  if actual_len != recipe.original_file_size || actual_hash != recipe.original_file_hash {
    return Err(Error::OriginalFileMismatch {
      expected_size: recipe.original_file_size,
      actual_size: actual_len,
      expected_hash: recipe.original_file_hash,
      actual_hash,
    });
  }
  Ok((object.bytes, recipe.original_file_hash))
}

fn check_limit(limit: &'static str, maximum: u64, actual: u64) -> Result<()> {
  if actual > maximum {
    return Err(Error::FileReadLimitExceeded { limit, maximum, actual });
  }
  Ok(())
}

fn read_decoded_file_streaming<S: crate::ObjectSource + ?Sized>(
  decoders: &TransformDecoderRegistry,
  source: &S,
  recipe: &RecipeData,
) -> Result<Vec<u8>> {
  let mut output = FallibleVecWriter::default();
  let result = decode_recipe_streaming(decoders, source, recipe, &mut output);
  if let Some(requested) = output.allocation_failure {
    return Err(Error::FileReadAllocationFailed {
      buffer: "original file",
      requested,
    });
  }
  result?;
  Ok(output.bytes)
}

fn decode_recipe_streaming<S: crate::ObjectSource + ?Sized>(
  decoders: &TransformDecoderRegistry,
  source: &S,
  recipe: &RecipeData,
  output: &mut dyn Write,
) -> Result<()> {
  let decoder = decoders.get(recipe.transform_id, recipe.transform_version)?;
  let mut input = BufReader::new(ChunkStreamReader::new(source, &recipe.chunks, recipe.stored_stream_size));
  let mut verified = VerifyingWriter::new(output, recipe.original_file_size);
  let result = decoder.decode_for_size(&mut input, &mut verified, recipe.original_file_size);
  let unread_buffered = input.buffer().len() as u64;
  let mut stream = input.into_inner();
  if let Some(err) = stream.take_error() {
    return Err(err);
  }
  if verified.exceeded {
    return Err(original_mismatch(recipe, &verified));
  }
  result?;
  stream.finish_validating(unread_buffered)?;
  let actual_hash = verified.hash();
  if verified.written != recipe.original_file_size || actual_hash != recipe.original_file_hash {
    return Err(Error::OriginalFileMismatch {
      expected_size: recipe.original_file_size,
      actual_size: verified.written,
      expected_hash: recipe.original_file_hash,
      actual_hash,
    });
  }
  Ok(())
}

struct ChunkStreamReader<'a, S: crate::ObjectSource + ?Sized> {
  source: &'a S,
  chunks: &'a [(Hash32, u32)],
  next_index: usize,
  current: Vec<u8>,
  cursor: usize,
  expected_total: u64,
  read_total: u64,
  error: Option<Error>,
}

impl<'a, S: crate::ObjectSource + ?Sized> ChunkStreamReader<'a, S> {
  fn new(source: &'a S, chunks: &'a [(Hash32, u32)], expected_total: u64) -> Self {
    Self {
      source,
      chunks,
      next_index: 0,
      current: Vec::new(),
      cursor: 0,
      expected_total,
      read_total: 0,
      error: None,
    }
  }

  fn take_error(&mut self) -> Option<Error> {
    self.error.take()
  }

  fn fetch_next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
    let Some(&(hash, expected_len)) = self.chunks.get(self.next_index) else {
      return Ok(None);
    };
    self.next_index += 1;
    let object = self.source.read_object(&hash)?.ok_or(Error::ObjectNotFound)?;
    validate_chunk(&object.hash, object.kind, object.bytes.len() as u64, u64::from(expected_len))?;
    Ok(Some(object.bytes))
  }

  fn finish_validating(mut self, unread_buffered: u64) -> Result<()> {
    if let Some(err) = self.error.take() {
      return Err(err);
    }
    let mut total = self
      .read_total
      .checked_add((self.current.len() - self.cursor) as u64)
      .ok_or_else(|| Error::InvalidRecipe("stored stream size overflow".to_string()))?;
    // `BufReader::buffer()` holds bytes already counted in `self.read_total`;
    // only check that we didn't somehow account for fewer bytes than buffered.
    if unread_buffered > self.read_total {
      return Err(Error::InvalidRecipe("stored stream read accounting mismatch".to_string()));
    }
    self.current = Vec::new();
    self.cursor = 0;
    while let Some(bytes) = self.fetch_next_chunk()? {
      total = total
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| Error::InvalidRecipe("stored stream size overflow".to_string()))?;
    }
    if total != self.expected_total {
      return Err(Error::InvalidRecipe(format!(
        "stored stream size mismatch: expected {}, got {total}",
        self.expected_total
      )));
    }
    Ok(())
  }
}

impl<S: crate::ObjectSource + ?Sized> io::Read for ChunkStreamReader<'_, S> {
  fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
      return Ok(0);
    }
    while self.cursor >= self.current.len() {
      match self.fetch_next_chunk() {
        Ok(Some(bytes)) => {
          self.current = bytes;
          self.cursor = 0;
        }
        Ok(None) => {
          self.current = Vec::new();
          self.cursor = 0;
          if self.read_total != self.expected_total {
            self.error = Some(Error::InvalidRecipe(format!(
              "stored stream size mismatch: expected {}, got {}",
              self.expected_total, self.read_total
            )));
            return Err(io::Error::new(io::ErrorKind::InvalidData, "stored stream size mismatch"));
          }
          return Ok(0);
        }
        Err(err) => {
          self.error = Some(err);
          return Err(io::Error::other("chunk read failed"));
        }
      }
    }
    let available = self.current.len() - self.cursor;
    let to_copy = available.min(buf.len());
    buf[..to_copy].copy_from_slice(&self.current[self.cursor..self.cursor + to_copy]);
    self.cursor += to_copy;
    self.read_total += to_copy as u64;
    if self.cursor == self.current.len() {
      self.current = Vec::new();
      self.cursor = 0;
    }
    Ok(to_copy)
  }
}

fn read_decoded_file(decoders: &TransformDecoderRegistry, recipe: &RecipeData, stored: Vec<u8>) -> Result<Vec<u8>> {
  let mut output = FallibleVecWriter::default();
  let result = decode_recipe(decoders, recipe, stored, &mut output);
  if let Some(requested) = output.allocation_failure {
    return Err(Error::FileReadAllocationFailed {
      buffer: "original file",
      requested,
    });
  }
  result?;
  Ok(output.bytes)
}

fn decode_recipe(decoders: &TransformDecoderRegistry, recipe: &RecipeData, stored: Vec<u8>, output: &mut dyn Write) -> Result<()> {
  let decoder = decoders.get(recipe.transform_id, recipe.transform_version)?;
  let mut input = BufReader::new(Cursor::new(stored));
  let mut verified = VerifyingWriter::new(output, recipe.original_file_size);
  let result = decoder.decode_for_size(&mut input, &mut verified, recipe.original_file_size);
  if verified.exceeded {
    return Err(original_mismatch(recipe, &verified));
  }
  result?;
  let actual_hash = verified.hash();
  if verified.written != recipe.original_file_size || actual_hash != recipe.original_file_hash {
    return Err(Error::OriginalFileMismatch {
      expected_size: recipe.original_file_size,
      actual_size: verified.written,
      expected_hash: recipe.original_file_hash,
      actual_hash,
    });
  }
  Ok(())
}

fn original_mismatch(recipe: &RecipeData, writer: &VerifyingWriter<'_>) -> Error {
  Error::OriginalFileMismatch {
    expected_size: recipe.original_file_size,
    actual_size: writer.written,
    expected_hash: recipe.original_file_hash,
    actual_hash: writer.hash(),
  }
}

#[derive(Default)]
struct FallibleVecWriter {
  bytes: Vec<u8>,
  allocation_failure: Option<u64>,
}

impl Write for FallibleVecWriter {
  fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
    let requested = self
      .bytes
      .len()
      .checked_add(bytes.len())
      .and_then(|length| u64::try_from(length).ok())
      .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "original file length exceeds address space"))?;
    if self.bytes.try_reserve(bytes.len()).is_err() {
      self.allocation_failure = Some(requested);
      return Err(io::Error::new(
        io::ErrorKind::OutOfMemory,
        "unable to allocate original file buffer",
      ));
    }
    self.bytes.extend_from_slice(bytes);
    Ok(bytes.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

struct VerifyingWriter<'a> {
  output: &'a mut dyn Write,
  hasher: Sha3_256,
  maximum: u64,
  written: u64,
  exceeded: bool,
}

impl<'a> VerifyingWriter<'a> {
  fn new(output: &'a mut dyn Write, maximum: u64) -> Self {
    Self {
      output,
      hasher: Sha3_256::new(),
      maximum,
      written: 0,
      exceeded: false,
    }
  }

  fn hash(&self) -> Hash32 {
    Hash32::new(self.hasher.clone().finalize().into())
  }
}

impl Write for VerifyingWriter<'_> {
  fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
    let next = self.written.checked_add(bytes.len() as u64).ok_or_else(|| {
      self.exceeded = true;
      io::Error::new(io::ErrorKind::FileTooLarge, "decoded file length overflow")
    })?;
    if next > self.maximum {
      self.exceeded = true;
      return Err(io::Error::new(io::ErrorKind::FileTooLarge, "decoded file exceeds declared size"));
    }
    let written = self.output.write(bytes)?;
    self.hasher.update(&bytes[..written]);
    self.written += written as u64;
    Ok(written)
  }

  fn flush(&mut self) -> io::Result<()> {
    self.output.flush()
  }
}

#[cfg(test)]
mod tests {
  use std::{
    collections::BTreeMap,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
  };

  use super::*;
  use crate::{TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE, VerifiedObject, build_recipe};

  #[derive(Default)]
  struct MemorySource(BTreeMap<Hash32, VerifiedObject>);

  impl crate::ObjectSource for MemorySource {
    fn read_object(&self, hash: &Hash32) -> Result<Option<VerifiedObject>> {
      Ok(self.0.get(hash).cloned())
    }
  }

  impl AsyncObjectSource for MemorySource {
    async fn read_object(&self, hash: &Hash32) -> Result<Option<VerifiedObject>> {
      Ok(self.0.get(hash).cloned())
    }
  }

  fn source_for(
    chunks: &[&[u8]],
    order: &[usize],
    original_size: u64,
    original_hash: Hash32,
    transform: (u16, u16),
  ) -> (MemorySource, Hash32) {
    let mut source = MemorySource::default();
    let hashes = chunks
      .iter()
      .map(|bytes| {
        let hash = Hash32::sha3_256(bytes);
        source.0.insert(
          hash,
          VerifiedObject {
            hash,
            kind: ObjectKind::Chunk,
            bytes: bytes.to_vec(),
          },
        );
        hash
      })
      .collect::<Vec<_>>();
    let recipe_chunks = order
      .iter()
      .map(|index| (hashes[*index], chunks[*index].len() as u32))
      .collect::<Vec<_>>();
    let recipe = build_recipe(original_size, &recipe_chunks, original_hash, transform.0, transform.1);
    let recipe_hash = Hash32::sha3_256(&recipe);
    source.0.insert(
      recipe_hash,
      VerifiedObject {
        hash: recipe_hash,
        kind: ObjectKind::Recipe,
        bytes: recipe,
      },
    );
    (source, recipe_hash)
  }

  #[tokio::test]
  async fn none_reader_handles_empty_single_multi_and_duplicate_chunks() {
    for (chunks, order) in [
      (vec![], vec![]),
      (vec![b"alpha".as_slice()], vec![0]),
      (vec![b"alpha".as_slice(), b"beta".as_slice()], vec![0, 1]),
      (vec![b"alpha".as_slice(), b"beta".as_slice()], vec![0, 1, 0]),
    ] {
      let expected = order.iter().flat_map(|index| chunks[*index]).copied().collect::<Vec<_>>();
      let (source, recipe_hash) = source_for(
        &chunks,
        &order,
        expected.len() as u64,
        Hash32::sha3_256(&expected),
        (TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE),
      );
      let registry = TransformDecoderRegistry::default();
      let reader = AsyncFileReader::new(&source, &registry, FileReadLimits::default());
      assert_eq!(reader.read_stored_stream(recipe_hash).await.unwrap(), expected);
      assert_eq!(reader.read_file(recipe_hash).await.unwrap(), expected);
      let mut restored = Vec::new();
      reader.restore_file(recipe_hash, &mut restored).await.unwrap();
      assert_eq!(restored, expected);
      assert_eq!(reader.resolve_closure(recipe_hash).await.unwrap().len(), chunks.len() + 1);
    }
  }

  #[tokio::test]
  async fn errors_are_classified_by_file_reader_boundary() {
    #[derive(Clone, Copy)]
    enum ExpectedError {
      NotFound,
      KindMismatch,
      InvalidRecipe,
      ChunkLengthMismatch,
    }

    let expected = b"alpha";
    type ErrorCase = (&'static str, fn(&mut MemorySource, Hash32, Hash32), ExpectedError);
    let cases: [ErrorCase; 6] = [
      (
        "missing recipe",
        |source, recipe_hash, _| {
          source.0.remove(&recipe_hash);
        },
        ExpectedError::NotFound,
      ),
      (
        "missing chunk",
        |source, _, chunk_hash| {
          source.0.remove(&chunk_hash);
        },
        ExpectedError::NotFound,
      ),
      (
        "recipe kind is chunk",
        |source, recipe_hash, _| {
          source.0.get_mut(&recipe_hash).unwrap().kind = ObjectKind::Chunk;
        },
        ExpectedError::KindMismatch,
      ),
      (
        "recipe bytes are invalid",
        |source, recipe_hash, _| {
          source.0.get_mut(&recipe_hash).unwrap().bytes = vec![0xff];
        },
        ExpectedError::InvalidRecipe,
      ),
      (
        "chunk kind is recipe",
        |source, _, chunk_hash| {
          source.0.get_mut(&chunk_hash).unwrap().kind = ObjectKind::Recipe;
        },
        ExpectedError::KindMismatch,
      ),
      (
        "chunk length mismatch",
        |source, _, chunk_hash| {
          source.0.get_mut(&chunk_hash).unwrap().bytes.push(0);
        },
        ExpectedError::ChunkLengthMismatch,
      ),
    ];
    let registry = TransformDecoderRegistry::default();
    for (label, mutate, expected_error) in cases {
      let (mut source, recipe_hash) = source_for(
        &[expected.as_slice()],
        &[0],
        expected.len() as u64,
        Hash32::sha3_256(expected),
        (TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE),
      );
      let chunk_hash = parse_recipe(&source.0[&recipe_hash].bytes).unwrap().chunks[0].0;
      mutate(&mut source, recipe_hash, chunk_hash);
      let reader = AsyncFileReader::new(&source, &registry, FileReadLimits::default());
      for result in [
        reader.read_file(recipe_hash).await.map(|_| ()),
        reader.resolve_closure(recipe_hash).await.map(|_| ()),
      ] {
        let error = result.unwrap_err();
        let matched = matches!(
          (&error, expected_error),
          (Error::ObjectNotFound, ExpectedError::NotFound)
            | (Error::ObjectKindMismatch { .. }, ExpectedError::KindMismatch)
            | (Error::InvalidRecipe(_), ExpectedError::InvalidRecipe)
            | (Error::RecipeChunkLengthMismatch { .. }, ExpectedError::ChunkLengthMismatch)
        );
        assert!(matched, "{label} returned unexpected error: {error}");
      }
    }
  }

  #[tokio::test]
  async fn limits_and_transform_or_original_mismatch_are_structured() {
    struct CountingDecoder(Arc<AtomicUsize>);
    impl crate::TransformDecoder for CountingDecoder {
      fn id(&self) -> u16 {
        88
      }
      fn version(&self) -> u16 {
        1
      }
      fn decode(&self, input: &mut dyn io::BufRead, output: &mut dyn Write) -> Result<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        io::copy(input, output)?;
        Ok(())
      }
    }

    let bytes = b"alpha";
    let original_hash = Hash32::sha3_256(bytes);
    let calls = Arc::new(AtomicUsize::new(0));
    let registry = TransformDecoderRegistry::new([Arc::new(CountingDecoder(calls.clone())) as Arc<dyn crate::TransformDecoder>]).unwrap();
    let exact_limits = FileReadLimits {
      max_chunk_count: 1,
      max_stored_stream_bytes: bytes.len() as u64,
      max_original_file_bytes: bytes.len() as u64,
    };
    let (source, recipe_hash) = source_for(&[bytes], &[0], bytes.len() as u64, original_hash, (88, 1));
    let reader = AsyncFileReader::new(&source, &registry, exact_limits);
    assert_eq!(reader.read_file(recipe_hash).await.unwrap(), bytes);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    let declared_size = 8 * 1024 * 1024 * 1024;
    let (source, recipe_hash) = source_for(&[], &[], declared_size, Hash32::sha3_256([]), (0, 0));
    let reader = AsyncFileReader::new(&source, &registry, FileReadLimits::default());
    assert!(matches!(
      reader.read_file(recipe_hash).await,
      Err(Error::FileReadLimitExceeded {
        limit: "original file bytes",
        actual,
        ..
      }) if actual == declared_size
    ));
    let reader = AsyncFileReader::new(
      &source,
      &registry,
      FileReadLimits {
        max_original_file_bytes: declared_size,
        ..FileReadLimits::default()
      },
    );
    assert!(matches!(
      reader.read_file(recipe_hash).await,
      Err(Error::OriginalFileMismatch {
        expected_size,
        actual_size: 0,
        ..
      }) if expected_size == declared_size
    ));

    let cases = [
      (
        FileReadLimits {
          max_chunk_count: 0,
          ..FileReadLimits::default()
        },
        "chunk count",
      ),
      (
        FileReadLimits {
          max_stored_stream_bytes: 4,
          ..FileReadLimits::default()
        },
        "stored stream bytes",
      ),
      (
        FileReadLimits {
          max_original_file_bytes: 4,
          ..FileReadLimits::default()
        },
        "original file bytes",
      ),
    ];
    for (limits, expected_limit) in cases {
      let before = calls.load(Ordering::Relaxed);
      let (source, recipe_hash) = source_for(&[bytes], &[0], bytes.len() as u64, original_hash, (88, 1));
      let reader = AsyncFileReader::new(&source, &registry, limits);
      assert!(matches!(
        reader.read_file(recipe_hash).await,
        Err(Error::FileReadLimitExceeded { limit, .. }) if limit == expected_limit
      ));
      assert_eq!(calls.load(Ordering::Relaxed), before);
    }

    let (mut source, recipe_hash) = source_for(&[bytes], &[0], bytes.len() as u64, original_hash, (0, 0));
    source.0.get_mut(&recipe_hash).unwrap().bytes[45..49].copy_from_slice(&u32::MAX.to_le_bytes());
    let reader = AsyncFileReader::new(
      &source,
      &registry,
      FileReadLimits {
        max_chunk_count: 0,
        ..FileReadLimits::default()
      },
    );
    assert!(matches!(
      reader.read_file(recipe_hash).await,
      Err(Error::FileReadLimitExceeded { limit: "chunk count", actual, .. }) if actual == u64::from(u32::MAX)
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    let (source, recipe_hash) = source_for(&[bytes], &[0], bytes.len() as u64, original_hash, (TRANSFORM_ID_NONE, 4));
    let reader = AsyncFileReader::new(&source, &registry, FileReadLimits::default());
    assert!(matches!(
      reader.read_file(recipe_hash).await,
      Err(Error::UnsupportedTransform {
        id: TRANSFORM_ID_NONE,
        version: 4
      })
    ));

    let (source, recipe_hash) = source_for(&[bytes], &[0], bytes.len() as u64, Hash32::sha3_256(b"other"), (0, 0));
    let none_registry = TransformDecoderRegistry::default();
    let reader = AsyncFileReader::new(&source, &none_registry, FileReadLimits::default());
    assert_eq!(reader.read_stored_stream(recipe_hash).await.unwrap(), bytes);
    assert!(matches!(
      reader.read_file(recipe_hash).await,
      Err(Error::OriginalFileMismatch { .. })
    ));
    let mut restored = Vec::new();
    assert!(matches!(
      reader.restore_file(recipe_hash, &mut restored).await,
      Err(Error::OriginalFileMismatch { .. })
    ));

    let (source, recipe_hash) = source_for(&[bytes], &[0], bytes.len() as u64 + 1, original_hash, (0, 0));
    let reader = AsyncFileReader::new(&source, &none_registry, FileReadLimits::default());
    assert!(matches!(
      reader.read_file(recipe_hash).await,
      Err(Error::OriginalFileMismatch { expected_size, actual_size, .. }) if expected_size == bytes.len() as u64 + 1 && actual_size == bytes.len() as u64
    ));
  }

  #[test]
  fn registry_accepts_decoder_trait_objects_without_writer_features() {
    struct Decoder;
    impl crate::TransformDecoder for Decoder {
      fn id(&self) -> u16 {
        91
      }
      fn version(&self) -> u16 {
        2
      }
      fn decode(&self, input: &mut dyn io::BufRead, output: &mut dyn Write) -> Result<()> {
        io::copy(input, output)?;
        Ok(())
      }
    }
    let registry = TransformDecoderRegistry::new([Arc::new(Decoder) as Arc<dyn crate::TransformDecoder>]).unwrap();
    assert_eq!(registry.get(91, 2).unwrap().version(), 2);
  }

  #[tokio::test]
  async fn sync_streaming_file_reader_handles_multi_chunk_errors_and_decode_for_size() {
    use std::sync::atomic::AtomicU64;

    struct SizeRecordingDecoder {
      seen_size: Arc<AtomicU64>,
      stop_after: Option<usize>,
    }
    impl crate::TransformDecoder for SizeRecordingDecoder {
      fn id(&self) -> u16 {
        92
      }
      fn version(&self) -> u16 {
        1
      }
      fn decode(&self, _input: &mut dyn io::BufRead, _output: &mut dyn Write) -> Result<()> {
        panic!("FileReader/AsyncFileReader must call decode_for_size");
      }
      fn decode_for_size(&self, input: &mut dyn io::BufRead, output: &mut dyn Write, original_file_size: u64) -> Result<()> {
        self.seen_size.store(original_file_size, Ordering::Relaxed);
        if let Some(limit) = self.stop_after {
          let mut buf = vec![0u8; limit];
          input.read_exact(&mut buf)?;
          output.write_all(&buf)?;
        } else {
          io::copy(input, output)?;
        }
        Ok(())
      }
    }

    let seen_size = Arc::new(AtomicU64::new(0));
    let registry = TransformDecoderRegistry::new([Arc::new(SizeRecordingDecoder {
      seen_size: seen_size.clone(),
      stop_after: None,
    }) as Arc<dyn crate::TransformDecoder>])
    .unwrap();

    for (chunks, order) in [
      (vec![], vec![]),
      (vec![b"alpha".as_slice()], vec![0]),
      (vec![b"alpha".as_slice(), b"beta".as_slice(), b"gamma".as_slice()], vec![0, 1, 2]),
      (vec![b"alpha".as_slice(), b"beta".as_slice()], vec![0, 1, 0]),
    ] {
      let expected = order.iter().flat_map(|index| chunks[*index]).copied().collect::<Vec<_>>();
      let (source, recipe_hash) = source_for(&chunks, &order, expected.len() as u64, Hash32::sha3_256(&expected), (92, 1));
      let sync_reader = FileReader::new(&source, &registry, FileReadLimits::default());
      assert_eq!(sync_reader.read_file(recipe_hash).unwrap(), expected);
      assert_eq!(seen_size.load(Ordering::Relaxed), expected.len() as u64);

      let mut restored = Vec::new();
      sync_reader.restore_file(recipe_hash, &mut restored).unwrap();
      assert_eq!(restored, expected);

      seen_size.store(u64::MAX, Ordering::Relaxed);
      let async_reader = AsyncFileReader::new(&source, &registry, FileReadLimits::default());
      assert_eq!(async_reader.read_file(recipe_hash).await.unwrap(), expected);
      assert_eq!(seen_size.load(Ordering::Relaxed), expected.len() as u64);
    }

    // Even when a decoder stops reading after chunk 0, sync FileReader still
    // validates trailing chunks and preserves structured errors
    // (ObjectNotFound, ObjectKindMismatch, RecipeChunkLengthMismatch).
    let early_registry = TransformDecoderRegistry::new([Arc::new(SizeRecordingDecoder {
      seen_size: seen_size.clone(),
      stop_after: Some(5),
    }) as Arc<dyn crate::TransformDecoder>])
    .unwrap();
    let chunks = [b"alpha".as_slice(), b"extra".as_slice()];
    let (base_source, recipe_hash) = source_for(&chunks, &[0, 1], 5, Hash32::sha3_256(b"alpha"), (92, 1));
    let trailing_hash = parse_recipe(&base_source.0[&recipe_hash].bytes).unwrap().chunks[1].0;

    let mut missing_trailing = MemorySource(base_source.0.clone());
    missing_trailing.0.remove(&trailing_hash);
    assert!(matches!(
      FileReader::new(&missing_trailing, &early_registry, FileReadLimits::default()).read_file(recipe_hash),
      Err(Error::ObjectNotFound)
    ));

    let mut wrong_kind = MemorySource(base_source.0.clone());
    wrong_kind.0.get_mut(&trailing_hash).unwrap().kind = ObjectKind::Recipe;
    assert!(matches!(
      FileReader::new(&wrong_kind, &early_registry, FileReadLimits::default()).read_file(recipe_hash),
      Err(Error::ObjectKindMismatch { .. })
    ));

    let mut wrong_len = MemorySource(base_source.0.clone());
    wrong_len.0.get_mut(&trailing_hash).unwrap().bytes.push(0);
    assert!(matches!(
      FileReader::new(&wrong_len, &early_registry, FileReadLimits::default()).read_file(recipe_hash),
      Err(Error::RecipeChunkLengthMismatch { .. })
    ));
  }

  #[tokio::test]
  async fn single_chunk_untransformed_fast_path_and_verified_hash_return() {
    let payload = b"single-chunk untransformed payload";
    let original_hash = Hash32::sha3_256(payload);
    let registry = TransformDecoderRegistry::default();

    let (source, recipe_hash) = source_for(
      &[payload.as_slice()],
      &[0],
      payload.len() as u64,
      original_hash,
      (TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE),
    );
    let sync_reader = FileReader::new(&source, &registry, FileReadLimits::default());
    let (bytes, hash) = sync_reader.read_file_verified(recipe_hash).unwrap();
    assert_eq!(bytes, payload);
    assert_eq!(hash, original_hash);
    let mut restored = Vec::new();
    assert_eq!(
      sync_reader.restore_file_verified(recipe_hash, &mut restored).unwrap(),
      original_hash
    );
    assert_eq!(restored, payload);

    let async_reader = AsyncFileReader::new(&source, &registry, FileReadLimits::default());
    let (async_bytes, async_hash) = async_reader.read_file_verified(recipe_hash).await.unwrap();
    assert_eq!(async_bytes, payload);
    assert_eq!(async_hash, original_hash);
    let mut async_restored = Vec::new();
    assert_eq!(
      async_reader.restore_file_verified(recipe_hash, &mut async_restored).await.unwrap(),
      original_hash
    );
    assert_eq!(async_restored, payload);

    // Wrong original hash in recipe must still fail on fast path.
    let (bad_hash_source, bad_hash_recipe) = source_for(
      &[payload.as_slice()],
      &[0],
      payload.len() as u64,
      Hash32::sha3_256(b"different"),
      (TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE),
    );
    assert!(matches!(
      FileReader::new(&bad_hash_source, &registry, FileReadLimits::default()).read_file_verified(bad_hash_recipe),
      Err(Error::OriginalFileMismatch { .. })
    ));
    assert!(matches!(
      AsyncFileReader::new(&bad_hash_source, &registry, FileReadLimits::default())
        .read_file_verified(bad_hash_recipe)
        .await,
      Err(Error::OriginalFileMismatch { .. })
    ));

    // Wrong original size in recipe must still fail on fast path.
    let (bad_size_source, bad_size_recipe) = source_for(
      &[payload.as_slice()],
      &[0],
      payload.len() as u64 + 1,
      original_hash,
      (TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE),
    );
    assert!(matches!(
      FileReader::new(&bad_size_source, &registry, FileReadLimits::default()).read_file_verified(bad_size_recipe),
      Err(Error::OriginalFileMismatch { .. })
    ));

    // Unsupported transform version must still fail on fast path.
    let (bad_ver_source, bad_ver_recipe) = source_for(
      &[payload.as_slice()],
      &[0],
      payload.len() as u64,
      original_hash,
      (TRANSFORM_ID_NONE, 9),
    );
    assert!(matches!(
      FileReader::new(&bad_ver_source, &registry, FileReadLimits::default()).read_file_verified(bad_ver_recipe),
      Err(Error::UnsupportedTransform {
        id: TRANSFORM_ID_NONE,
        version: 9
      })
    ));

    // A registered custom (TRANSFORM_ID_NONE, 9) decoder must NOT be bypassed by the fast path.
    struct CustomNoneV9Decoder(Arc<AtomicUsize>);
    impl crate::TransformDecoder for CustomNoneV9Decoder {
      fn id(&self) -> u16 {
        TRANSFORM_ID_NONE
      }
      fn version(&self) -> u16 {
        9
      }
      fn decode(&self, input: &mut dyn io::BufRead, output: &mut dyn Write) -> Result<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        io::copy(input, output)?;
        Ok(())
      }
    }
    let custom_calls = Arc::new(AtomicUsize::new(0));
    let custom_registry =
      TransformDecoderRegistry::new([Arc::new(CustomNoneV9Decoder(custom_calls.clone())) as Arc<dyn crate::TransformDecoder>]).unwrap();
    assert_eq!(
      FileReader::new(&bad_ver_source, &custom_registry, FileReadLimits::default())
        .read_file_verified(bad_ver_recipe)
        .unwrap(),
      (payload.to_vec(), original_hash)
    );
    assert_eq!(custom_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
      AsyncFileReader::new(&bad_ver_source, &custom_registry, FileReadLimits::default())
        .read_file_verified(bad_ver_recipe)
        .await
        .unwrap(),
      (payload.to_vec(), original_hash)
    );
    assert_eq!(custom_calls.load(Ordering::Relaxed), 2);

    // Source returning an object with object.hash != chunk_hash must fail with ObjectHashMismatch.
    struct SpoofedHashSource {
      recipe_hash: Hash32,
      recipe: VerifiedObject,
      spoofed_chunk: VerifiedObject,
    }
    impl crate::ObjectSource for SpoofedHashSource {
      fn read_object(&self, hash: &Hash32) -> Result<Option<VerifiedObject>> {
        if *hash == self.recipe_hash {
          Ok(Some(self.recipe.clone()))
        } else {
          Ok(Some(self.spoofed_chunk.clone()))
        }
      }
    }
    impl AsyncObjectSource for SpoofedHashSource {
      async fn read_object(&self, hash: &Hash32) -> Result<Option<VerifiedObject>> {
        crate::ObjectSource::read_object(self, hash)
      }
    }
    let spoofed = SpoofedHashSource {
      recipe_hash,
      recipe: source.0[&recipe_hash].clone(),
      spoofed_chunk: VerifiedObject {
        hash: Hash32::sha3_256(b"other-bytes"),
        kind: ObjectKind::Chunk,
        bytes: payload.to_vec(),
      },
    };
    assert!(matches!(
      FileReader::new(&spoofed, &registry, FileReadLimits::default()).read_file_verified(recipe_hash),
      Err(Error::ObjectHashMismatch { expected, actual })
        if expected == original_hash && actual == Hash32::sha3_256(b"other-bytes")
    ));
    assert!(matches!(
      AsyncFileReader::new(&spoofed, &registry, FileReadLimits::default())
        .read_file_verified(recipe_hash)
        .await,
      Err(Error::ObjectHashMismatch { expected, actual })
        if expected == original_hash && actual == Hash32::sha3_256(b"other-bytes")
    ));

    // Untrusted source spoofing bytes while claiming matching object.hash == chunk_hash must fail.
    let (abc_source, abc_recipe) = source_for(
      &[b"abc".as_slice()],
      &[0],
      3,
      Hash32::sha3_256(b"abc"),
      (TRANSFORM_ID_NONE, TRANSFORM_VERSION_NONE),
    );
    let abc_hash = Hash32::sha3_256(b"abc");
    let spoofed_bytes = SpoofedHashSource {
      recipe_hash: abc_recipe,
      recipe: abc_source.0[&abc_recipe].clone(),
      spoofed_chunk: VerifiedObject {
        hash: abc_hash,
        kind: ObjectKind::Chunk,
        bytes: b"abd".to_vec(),
      },
    };
    assert!(matches!(
      FileReader::new(&spoofed_bytes, &registry, FileReadLimits::default()).read_file_verified(abc_recipe),
      Err(Error::ObjectHashMismatch { expected, actual })
        if expected == abc_hash && actual == Hash32::sha3_256(b"abd")
    ));
    assert!(matches!(
      AsyncFileReader::new(&spoofed_bytes, &registry, FileReadLimits::default())
        .read_file_verified(abc_recipe)
        .await,
      Err(Error::ObjectHashMismatch { expected, actual })
        if expected == abc_hash && actual == Hash32::sha3_256(b"abd")
    ));
  }
}
