use std::{
  io::{BufRead, Write},
  sync::Arc,
};

use super::*;
use crate::hash::Hash32;

#[derive(Debug, Clone)]
struct DummyTransform;

impl crate::TransformDecoder for DummyTransform {
  fn id(&self) -> u16 {
    0xFFFF
  }

  fn version(&self) -> u16 {
    1
  }

  fn decode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> crate::Result<()> {
    std::io::copy(input, out)?;
    Ok(())
  }
}

impl FileTransform for DummyTransform {
  fn quick_check(&self, _hint: &FileHint) -> bool {
    true
  }

  fn encode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> crate::Result<TransformStats> {
    let bytes = std::io::copy(input, out)?;
    Ok(TransformStats {
      input_bytes: bytes,
      output_bytes: bytes,
    })
  }
}

fn dummy_spec() -> TransformSpec {
  fn enabled(_config: &FileTransformConfig) -> bool {
    true
  }

  fn build(_config: &FileTransformConfig) -> Arc<dyn FileTransform> {
    Arc::new(DummyTransform)
  }

  TransformSpec {
    id: 0xFFFF,
    name: "dummy",
    selectable: true,
    use_quick_check: false,
    enabled,
    build,
  }
}

#[test]
fn spool_overflow_falls_back() {
  let mut spool = StoredStreamSpool::new_memory(4);
  assert!(spool.write_all(&[1, 2, 3]).is_ok());
  assert!(spool.write_all(&[4, 5]).is_err());
}

#[test]
fn precomp2_config_default_matches_expected() {
  let config = FileTransformPrecomp2Config::default();
  assert!(config.enabled);
  assert_eq!(config.max_depth, 4);
  assert_eq!(config.max_expand_ratio, 16.0);
  assert_eq!(config.max_total_output, 1 << 32);
  assert!(!config.recover);
}

#[test]
fn selector_skips_too_large() {
  let config = FileTransformConfig {
    min_size: 0,
    max_transform_bytes: 4,
    allow_ext: vec!["bin".into()],
    ..Default::default()
  };
  let selector = TransformSelector::new(config, None, vec![dummy_spec()]);
  let data = vec![0u8; 8];
  let hint = FileHint {
    size: data.len() as u64,
    extension: Some("bin".into()),
    head: Some(data[..4].to_vec()),
  };
  let selection = selector.select_bytes(data.clone(), &hint, Hash32::sha3_256(&data)).unwrap();
  assert_eq!(selection.transform_id, TRANSFORM_ID_NONE);
}

#[test]
fn selector_respects_no_spill() {
  let config = FileTransformConfig {
    min_size: 0,
    allow_ext: vec!["bin".into()],
    max_in_memory_bytes: 4,
    spill_to_disk: false,
    ..Default::default()
  };
  let selector = TransformSelector::new(config, None, vec![dummy_spec()]);
  let data = vec![1u8; 8];
  let hint = FileHint {
    size: data.len() as u64,
    extension: Some("bin".into()),
    head: Some(data[..4].to_vec()),
  };
  let selection = selector.select_bytes(data.clone(), &hint, Hash32::sha3_256(&data)).unwrap();
  assert_eq!(selection.transform_id, TRANSFORM_ID_NONE);
}

#[test]
fn selector_falls_back_when_temp_dir_invalid() {
  let config = FileTransformConfig {
    min_size: 0,
    allow_ext: vec!["bin".into()],
    max_in_memory_bytes: 1,
    spill_to_disk: true,
    ..Default::default()
  };
  let bad_dir = tempfile::NamedTempFile::new().unwrap();
  let selector = TransformSelector::new(config, Some(bad_dir.path().to_path_buf()), vec![dummy_spec()]);
  let data = vec![2u8; 8];
  let hint = FileHint {
    size: data.len() as u64,
    extension: Some("bin".into()),
    head: Some(data[..4].to_vec()),
  };
  let selection = selector.select_bytes(data.clone(), &hint, Hash32::sha3_256(&data)).unwrap();
  assert_eq!(selection.transform_id, TRANSFORM_ID_NONE);
}

#[test]
fn selector_uses_callers_compressor_and_reports_decisions() {
  use crate::pipeline::{ChunkCompressionPolicy, ChunkCompressor, Pipeline, PipelineConfig};
  struct Compressor;
  impl ChunkCompressor for Compressor {
    fn compress(
      &self,
      _: Hash32,
      data: &[u8],
      extension: Option<&str>,
      policy: ChunkCompressionPolicy,
    ) -> crate::Result<(crate::Codec, Vec<u8>)> {
      assert!(matches!(policy, ChunkCompressionPolicy::ForceCodec(crate::Codec::Zstd)));
      if extension.is_some() {
        Ok((crate::Codec::Raw, data.to_vec()))
      } else {
        Ok((crate::Codec::Zstd, crate::codec::compress(crate::Codec::Zstd, data)?))
      }
    }
  }
  let config = FileTransformConfig {
    min_size: 0,
    ..Default::default()
  };
  let selector = TransformSelector::new(config, None, vec![dummy_spec()]);
  let pipeline = Pipeline::new(PipelineConfig {
    splitter: crate::FastCdcSplitter::new(512, 1024, 2048).unwrap(),
    chunk_compression: ChunkCompressionPolicy::ForceCodec(crate::Codec::Zstd),
    ..Default::default()
  });
  let data = b"%PDF repeated text\n".repeat(500);
  let hash = Hash32::sha3_256(&data);
  let hint = FileHint {
    size: data.len() as u64,
    extension: Some("pdf".into()),
    head: None,
  };
  let mut report = SelectionReport::default();
  let selection = selector
    .select_with_report(data.clone(), &hint, hash, &pipeline, &Compressor, &mut report)
    .unwrap();
  assert_eq!(selection.transform_id, 0xffff);
  let plan = pipeline.run_with_selection(selection, Some("pdf"), &Compressor).unwrap();
  assert_eq!(report.candidates[0].outcome, CandidateOutcome::Selected);
  assert_eq!(report.candidates[0].estimated_bytes, Some(plan.estimated_bytes));
  assert!(plan.chunks.len() > 1);
  assert!(plan.chunks.iter().all(|chunk| chunk.raw_len <= 2048));
  assert!(report.baseline_bytes.unwrap() > plan.estimated_bytes);
  assert_eq!(
    pipeline
      .run_with_compressor(data, &hint, hash, Some(&selector), &Compressor)
      .unwrap()
      .transform_id,
    0xffff
  );
}

#[test]
fn selector_reports_no_gain_and_encode_failure() {
  use crate::pipeline::{DefaultChunkCompressor, Pipeline};
  let data = vec![1; 4096];
  let hint = FileHint {
    size: data.len() as u64,
    extension: Some("pdf".into()),
    head: None,
  };
  for (buffer, expected) in [(1, CandidateOutcome::EncodeFailed), (8192, CandidateOutcome::InsufficientGain)] {
    let config = FileTransformConfig {
      min_size: 0,
      eval: FileTransformEvalConfig {
        max_buffer_bytes: buffer,
        ..Default::default()
      },
      ..Default::default()
    };
    let selector = TransformSelector::new(config, None, vec![dummy_spec()]);
    let mut report = SelectionReport::default();
    let selection = selector
      .select_with_report(
        data.clone(),
        &hint,
        Hash32::sha3_256(&data),
        &Pipeline::new(Default::default()),
        &DefaultChunkCompressor,
        &mut report,
      )
      .unwrap();
    assert_eq!(selection.transform_id, TRANSFORM_ID_NONE);
    assert_eq!(report.candidates[0].outcome, expected);
  }
}

#[test]
fn preparation_is_shared_only_inside_its_context() {
  let mut calls = 0;
  for _ in 0..2 {
    let mut context = TransformEncodeContext::default();
    for _ in 0..3 {
      assert_eq!(
        context
          .get_or_prepare("test:settings".into(), || {
            calls += 1;
            Ok(vec![7])
          })
          .unwrap(),
        &[7]
      );
    }
  }
  assert_eq!(calls, 2);
}

#[test]
fn pipeline_reuses_winner_plan_without_recompressing_when_within_budget() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use crate::pipeline::{ChunkCompressionPolicy, ChunkCompressor, DefaultChunkCompressor, Pipeline};

  struct CountingCompressor(AtomicUsize);
  impl ChunkCompressor for CountingCompressor {
    fn compress(
      &self,
      hash: Hash32,
      data: &[u8],
      extension: Option<&str>,
      policy: ChunkCompressionPolicy,
    ) -> crate::Result<(crate::codec::Codec, Vec<u8>)> {
      self.0.fetch_add(1, Ordering::Relaxed);
      DefaultChunkCompressor.compress(hash, data, extension, policy)
    }
  }

  let data = vec![b'a'; 128];
  let hash = Hash32::sha3_256(&data);
  let hint = FileHint {
    size: data.len() as u64,
    extension: Some("bin".into()),
    head: Some(data[..8].to_vec()),
  };
  let pipeline = Pipeline::new(Default::default());

  // Baseline wins: 1 baseline eval + 1 candidate eval = 2 compress calls total (no 3rd replay).
  let config_in_budget = FileTransformConfig {
    min_size: 0,
    min_gain: 0.5,
    allow_ext: vec!["bin".into()],
    eval: FileTransformEvalConfig {
      max_buffer_bytes: 1024 * 1024,
      ..Default::default()
    },
    ..Default::default()
  };
  let selector = TransformSelector::new(config_in_budget, None, vec![dummy_spec()]);
  let counter = CountingCompressor(AtomicUsize::new(0));
  let plan = pipeline
    .run_with_compressor(data.clone(), &hint, hash, Some(&selector), &counter)
    .unwrap();
  assert_eq!(plan.transform_id, TRANSFORM_ID_NONE);
  assert_eq!(counter.0.load(Ordering::Relaxed), 2);
  assert!(plan.chunks.iter().all(|c| c.payload.is_some()));

  // Candidate wins within budget: 1 baseline eval + 1 candidate eval = 2 calls total (no 3rd replay).
  #[derive(Debug, Clone)]
  struct ShrinkingTransform(Vec<u8>);
  impl crate::TransformDecoder for ShrinkingTransform {
    fn id(&self) -> u16 {
      0xFFFE
    }
    fn version(&self) -> u16 {
      1
    }
    fn decode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> crate::Result<()> {
      let mut marker = [0u8; 1];
      input.read_exact(&mut marker)?;
      out.write_all(&self.0)?;
      Ok(())
    }
  }
  impl FileTransform for ShrinkingTransform {
    fn quick_check(&self, _hint: &FileHint) -> bool {
      true
    }
    fn encode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> crate::Result<TransformStats> {
      let mut buf = Vec::new();
      input.read_to_end(&mut buf)?;
      out.write_all(&[1])?;
      Ok(TransformStats {
        input_bytes: buf.len() as u64,
        output_bytes: 1,
      })
    }
  }
  let noisy_data = (0u8..=255).cycle().take(512).collect::<Vec<_>>();
  let noisy_hash = Hash32::sha3_256(&noisy_data);
  let noisy_hint = FileHint {
    size: noisy_data.len() as u64,
    extension: Some("bin".into()),
    head: Some(noisy_data[..8].to_vec()),
  };
  let shrink_spec = TransformSpec {
    id: 0xFFFE,
    name: "shrink",
    selectable: true,
    use_quick_check: false,
    enabled: |_| true,
    build: |_| Arc::new(ShrinkingTransform((0u8..=255).cycle().take(512).collect())),
  };
  let config_win = FileTransformConfig {
    min_size: 0,
    min_gain: 0.1,
    allow_ext: vec!["bin".into()],
    eval: FileTransformEvalConfig {
      max_buffer_bytes: 1024 * 1024,
      ..Default::default()
    },
    ..Default::default()
  };
  let win_selector = TransformSelector::new(config_win, None, vec![shrink_spec]);
  let win_counter = CountingCompressor(AtomicUsize::new(0));
  let win_plan = pipeline
    .run_with_compressor(noisy_data.clone(), &noisy_hint, noisy_hash, Some(&win_selector), &win_counter)
    .unwrap();
  assert_eq!(win_plan.transform_id, 0xFFFE);
  assert_eq!(win_counter.0.load(Ordering::Relaxed), 2);
  let expected_payload = win_plan.chunks[0].payload.clone().unwrap();
  let fresh = pipeline
    .run_with_selection(
      TransformSelection {
        transform_id: 0xFFFE,
        transform_version: 1,
        original_size: noisy_data.len() as u64,
        original_hash: noisy_hash,
        stored_stream: vec![1],
      },
      Some("bin"),
      &DefaultChunkCompressor,
    )
    .unwrap();
  assert_eq!(expected_payload, fresh.chunks[0].payload.clone().unwrap());

  // Over payload retention budget: safely falls back to replaying the winner once.
  let config_tiny_budget = FileTransformConfig {
    min_size: 0,
    min_gain: 0.5,
    allow_ext: vec!["bin".into()],
    eval: FileTransformEvalConfig {
      max_buffer_bytes: 1,
      ..Default::default()
    },
    ..Default::default()
  };
  let tiny_selector = TransformSelector::new(config_tiny_budget, None, vec![dummy_spec()]);
  let tiny_counter = CountingCompressor(AtomicUsize::new(0));
  let tiny_plan = pipeline
    .run_with_compressor(data, &hint, hash, Some(&tiny_selector), &tiny_counter)
    .unwrap();
  assert_eq!(tiny_plan.transform_id, TRANSFORM_ID_NONE);
  // 1 baseline eval (dropped over 1-byte budget) + 0 candidate (spool fails at 1 byte) + 1 replay.
  assert_eq!(tiny_counter.0.load(Ordering::Relaxed), 2);
  assert!(tiny_plan.chunks.iter().all(|c| c.payload.is_some()));

  // Two valid competing candidates under an aggregate budget:
  // baseline = 1024 B (exceeds 700 B budget, dropped),
  // candidate 1 = 450 B (fits in remaining 700 B, becomes best; live = 450 B),
  // candidate 2 = 350 B (remaining budget = 250 B < 350 B, so payload dropped during eval;
  //   still beats candidate 1 on estimated_bytes and is replayed once with exact bytes).
  struct FixedOutputTransform {
    id: u16,
    encoded: Vec<u8>,
    original: Vec<u8>,
  }
  impl crate::TransformDecoder for FixedOutputTransform {
    fn id(&self) -> u16 {
      self.id
    }
    fn version(&self) -> u16 {
      1
    }
    fn decode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> crate::Result<()> {
      let mut buf = Vec::new();
      input.read_to_end(&mut buf)?;
      assert_eq!(buf, self.encoded);
      out.write_all(&self.original)?;
      Ok(())
    }
  }
  impl FileTransform for FixedOutputTransform {
    fn quick_check(&self, _hint: &FileHint) -> bool {
      true
    }
    fn encode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> crate::Result<TransformStats> {
      let mut buf = Vec::new();
      input.read_to_end(&mut buf)?;
      out.write_all(&self.encoded)?;
      Ok(TransformStats {
        input_bytes: buf.len() as u64,
        output_bytes: self.encoded.len() as u64,
      })
    }
  }
  let raw_pipeline = Pipeline::new(crate::pipeline::PipelineConfig {
    chunk_compression: ChunkCompressionPolicy::Raw,
    ..Default::default()
  });
  let big_input = (0u8..=255).cycle().take(1024).collect::<Vec<_>>();
  let big_hash = Hash32::sha3_256(&big_input);
  let big_hint = FileHint {
    size: big_input.len() as u64,
    extension: Some("bin".into()),
    head: Some(big_input[..8].to_vec()),
  };
  let cand2_bytes = vec![0x22; 350];
  let cand1_spec = TransformSpec {
    id: 0xFFF1,
    name: "cand1",
    selectable: true,
    use_quick_check: false,
    enabled: |_| true,
    build: |_| {
      Arc::new(FixedOutputTransform {
        id: 0xFFF1,
        encoded: vec![0x11; 450],
        original: (0u8..=255).cycle().take(1024).collect(),
      })
    },
  };
  let cand2_spec = TransformSpec {
    id: 0xFFF2,
    name: "cand2",
    selectable: true,
    use_quick_check: false,
    enabled: |_| true,
    build: |_| {
      Arc::new(FixedOutputTransform {
        id: 0xFFF2,
        encoded: vec![0x22; 350],
        original: (0u8..=255).cycle().take(1024).collect(),
      })
    },
  };
  let competing_cfg = FileTransformConfig {
    min_size: 0,
    min_gain: 0.1,
    allow_ext: vec!["bin".into()],
    eval: FileTransformEvalConfig {
      max_buffer_bytes: 700,
      ..Default::default()
    },
    ..Default::default()
  };
  let competing_selector = TransformSelector::new(competing_cfg, None, vec![cand1_spec, cand2_spec]);
  let competing_counter = CountingCompressor(AtomicUsize::new(0));
  let competing_plan = raw_pipeline
    .run_with_compressor(
      big_input.clone(),
      &big_hint,
      big_hash,
      Some(&competing_selector),
      &competing_counter,
    )
    .unwrap();
  assert_eq!(competing_plan.transform_id, 0xFFF2);
  // 1 baseline + 1 cand1 (450 B kept) + 1 cand2 (350 B > 250 B remaining, dropped) + 1 replay of cand2 = 4.
  assert_eq!(competing_counter.0.load(Ordering::Relaxed), 4);
  assert_eq!(competing_plan.chunks[0].payload.as_deref(), Some(cand2_bytes.as_slice()));

  // When candidate 2 fits in the remaining budget, no replay occurs (3 calls total).
  let roomy_cfg = FileTransformConfig {
    min_size: 0,
    min_gain: 0.1,
    allow_ext: vec!["bin".into()],
    eval: FileTransformEvalConfig {
      max_buffer_bytes: 800,
      ..Default::default()
    },
    ..Default::default()
  };
  let cand1_roomy = TransformSpec {
    id: 0xFFF1,
    name: "cand1",
    selectable: true,
    use_quick_check: false,
    enabled: |_| true,
    build: |_| {
      Arc::new(FixedOutputTransform {
        id: 0xFFF1,
        encoded: vec![0x11; 450],
        original: (0u8..=255).cycle().take(1024).collect(),
      })
    },
  };
  let cand2_roomy = TransformSpec {
    id: 0xFFF2,
    name: "cand2",
    selectable: true,
    use_quick_check: false,
    enabled: |_| true,
    build: |_| {
      Arc::new(FixedOutputTransform {
        id: 0xFFF2,
        encoded: vec![0x22; 350],
        original: (0u8..=255).cycle().take(1024).collect(),
      })
    },
  };
  let roomy_selector = TransformSelector::new(roomy_cfg, None, vec![cand1_roomy, cand2_roomy]);
  let roomy_counter = CountingCompressor(AtomicUsize::new(0));
  let roomy_plan = raw_pipeline
    .run_with_compressor(big_input, &big_hint, big_hash, Some(&roomy_selector), &roomy_counter)
    .unwrap();
  assert_eq!(roomy_plan.transform_id, 0xFFF2);
  // 1 baseline + 1 cand1 (450 B kept) + 1 cand2 (350 B <= 350 B remaining, kept!) = 3 calls, 0 replay.
  assert_eq!(roomy_counter.0.load(Ordering::Relaxed), 3);
  assert_eq!(roomy_plan.chunks[0].payload.as_deref(), Some(cand2_bytes.as_slice()));
}
