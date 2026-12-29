use std::{
  io::{self, BufReader, Write},
  sync::Arc,
};

use sha3::{Digest, Sha3_256};

use super::{
  FileHint, FileTransform, FileTransformConfig, TransformEncodeContext, TransformSelection, TransformSpec, spool::StoredStreamSpool,
};
use crate::{
  FastCdcSplitter,
  error::Result,
  hash::Hash32,
  pipeline::{
    ChunkCompressionPolicy, ChunkCompressor, DefaultChunkCompressor, Pipeline, PipelineConfig, PipelinePlan, clear_payloads,
    retained_payload_bytes,
  },
};

struct HashingSink {
  hasher: Sha3_256,
  bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateOutcome {
  Skipped,
  BufferUnavailable,
  EncodeFailed,
  DecodeFailed,
  VerificationFailed,
  EvaluationFailed,
  InsufficientGain,
  LargerCandidate,
  Selected,
}

#[derive(Debug, Clone)]
pub struct CandidateReport {
  pub transform_id: u16,
  pub estimated_bytes: Option<u64>,
  pub outcome: CandidateOutcome,
}

/// Sizes include chunk payloads and recipe bytes, not container indexes or
/// incremental storage costs after deduplication against existing objects.
#[derive(Debug, Default, Clone)]
pub struct SelectionReport {
  pub baseline_bytes: Option<u64>,
  pub candidates: Vec<CandidateReport>,
}

impl HashingSink {
  fn new() -> Self {
    Self {
      hasher: Sha3_256::new(),
      bytes: 0,
    }
  }

  fn finish(self) -> (Hash32, u64) {
    let digest = self.hasher.finalize();
    (Hash32::new(digest.into()), self.bytes)
  }
}

impl Write for HashingSink {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    self.hasher.update(buf);
    self.bytes += buf.len() as u64;
    Ok(buf.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

#[derive(Clone)]
pub struct TransformSelector {
  config: FileTransformConfig,
  temp_dir: Option<std::path::PathBuf>,
  candidates: Vec<TransformCandidate>,
}

impl TransformSelector {
  pub fn new(config: FileTransformConfig, temp_dir: Option<std::path::PathBuf>, candidates: Vec<TransformSpec>) -> Self {
    let candidates = candidates
      .into_iter()
      .filter(|spec| spec.selectable && (spec.enabled)(&config))
      .map(|spec| TransformCandidate {
        transform: (spec.build)(&config),
        use_quick_check: spec.use_quick_check,
      })
      .collect();

    Self {
      config,
      temp_dir,
      candidates,
    }
  }

  /// Returns whether an enabled candidate is eligible to attempt encoding.
  ///
  /// Callers should fill `hint.size` with the actual input length and supply a
  /// prefix when available (up to 68 bytes for precomp2). A positive result does
  /// not guarantee that a transform will save space.
  pub fn quick_check(&self, hint: &FileHint) -> bool {
    self.config.enabled
      && hint.size <= self.config.max_transform_bytes
      && self.candidates.iter().any(|candidate| candidate.matches_hint(hint))
  }

  pub fn select_bytes(&self, data: Vec<u8>, hint: &FileHint, original_hash: Hash32) -> Result<TransformSelection> {
    let pipeline = Pipeline::new(PipelineConfig {
      splitter: FastCdcSplitter::v1_defaults(),
      chunk_compression: ChunkCompressionPolicy::Auto,
      discard_payload: true,
    });
    self
      .select_internal(data, hint, original_hash, &pipeline, &DefaultChunkCompressor, None, false)
      .map(|(selection, _)| selection)
  }

  /// Evaluate with the execution pipeline's splitter, policy and compressor;
  /// only payload retention is disabled. A default evaluator could choose a
  /// different winner from a custom execution pipeline.
  pub fn select_with_pipeline(
    &self,
    data: Vec<u8>,
    hint: &FileHint,
    original_hash: Hash32,
    pipeline: &Pipeline,
    compressor: &dyn ChunkCompressor,
  ) -> Result<TransformSelection> {
    self.select_with_report(data, hint, original_hash, pipeline, compressor, &mut SelectionReport::default())
  }

  pub(crate) fn select_plan_with_pipeline(
    &self,
    data: Vec<u8>,
    hint: &FileHint,
    original_hash: Hash32,
    pipeline: &Pipeline,
    compressor: &dyn ChunkCompressor,
  ) -> Result<PipelinePlan> {
    let (selection, evaluated_plan) = self.select_internal(data, hint, original_hash, pipeline, compressor, None, true)?;
    if let Some(plan) = evaluated_plan
      && (pipeline.discards_payload() || plan.chunks.iter().all(|chunk| chunk.payload.is_some()))
    {
      return Ok(plan);
    }
    pipeline.run_with_selection(selection, hint.extension.as_deref(), compressor)
  }

  pub fn select_with_report(
    &self,
    data: Vec<u8>,
    hint: &FileHint,
    original_hash: Hash32,
    pipeline: &Pipeline,
    compressor: &dyn ChunkCompressor,
    report: &mut SelectionReport,
  ) -> Result<TransformSelection> {
    self
      .select_internal(data, hint, original_hash, pipeline, compressor, Some(report), false)
      .map(|(selection, _)| selection)
  }

  #[allow(clippy::too_many_arguments)]
  fn select_internal(
    &self,
    data: Vec<u8>,
    hint: &FileHint,
    original_hash: Hash32,
    pipeline: &Pipeline,
    compressor: &dyn ChunkCompressor,
    report: Option<&mut SelectionReport>,
    retain_plan: bool,
  ) -> Result<(TransformSelection, Option<PipelinePlan>)> {
    // Explicit reports and execution plans need the baseline even without a match.
    let selection_only = report.is_none() && !retain_plan;
    let mut ignored_report = SelectionReport::default();
    let report = report.unwrap_or(&mut ignored_report);
    *report = SelectionReport::default();
    let original_size = data.len() as u64;
    if !self.config.enabled {
      return Ok((TransformSelection::none(data, original_hash), None));
    }
    if original_size > self.config.max_transform_bytes {
      return Ok((TransformSelection::none(data, original_hash), None));
    }
    if self.candidates.is_empty() {
      return Ok((TransformSelection::none(data, original_hash), None));
    }
    let first_match = if selection_only {
      let Some(index) = self.candidates.iter().position(|candidate| candidate.matches_hint(hint)) else {
        return Ok((TransformSelection::none(data, original_hash), None));
      };
      Some(index)
    } else {
      None
    };
    let extension = hint.extension.as_deref();
    let discard_pipeline = pipeline.for_evaluation();
    let total_budget = if retain_plan && !pipeline.discards_payload() {
      Some(self.config.eval.max_buffer_bytes)
    } else {
      None
    };
    let eval_pipeline = if retain_plan && !pipeline.discards_payload() {
      pipeline
    } else {
      &discard_pipeline
    };
    let baseline_selection = TransformSelection::none(data, original_hash);
    let mut baseline_plan = eval_pipeline.run_with_selection_ref_bounded(&baseline_selection, extension, compressor, total_budget)?;
    let mut live_retained = retained_payload_bytes(&baseline_plan);
    report.baseline_bytes = Some(baseline_plan.estimated_bytes);
    let threshold = (baseline_plan.estimated_bytes as f64 * (1.0 - self.config.min_gain)).floor();
    let mut best: Option<(TransformSelection, PipelinePlan)> = None;
    let mut context = TransformEncodeContext::default();

    for (index, candidate) in self.candidates.iter().enumerate().skip(first_match.unwrap_or(0)) {
      let mut candidate_report = CandidateReport {
        transform_id: candidate.transform.id(),
        estimated_bytes: None,
        outcome: CandidateOutcome::Skipped,
      };
      if first_match != Some(index) && !candidate.matches_hint(hint) {
        report.candidates.push(candidate_report);
        continue;
      }
      let retain_budget = total_budget.map(|budget| budget.saturating_sub(live_retained));
      let attempt = TransformAttempt {
        candidate,
        data: &baseline_selection.stored_stream,
        original_hash,
        original_size,
        extension,
        pipeline: eval_pipeline,
        retain_budget,
        compressor,
      };
      if let Some(result) = self.try_transform(attempt, &mut context, &mut candidate_report)? {
        let est = result.1.estimated_bytes;
        candidate_report.estimated_bytes = Some(est);
        if (est as f64) <= threshold {
          candidate_report.outcome = CandidateOutcome::LargerCandidate;
          let is_better = best.as_ref().is_none_or(|(_, best_plan)| est < best_plan.estimated_bytes);
          if is_better {
            if let Some((_, old_best)) = best.take() {
              live_retained = live_retained.saturating_sub(retained_payload_bytes(&old_best));
            } else {
              live_retained = live_retained.saturating_sub(retained_payload_bytes(&baseline_plan));
              clear_payloads(&mut baseline_plan);
            }
            live_retained = live_retained.saturating_add(retained_payload_bytes(&result.1));
            best = Some(result);
          }
        } else {
          candidate_report.outcome = CandidateOutcome::InsufficientGain;
        }
      }
      report.candidates.push(candidate_report);
    }
    if let Some((selection, plan)) = best {
      if let Some(candidate) = report.candidates.iter_mut().find(|c| c.transform_id == selection.transform_id) {
        candidate.outcome = CandidateOutcome::Selected;
      }
      return Ok((selection, Some(plan)));
    }

    Ok((baseline_selection, Some(baseline_plan)))
  }

  fn try_transform(
    &self,
    attempt: TransformAttempt<'_>,
    context: &mut TransformEncodeContext,
    report: &mut CandidateReport,
  ) -> Result<Option<(TransformSelection, PipelinePlan)>> {
    let TransformAttempt {
      candidate,
      data,
      original_hash,
      original_size,
      extension,
      pipeline,
      retain_budget,
      compressor,
    } = attempt;

    report.outcome = CandidateOutcome::BufferUnavailable;
    let mut spool = if original_size <= self.config.max_in_memory_bytes {
      StoredStreamSpool::new_memory(self.config.eval.max_buffer_bytes)
    } else if self.config.spill_to_disk {
      match StoredStreamSpool::new_file(self.temp_dir.as_deref()) {
        Ok(spool) => spool,
        Err(_) => {
          return Ok(None);
        }
      }
    } else {
      return Ok(None);
    };

    let transform = candidate.transform.as_ref();
    report.outcome = CandidateOutcome::EncodeFailed;
    if transform.encode_with_context(data, &mut spool, context).is_err() {
      return Ok(None);
    }

    report.outcome = CandidateOutcome::BufferUnavailable;
    let mut verify_reader = match spool.reader() {
      Ok(reader) => reader,
      Err(_) => {
        return Ok(None);
      }
    };
    let mut verify_reader = BufReader::new(&mut verify_reader);
    let mut sink = HashingSink::new();
    report.outcome = CandidateOutcome::DecodeFailed;
    if transform.decode_for_size(&mut verify_reader, &mut sink, original_size).is_err() {
      return Ok(None);
    }

    let (decoded_hash, decoded_size) = sink.finish();
    report.outcome = CandidateOutcome::VerificationFailed;
    if decoded_hash != original_hash || decoded_size != original_size {
      return Ok(None);
    }

    report.outcome = CandidateOutcome::BufferUnavailable;
    let stored_stream = match spool.into_bytes() {
      Ok(bytes) => bytes,
      Err(_) => {
        return Ok(None);
      }
    };

    let selection = TransformSelection {
      transform_id: transform.id(),
      transform_version: transform.version(),
      original_size,
      original_hash,
      stored_stream,
    };
    report.outcome = CandidateOutcome::EvaluationFailed;
    let plan = match pipeline.run_with_selection_ref_bounded(&selection, extension, compressor, retain_budget) {
      Ok(plan) => plan,
      Err(_) => {
        return Ok(None);
      }
    };

    Ok(Some((selection, plan)))
  }
}

impl std::fmt::Debug for TransformSelector {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TransformSelector")
      .field("config", &self.config)
      .field("temp_dir", &self.temp_dir)
      .field("candidate_count", &self.candidates.len())
      .finish()
  }
}

#[derive(Clone)]
struct TransformCandidate {
  transform: Arc<dyn FileTransform>,
  use_quick_check: bool,
}

impl TransformCandidate {
  fn matches_hint(&self, hint: &FileHint) -> bool {
    !self.use_quick_check || self.transform.quick_check(hint)
  }
}

struct TransformAttempt<'a> {
  candidate: &'a TransformCandidate,
  data: &'a [u8],
  original_hash: Hash32,
  original_size: u64,
  extension: Option<&'a str>,
  pipeline: &'a Pipeline,
  retain_budget: Option<u64>,
  compressor: &'a dyn ChunkCompressor,
}

#[cfg(test)]
mod tests {
  use std::{
    io::BufRead,
    sync::atomic::{AtomicUsize, Ordering},
  };

  use super::*;
  use crate::{Codec, Error, TransformDecoder, file_transform::TransformStats};

  struct Candidate {
    id: u16,
    eligible: bool,
    checks: AtomicUsize,
  }

  impl TransformDecoder for Candidate {
    fn id(&self) -> u16 {
      self.id
    }

    fn version(&self) -> u16 {
      1
    }

    fn decode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
      io::copy(input, out)?;
      Ok(())
    }
  }

  impl FileTransform for Candidate {
    fn quick_check(&self, _: &FileHint) -> bool {
      self.checks.fetch_add(1, Ordering::Relaxed);
      self.eligible
    }

    fn encode(&self, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<TransformStats> {
      assert!(self.eligible);
      let bytes = io::copy(input, out)?;
      Ok(TransformStats {
        input_bytes: bytes,
        output_bytes: bytes,
      })
    }
  }

  struct Compressor {
    calls: AtomicUsize,
    fail: bool,
  }

  impl ChunkCompressor for Compressor {
    fn compress(&self, _: Hash32, data: &[u8], _: Option<&str>, _: ChunkCompressionPolicy) -> Result<(Codec, Vec<u8>)> {
      self.calls.fetch_add(1, Ordering::Relaxed);
      if self.fail {
        return Err(Error::Compress("baseline failed".into()));
      }
      Ok((Codec::Raw, data.to_vec()))
    }
  }

  #[test]
  fn selection_only_evaluates_baseline_at_first_match() {
    for (second_matches, fail, expected_calls) in [(false, true, 0), (true, false, 2), (true, true, 1)] {
      let first = Arc::new(Candidate {
        id: 1,
        eligible: false,
        checks: AtomicUsize::new(0),
      });
      let second = Arc::new(Candidate {
        id: 2,
        eligible: second_matches,
        checks: AtomicUsize::new(0),
      });
      let selector = TransformSelector {
        config: FileTransformConfig::default(),
        temp_dir: None,
        candidates: vec![
          TransformCandidate {
            transform: first.clone(),
            use_quick_check: true,
          },
          TransformCandidate {
            transform: second.clone(),
            use_quick_check: true,
          },
        ],
      };
      let data = vec![0; 128];
      let original_hash = Hash32::sha3_256(&data);
      let hint = FileHint {
        size: data.len() as u64,
        extension: Some("bin".into()),
        head: None,
      };
      let pipeline = Pipeline::new(Default::default());
      let compressor = Compressor {
        calls: AtomicUsize::new(0),
        fail,
      };

      let result = selector.select_internal(data.clone(), &hint, original_hash, &pipeline, &compressor, None, false);
      if second_matches && fail {
        assert!(matches!(result, Err(Error::Compress(message)) if message == "baseline failed"));
      } else {
        let (selection, plan) = result.unwrap();
        assert_eq!(selection.transform_id, crate::TRANSFORM_ID_NONE);
        assert_eq!(selection.stored_stream, data);
        assert_eq!(plan.is_some(), second_matches);
      }
      assert_eq!(compressor.calls.load(Ordering::Relaxed), expected_calls);
      assert_eq!(first.checks.load(Ordering::Relaxed), 1);
      assert_eq!(second.checks.load(Ordering::Relaxed), 1);

      if !second_matches {
        let mut report = SelectionReport::default();
        let result = selector.select_with_report(data.clone(), &hint, original_hash, &pipeline, &compressor, &mut report);
        assert!(matches!(result, Err(Error::Compress(message)) if message == "baseline failed"));
        assert_eq!(compressor.calls.load(Ordering::Relaxed), 1);

        let compressor = Compressor {
          calls: AtomicUsize::new(0),
          fail: false,
        };
        selector
          .select_with_report(data, &hint, original_hash, &pipeline, &compressor, &mut report)
          .unwrap();
        assert_eq!(compressor.calls.load(Ordering::Relaxed), 1);
        assert!(report.baseline_bytes.is_some());
        assert_eq!(report.candidates.len(), 2);
        assert!(
          report
            .candidates
            .iter()
            .all(|candidate| candidate.outcome == CandidateOutcome::Skipped)
        );
      }
    }
  }
}
