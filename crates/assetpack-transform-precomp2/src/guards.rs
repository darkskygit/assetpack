use assetpack_core::error::{Error, Result};

pub(crate) fn precomp2_guard<T>(context: &'static str, result: precomp2::Result<T>) -> Result<T> {
  result.map_err(|err| Error::Other(format!("precomp2 {context} failed: {err}")))
}
