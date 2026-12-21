//! Optional OCR gate. No engine is linked. See ADR 0019.

use std::path::Path;

use crate::Failure;

pub fn recognize(path: &Path, enabled: bool) -> Result<(), Failure> {
    if !enabled {
        return Err(Failure("ocr_disabled"));
    }
    if !path.is_file() {
        return Err(Failure("unreadable_document"));
    }
    Err(Failure("ocr_unavailable"))
}
