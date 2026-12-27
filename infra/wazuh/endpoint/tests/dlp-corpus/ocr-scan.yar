rule B89_OCR_FIXTURE
{
  strings:
    $mark = "RABBITDLPOCRMARK" ascii
  condition:
    $mark
}
