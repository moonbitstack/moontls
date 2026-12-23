///|
test "moontls formal laws" {
  assert_eq(@laws.clamp_record_limit(16), 64)
  assert_eq(@laws.clamp_record_limit(32768), 16384)
  assert_eq(@laws.clamp_record_limit(4096), 4096)
  assert_eq(@laws.remaining_fragment_bytes(64, 512), 448)
  assert_true(@laws.valid_tls_minor(3))
}
