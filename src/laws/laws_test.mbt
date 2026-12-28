///|
test "moontls formal laws" {
  assert_eq(@laws.clamp_record_limit(16), 64)
  assert_eq(@laws.clamp_record_limit(32768), 16384)
  assert_eq(@laws.clamp_record_limit(4096), 4096)
  assert_eq(@laws.remaining_fragment_bytes(64, 512), 448)
  assert_true(@laws.valid_tls_minor(3))
  assert_eq(@laws.window_bit_index(0, 64), 0)
  assert_eq(@laws.window_bit_index(63, 64), 63)
  assert_eq(@laws.tls13_encrypted_size(16384, 0, 16), 16401)
  assert_true(@laws.ticket_age_in_window(500, 10_000, 100, 1000))
  assert_false(@laws.ticket_age_in_window(500, 10_000, 2000, 1000))
  assert_false(@laws.ticket_age_in_window(-1, 10_000, 0, 1000))
  assert_eq(@laws.advance_phase(2, 5), 5)
  assert_eq(@laws.advance_phase(5, 2), 5)
}
