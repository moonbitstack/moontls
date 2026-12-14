///|
test "is_address uses moonip to detect IPv4 and IPv6 literals" {
  assert_true(is_address(""))
  assert_true(is_address("127.0.0.1"))
  assert_true(is_address("::1"))
  assert_true(is_address("[::1]"))
  assert_true(is_address("2001:db8::1"))
  assert_true(is_address("[fe80::1%eth0]"))
  assert_false(is_address("a.example"))
  assert_false(is_address("12345"))
  assert_false(is_address("999.999.999.999"))
  assert_false(is_address("[::1"))
}
