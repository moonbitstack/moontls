// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Application-Layer Protocol Settings (ALPS, draft-vvv-tls-alps-01).
// Allows negotiating h2/h3 settings inside the initial TLS 1.3 handshake.

///|
/// Encode a ClientHello `application_settings` extension payload listing the
/// ALPN protocol names for which ALPS is offered.
pub fn encode_alps_offer(protocols : ArrayView[String]) -> Bytes {
  @ext.protocols(protocols)
}

///|
/// Decode a ClientHello `application_settings` offer, or `None` if malformed.
pub fn decode_alps_offer(view : BytesView) -> Array[String]? {
  @ext.read_protocols(view)
}

///|
/// Encode an `application_settings` payload carrying opaque protocol settings
/// (e.g. HTTP/2 SETTINGS frame bytes).
pub fn encode_alps_settings(settings : BytesView) -> Bytes {
  settings.to_owned()
}

///|
/// Decode opaque ALPS settings bytes received in EncryptedExtensions or a
/// client's encrypted settings message.
pub fn decode_alps_settings(view : BytesView) -> Bytes {
  view.to_owned()
}

///|
/// Negotiate whether ALPS applies for the selected ALPN protocol.
pub fn alps_applies(
  selected_alpn : String?,
  offered_alps : ArrayView[String],
) -> Bool {
  match selected_alpn {
    Some(proto) => offered_alps.contains(proto)
    None => false
  }
}
