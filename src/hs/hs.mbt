// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A client's handshake state (RFC 8446 Appendix A.1), after the ClientHello
/// has been sent.
///
/// Sending the ClientHello is the client's own action, not a received message,
/// so `START` is not a state here — a client that has not sent one has no
/// handshake to be in.
#derive(Eq, Debug)
pub(all) enum Client {
  WaitServerHello
  WaitEncryptedExtensions
  WaitCertOrRequest
  WaitCert
  WaitCertVerify
  WaitFinished
  Connected
}

///|
pub extend Client with Eq::{equal, not_equal}

///|
pub extend Client with Debug::{to_repr}

///|
/// The state a client is in having just sent its ClientHello.
pub fn Client::new() -> Client {
  WaitServerHello
}

///|
/// The next client state on receiving a message of `kind` (RFC 8446 A.1).
///
/// A message that does not belong in the current state raises
/// `UnexpectedMessage` (§6.2) — which is what the peer is owed, rather than
/// being ignored into an ambiguous state.
///
/// `resumed` is a handshake authenticated by a PSK rather than a certificate: Appendix A.1 marks
/// the Certificate and CertificateVerify of such a handshake as absent, so the server's Finished
/// is what follows EncryptedExtensions — or a CertificateRequest, which a resumed handshake may
/// still carry.
pub fn Client::recv(
  self : Client,
  kind : @msg.Kind,
  resumed~ : Bool = false,
) -> Client raise @alert.Alert {
  match (self, kind) {
    (WaitServerHello, ServerHello) => WaitEncryptedExtensions
    (WaitCertOrRequest | WaitCert, Finished) if resumed => Connected
    (WaitEncryptedExtensions, EncryptedExtensions) => WaitCertOrRequest
    // After EncryptedExtensions the server may ask for a client certificate,
    // or send its own straight away.
    (WaitCertOrRequest, CertificateRequest) => WaitCert
    (WaitCertOrRequest, Certificate) => WaitCertVerify
    (WaitCert, Certificate) => WaitCertVerify
    // RFC 8879 §4: a compressed Certificate stands where the Certificate would.
    (WaitCertOrRequest | WaitCert, CompressedCertificate) => WaitCertVerify
    (WaitCertVerify, CertificateVerify) => WaitFinished
    (WaitFinished, Finished) => Connected
    _ => raise @alert.fatal(UnexpectedMessage)
  }
}

///|
/// A server's handshake state (RFC 8446 Appendix A.2).
#derive(Eq, Debug)
pub(all) enum Server {
  Start
  RecvdClientHello
  WaitCert
  WaitCertVerify
  WaitFinished
  Connected
}

///|
pub extend Server with Eq::{equal, not_equal}

///|
pub extend Server with Debug::{to_repr}

///|
/// The state a server is in awaiting the ClientHello.
pub fn Server::new() -> Server {
  Start
}

///|
/// The next server state on receiving a message of `kind` (RFC 8446 A.2): the
/// ClientHello that opens the handshake, then the client's second flight.
pub fn Server::recv(
  self : Server,
  kind : @msg.Kind,
) -> Server raise @alert.Alert {
  match (self, kind) {
    (Start, ClientHello) => RecvdClientHello
    (WaitCert, Certificate) => WaitCertVerify
    (WaitCertVerify, CertificateVerify) => WaitFinished
    (WaitFinished, Finished) => Connected
    _ => raise @alert.fatal(UnexpectedMessage)
  }
}

///|
/// The server's own move after the ClientHello: it negotiates and sends its
/// whole flight, then waits for the client's Certificate when one was asked
/// for, or straight for the client's Finished.
///
/// Sending the flight in any other state is this endpoint's bug and not the
/// peer's, so it raises `InternalError` rather than an alert that blames the
/// other side.
pub fn Server::sent_flight(
  self : Server,
  client_cert~ : Bool = false,
) -> Server raise @alert.Alert {
  match self {
    RecvdClientHello => if client_cert { WaitCert } else { WaitFinished }
    _ => raise @alert.fatal(InternalError)
  }
}

// ----------------------------------------------------------------- negotiation

///|
/// A server-side handshake in progress.
///
/// It drives the state machine over a byte stream: [`Handshake::feed`] appends
/// received octets, splits off every complete message, adds each to the running
/// transcript and advances the state, buffering a trailing partial message for
/// the next feed. The server's own flight folds in through
/// [`Handshake::sent`], so the transcript stays in message order.
///
/// A pure core: no keys and no socket. Whoever has those wraps it.
pub struct Handshake {
  mut state : Server
  transcript : @keys.Transcript
  mut buffered : Bytes
  mut hello : Bytes
}

///|
/// A fresh handshake, awaiting the ClientHello.
pub fn Handshake::new(digest~ : @keys.Digest = @keys.digest) -> Handshake {
  {
    state: Start,
    transcript: @keys.Transcript::new(digest~),
    buffered: b"",
    hello: b"",
  }
}

///|
/// The state the handshake is in.
pub fn Handshake::state(self : Handshake) -> Server {
  self.state
}

///|
/// Whether the handshake has completed.
pub fn Handshake::is_connected(self : Handshake) -> Bool {
  self.state == Connected
}

///|
/// The transcript hash over every message seen so far, in order.
pub fn Handshake::transcript(self : Handshake) -> Bytes {
  self.transcript.hash()
}

///|
/// The raw ClientHello the handshake received, empty until one arrives.
///
/// A server needs it to pull the client's `key_share` and run the ECDHE the
/// handshake secrets come from.
pub fn Handshake::hello(self : Handshake) -> Bytes {
  self.hello
}

///|
/// Negotiate the ClientHello this handshake received.
///
/// Raises `DecodeError` before one has arrived at all, which is what an empty
/// message decodes to.
pub fn Handshake::negotiate(
  self : Handshake,
  groups~ : ArrayView[Int32] = groups[:],
  schemes~ : ArrayView[Int32] = schemes[:],
  psk_ke~ : Bool = false,
) -> Choice raise @alert.Alert {
  negotiate_message(self.hello[:], groups~, schemes~, psk_ke~)
}

///|
/// Feed received octets: process every complete handshake message now
/// available — add it to the transcript and advance the state — buffering any
/// trailing partial message. Answers the message types processed, in order.
pub fn Handshake::feed(
  self : Handshake,
  octets : BytesView,
) -> Array[@msg.Kind] raise @alert.Alert {
  let joined = Buffer()
  joined.write_bytesview(self.buffered)
  joined.write_bytesview(octets)
  let all = joined.to_bytes()
  let processed : Array[@msg.Kind] = []
  let mut at = 0
  for ;; {
    match @msg.unframe(all[at:]) {
      Some((kind, body)) => {
        let used = 4 + body.length()
        let message = all[at:at + used].to_owned()
        if kind == ClientHello {
          self.hello = message
        }
        self.transcript.add(message[:])
        self.state = self.state.recv(kind)
        processed.push(kind)
        at = at + used
      }
      None => break
    }
  }
  self.buffered = all[at:].to_owned()
  processed
}

///|
/// Fold a message the server sends — ServerHello, EncryptedExtensions,
/// Certificate and the rest — into the transcript, keeping message order.
pub fn Handshake::sent(self : Handshake, message : BytesView) -> Unit {
  self.transcript.add(message)
}

///|
/// Advance the state past the server's own flight, waiting for a client
/// certificate when one was asked for.
pub fn Handshake::sent_flight(
  self : Handshake,
  client_cert~ : Bool = false,
) -> Unit raise @alert.Alert {
  self.state = self.state.sent_flight(client_cert~)
}
