// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Core TLS connection, configuration, and security profile types.
pub using @tls {
  type Client,
  type Server,
  type Conn,
  type Version,
  type Credential,
  type Sessions,
  type Tickets,
  type Verify,
  type Profile,
  type Settings,
  trait AntiReplay,
  type StrikeRegister,
  type BloomAntiReplay,
  trait KeyLog,
  type NoopKeyLog,
  type KeyLogFn,
  type DelegatedCredential,
  resolve_settings,
}

///|
/// Alert error algebra (RFC 8446 §6).
pub using @alert {type Alert, type Level, type Kind}

///|
/// Record-layer cipher suites and limits.
pub using @record {type Suite}

///|
/// Encrypted Client Hello configuration (RFC 9849).
pub using @ech {type EchConfig, type EchPayload}

///|
/// Modern TLS preset: TLS 1.3 + TLS 1.2 with AEAD and hybrid post-quantum groups.
pub let modern : Settings = Profile::Modern.settings()

///|
/// Compatible TLS preset: adds TLS 1.2 legacy compatibility groups and suites.
pub let compatible : Settings = Profile::Compatible.settings()

///|
/// Post-quantum strict TLS preset: TLS 1.3 only with hybrid/ML-KEM groups.
pub let pq_strict : Settings = Profile::PqStrict.settings()
