name = "moonbitstack/moontls"

version = "0.10.6"

readme = "README.md"

repository = "https://github.com/moonbitstack/moontls"

license = "Apache-2.0"

keywords = [
  "tls",
  "ssl",
  "tls13",
  "tls12",
  "tls11",
  "tls10",
  "dtls",
  "dtls13",
  "dtls12",
  "https",
  "x509",
  "alpn",
  "sni",
  "psk",
  "session-resumption",
  "ocsp",
  "post-quantum",
  "ml-kem",
  "x25519mlkem768",
  "hybrid-key-exchange",
  "srtp",
  "dtls-srtp",
  "hello-retry-request",
  "stateless-cookie",
  "record-size-limit",
  "certificate-compression",
  "brotli",
  "zstd",
  "external-psk",
  "post-handshake-auth",
  "brainpool",
  "rfc7027",
  "rfc8734",
  "rfc8446",
  "rfc5246",
  "rfc9147",
  "rfc6347",
  "encryption",
  "moonbit",
]

description = "TLS 1.3 and DTLS 1.3 for MoonBit."

import {
  "moonbitstack/mooncrypt@0.5.3",
  "moonbitstack/mooncred@0.8.2",
  "moonbitstack/moonbase@0.5.2",
  "moonbitstack/moonip@0.2.2",
  "moonbitstack/moonvar@0.3.2",
  "moonbitstack/moonzip@0.4.2",
}

source = "src"
