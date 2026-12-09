# Project specification

## Objective

Provide a very small, standard-library-only Go CLI that teaches non-cryptographers
how ML-KEM establishes a shared key and how that key can then protect a message
with familiar symmetric cryptography.

## Scope

### In scope

- A single ML-KEM-768 round trip in one Go command.
- A clear explanation of Bob's public/secret key pair, Alice's encapsulation, and
  Bob's decapsulation.
- An AES-256-GCM encryption/decryption step using the resulting 32-byte shared key.
- A README written in simple, concrete language.
- An optional value transcript showing the public, local, and transmitted bytes.
- Focused automated tests with no third-party dependencies.

### Out of scope

- A production network protocol.
- Authentication, certificate validation, replay protection, or key storage.
- Additional parameter sets and configurable cryptographic algorithms.

## Context and constraints

- The implementation uses only the Go standard library.
- Go 1.24 or newer is required for `crypto/mlkem`.
- ML-KEM is used for key establishment; AES-GCM protects the example message.
- Random keys and nonces are generated for every run and are not persisted.
- The program must not imply that ML-KEM authenticates Alice or Bob by itself.

## Acceptance criteria

- [x] `go run .` completes a full ML-KEM-768 and AES-GCM round trip.
- [x] The default CLI output names the important steps without printing secret
      key material.
- [x] `-message` allows a reader to try their own text.
- [x] The README explains the demo in baby-simple language and identifies
      production limitations.
- [x] `go test ./...`, `go vet ./...`, and the documented run command succeed.
- [x] `-show-values` displays labeled hexadecimal values without making them
      part of the default output.

## Work breakdown structure

### TASK-001: Deliver the educational ML-KEM CLI

- **Status:** complete
- **Depends on:** none
- **Purpose:** Make the ML-KEM key-establishment idea concrete with runnable,
  inspectable Go code and plain-language documentation.
- **Deliverables:** `main.go`, `main_test.go`, `go.mod`, `README.md`
- **Acceptance criteria:**
  - [x] The demo generates ML-KEM-768 keys, encapsulates, and decapsulates.
  - [x] Both sides derive the same 32-byte key and AES-GCM decrypts the message.
  - [x] CLI text and README explain the roles and the security boundary.
  - [x] No non-standard-library imports are used.
  - [x] Tests and static checks pass.
- **Verification:** `go test ./...`, `go vet ./...`, and
  `go run . -message "hello from Alice"`
- **Evidence:** `go test ./...` passed; `go vet ./...` passed;
  `go run . -message "hello from Alice"` completed and printed matching
  32-byte key derivation plus the decrypted message. `go list -m all` reported
  only `github.com/alan-kelly-maersk/mlkem`.
- **Notes:** ML-KEM-768 is the recommended default shown by the standard-library
  package documentation. The protocol is intentionally in one process so the
  cryptographic sequence is easy to follow.

### TASK-002: Show the values exchanged by Alice and Bob

- **Status:** complete
- **Depends on:** TASK-001
- **Purpose:** Let learners inspect concrete random values while keeping the
  normal transcript short and clearly distinguishing transmitted material from
  values that remain local.
- **Deliverables:** updates to `main.go`, `main_test.go`, `README.md`
- **Acceptance criteria:**
  - [x] `-show-values` prints Bob's secret/public keys, both shared keys, the
        ML-KEM capsule, AES-GCM nonce, and encrypted bytes as hexadecimal.
  - [x] Every value is labeled with its byte length and direction or local-only
        status.
  - [x] Values remain hidden unless `-show-values` is explicitly provided.
  - [x] README explains that random values are for learning only and which
        values must never be transmitted.
  - [x] Tests and static checks pass.
- **Verification:** `go test ./...`, `go vet ./...`, and
  `go run . -show-values -message "hello from Alice"`
- **Evidence:** `go test ./...` passed after the initial red test for the
  missing flag; `go vet ./...` passed. A live
  `go run . -show-values -message "hello from Alice"` showed full wrapped
  hexadecimal values for the 64-byte secret seed, 1,184-byte public key, equal
  32-byte shared keys, 1,088-byte capsule, 12-byte nonce, and 32-byte
  encrypted message plus authentication tag.
- **Notes:** The opt-in appendix preserves the concise default transcript while
  exposing full, wrapped hexadecimal values for inspection.

## Decisions

- 2026-12-09: Use ML-KEM-768 because it is the standard library's recommended
  default parameter set for most applications.
- 2026-12-09: Keep Alice and Bob in one process and print a conceptual transcript;
  this removes networking concerns that would obscure the lesson.
- 2026-12-09: Use AES-GCM after ML-KEM because ML-KEM establishes a key but does
  not itself encrypt the sample message.
- 2026-12-09: Keep byte printing behind `-show-values` so the default lesson
  remains short while demonstrations can inspect full local and transmitted
  values. The appendix uses wrapped hexadecimal and explicit security labels.

## Risks and open questions

- A reader may mistake a KEM ciphertext for the encrypted application message.
  The output and README distinguish the two.
- A reader may copy the demo as production code. The README prominently limits
  its intended use and calls out missing authentication and protocol concerns.
- `-show-values` intentionally prints secret-key material and shared keys. It
  is opt-in, classroom-only, and documented as unsafe for real secrets or logs.

## Progress

- **Current task:** TASK-002 (complete)
- **Next task:** None
- **Last updated:** 2026-12-09
