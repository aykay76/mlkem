# ML-KEM: a tiny Go demo

This program shows one very small idea:

> ML-KEM helps Alice and Bob create the **same secret key** without sending that
> key through the internet.

It then uses that shared key to protect one message with AES-GCM.

No third-party packages are used. Everything comes from the Go standard library.

## You only need to know this

Imagine Alice wants to send a secret note to Bob.

Alice and Bob already know how to encrypt a message when both of them have the
same key. That is called **symmetric encryption**.

But how do they get the same key in the first place?

ML-KEM solves that small problem:

1. Bob makes a **public key** and a **secret key**.
2. Bob can show the public key to anyone.
3. Alice uses Bob's public key. ML-KEM gives Alice:
   - one fresh shared secret;
   - one sealed package called a **capsule**.
4. Alice sends only the capsule to Bob.
5. Bob uses his secret key and the capsule. ML-KEM gives Bob the same shared
   secret.
6. Alice and Bob now both have the key. The demo uses it for AES-GCM encryption.

In this program, the capsule is **not** the encrypted note. The capsule is how
the two sides agree on the key. AES-GCM encrypts the note.

The program also makes a **nonce**: a small random value that AES-GCM uses for
this one message. Alice can send the nonce in public. It is not a secret.

```text
Bob -- public key -----------------------> Alice
Bob <-- ML-KEM capsule ------------------- Alice
Bob <-- AES-GCM encrypted message -------- Alice
```

## Run it

You need Go 1.27 or newer.

```bash
go run .
```

You should see steps like these:

```text
1. Bob makes a public key and a secret key.
2. Alice uses Bob's public key.
3. Alice sends the capsule to Bob.
4. They now use that key for normal symmetric encryption.
```

The random keys are new on every run. They are not saved.

Try your own note:

```bash
go run . -message "Meet me at 10"
```

To see the real random bytes used by the program:

```bash
go run . -show-values -message "Meet me at 10"
```

The value appendix prints hexadecimal (base 16) values. Each line contains
32 bytes, split so the big public key and capsule are easier to read.

It shows:

- Bob's 64-byte secret-key seed, marked **keep private**
- Bob's 1,184-byte public key, sent to Alice
- Alice's 32-byte shared key, kept by Alice
- the 1,088-byte ML-KEM capsule, sent to Bob
- Bob's 32-byte recovered shared key, kept by Bob
- the 12-byte AES-GCM nonce, sent to Bob
- the encrypted message plus its 16-byte GCM authentication tag, sent to Bob

Run the command twice and notice that the values change every time. That is
because this is fresh randomness, not fixed sample data.

## What the three important numbers mean

This demo uses **ML-KEM-768**:

| Thing | Size | Simple meaning |
|---|---:|---|
| Bob's public key | 1,184 bytes | Safe to share |
| Capsule | 1,088 bytes | Sent to Bob |
| Shared secret | 32 bytes | Becomes an AES-256 key |

The `768` is the name of this ML-KEM setting. It does **not** mean the shared key
is 768 bytes long.

## Follow the code

All the interesting work is in [`main.go`](main.go):

1. `mlkem.GenerateKey768()` makes Bob's key pair.
2. `EncapsulationKey.Bytes()` gives Alice the public bytes Bob would send.
3. `mlkem.NewEncapsulationKey768(...)` loads that public key on Alice's side.
4. `Encapsulate()` gives Alice the shared key and capsule.
5. `Decapsulate()` lets Bob recover the same shared key.
6. `aes.NewCipher(...)` and `cipher.NewGCM(...)` turn that shared key into the
   familiar symmetric encryption step.

The program checks that Alice and Bob got the same key. It then encrypts and
decrypts the note to make the result visible.

## A few very important safety notes

This is a teaching program, not a network protocol.

- **ML-KEM does not say who made the public key.** In a real system, Alice must
  have an authenticated way to know that the public key really belongs to Bob.
  Otherwise, a trickster can give Alice a different public key.
- The program does not show key storage, certificate checks, replay protection,
  or recovery after network failures.
- By default, secret values are not printed. The optional `-show-values` flag
  reveals them only for this teaching program.
- Bob's secret key and the shared key are never transmitted. If real keys were
  printed to a terminal or log, somebody else might be able to read them.
- Alice sends the nonce, capsule, and encrypted note together. The capsule is
  attached to AES-GCM's integrity check, so changing the capsule or note makes
  decryption fail.
- ML-KEM is designed to resist attacks by both classical and future quantum
  computers. No cryptography can promise safety forever.

## Test it

```bash
go test ./...
go vet ./...
```

The tests check the main promise of the demo: Alice and Bob derive equal
32-byte keys, and Bob can recover the exact message.
