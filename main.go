package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

const defaultMessage = "Hello Bob! ML-KEM helped us make a shared key."

type demonstrationResult struct {
	secretKey        []byte
	publicKey        []byte
	capsule          []byte
	aliceSharedKey   []byte
	bobSharedKey     []byte
	nonce            []byte
	encryptedMessage []byte
	decryptedMessage []byte
}

func main() {
	if err := run(os.Stdout, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "mlkem-demo: %v\n", err)
		os.Exit(2)
	}
}

func run(output io.Writer, args []string) error {
	flags := flag.NewFlagSet("mlkem-demo", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	message := flags.String(
		"message",
		defaultMessage,
		"message for Alice to encrypt and Bob to read",
	)
	showValues := flags.Bool(
		"show-values",
		false,
		"print secret, public, and transmitted demo values in hexadecimal",
	)

	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse arguments: %w", err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}

	result, err := demonstrate([]byte(*message))
	if err != nil {
		return err
	}

	var transcript strings.Builder
	fmt.Fprintln(&transcript, "ML-KEM demo: Alice sends a secret to Bob")
	fmt.Fprintln(&transcript, "========================================")
	fmt.Fprintln(&transcript)
	fmt.Fprintln(&transcript, "1. Bob makes a public key and a secret key.")
	fmt.Fprintf(
		&transcript,
		"   Bob can share the public key (%d bytes).\n",
		len(result.publicKey),
	)
	fmt.Fprintln(&transcript, "   Bob keeps the secret key private.")
	fmt.Fprintln(&transcript)
	fmt.Fprintln(&transcript, "2. Alice uses Bob's public key.")
	fmt.Fprintln(&transcript, "   ML-KEM makes a fresh 32-byte shared key for Alice.")
	fmt.Fprintf(
		&transcript,
		"   It also makes a %d-byte capsule for Bob.\n",
		len(result.capsule),
	)
	fmt.Fprintln(&transcript)
	fmt.Fprintln(&transcript, "3. Alice sends the capsule to Bob.")
	fmt.Fprintln(&transcript, "   Bob uses his secret key to get the shared key.")
	fmt.Fprintf(
		&transcript,
		"   Alice and Bob got the same %d-byte shared key: %s\n",
		len(result.aliceSharedKey),
		"yes",
	)
	fmt.Fprintln(&transcript)
	fmt.Fprintln(&transcript, "4. They now use that key for normal symmetric encryption.")
	fmt.Fprintln(&transcript, "   Alice encrypts with AES-256-GCM.")
	fmt.Fprintf(
		&transcript,
		"   Alice sends %d random nonce bytes and %d encrypted bytes.\n",
		len(result.nonce),
		len(result.encryptedMessage),
	)
	fmt.Fprintf(&transcript, "   Message Bob can read: %q\n", result.decryptedMessage)
	fmt.Fprintln(&transcript)
	fmt.Fprintln(&transcript, "This demo is for learning, not production.")
	fmt.Fprintln(
		&transcript,
		"ML-KEM made the shared key; AES-GCM protected the message.",
	)

	if *showValues {
		appendValues(&transcript, result)
	}

	if _, err := io.WriteString(output, transcript.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func demonstrate(message []byte) (*demonstrationResult, error) {
	bobDecapsulationKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate Bob's key pair: %w", err)
	}

	publicKeyBytes := append([]byte(nil), bobDecapsulationKey.EncapsulationKey().Bytes()...)
	aliceEncapsulationKey, err := mlkem.NewEncapsulationKey768(publicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("load Bob's public key: %w", err)
	}

	aliceSharedKey, capsule := aliceEncapsulationKey.Encapsulate()
	bobSharedKey, err := bobDecapsulationKey.Decapsulate(capsule)
	if err != nil {
		return nil, fmt.Errorf("Bob decapsulate Alice's capsule: %w", err)
	}
	if !bytes.Equal(aliceSharedKey, bobSharedKey) {
		return nil, fmt.Errorf("Alice and Bob derived different shared keys")
	}

	aliceAEAD, err := newAES256GCM(aliceSharedKey)
	if err != nil {
		return nil, fmt.Errorf("create Alice's AES-GCM key: %w", err)
	}
	nonce := make([]byte, aliceAEAD.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate AES-GCM nonce: %w", err)
	}
	// Bind the encrypted note to this capsule, so changing either part fails authentication.
	encryptedMessage := aliceAEAD.Seal(nil, nonce, message, capsule)

	bobAEAD, err := newAES256GCM(bobSharedKey)
	if err != nil {
		return nil, fmt.Errorf("create Bob's AES-GCM key: %w", err)
	}
	decryptedMessage, err := bobAEAD.Open(nil, nonce, encryptedMessage, capsule)
	if err != nil {
		return nil, fmt.Errorf("Bob decrypt Alice's message: %w", err)
	}

	return &demonstrationResult{
		secretKey:        append([]byte(nil), bobDecapsulationKey.Bytes()...),
		publicKey:        publicKeyBytes,
		capsule:          capsule,
		aliceSharedKey:   aliceSharedKey,
		bobSharedKey:     bobSharedKey,
		nonce:            nonce,
		encryptedMessage: encryptedMessage,
		decryptedMessage: decryptedMessage,
	}, nil
}

func appendValues(output *strings.Builder, result *demonstrationResult) {
	fmt.Fprintln(output)
	fmt.Fprintln(output, "VALUES FROM THIS RUN (hexadecimal)")
	fmt.Fprintln(output, "----------------------------------")
	fmt.Fprintln(output, "The values below are random and belong to this demonstration only.")
	fmt.Fprintln(output, "Anything marked \"keep private\" or \"never sent\" must stay local.")
	fmt.Fprintln(output)

	appendHexValue(output, "Bob's secret key - keep private", result.secretKey)
	appendHexValue(
		output,
		"Bob's public key - Bob sends this to Alice",
		result.publicKey,
	)
	appendHexValue(
		output,
		"Alice's shared key - never sent",
		result.aliceSharedKey,
	)
	appendHexValue(
		output,
		"ML-KEM capsule - Alice sends this to Bob",
		result.capsule,
	)
	appendHexValue(
		output,
		"Bob's shared key - recovered locally, never sent",
		result.bobSharedKey,
	)
	appendHexValue(
		output,
		"AES-GCM nonce - Alice sends this to Bob",
		result.nonce,
	)
	appendHexValue(
		output,
		"Encrypted message and tag - Alice sends this to Bob",
		result.encryptedMessage,
	)
}

func appendHexValue(output *strings.Builder, label string, value []byte) {
	fmt.Fprintf(output, "%s (%d bytes)\n", label, len(value))

	encoded := hex.EncodeToString(value)
	const bytesPerLine = 32
	charsPerLine := bytesPerLine * 2
	for len(encoded) > charsPerLine {
		fmt.Fprintf(output, "  %s\n", encoded[:charsPerLine])
		encoded = encoded[charsPerLine:]
	}
	if encoded != "" {
		fmt.Fprintf(output, "  %s\n", encoded)
	}
	fmt.Fprintln(output)
}

func newAES256GCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
