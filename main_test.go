package main

import (
	"bytes"
	"crypto/mlkem"
	"strings"
	"testing"
)

func TestDemonstrateMLKEMRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		message string
	}{
		{
			name:    "decrypts a short message",
			message: "Hello from Alice",
		},
		{
			name:    "decrypts an empty message",
			message: "",
		},
		{
			name:    "decrypts a message with Unicode",
			message: "Hello, world \u2014 hej, verden",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := demonstrate([]byte(tt.message))
			if err != nil {
				t.Fatalf("demonstrate() error = %v", err)
			}

			if got := len(result.publicKey); got != mlkem.EncapsulationKeySize768 {
				t.Errorf("public key length = %d, want %d", got, mlkem.EncapsulationKeySize768)
			}
			if got := len(result.secretKey); got != mlkem.SeedSize {
				t.Errorf("secret key length = %d, want %d", got, mlkem.SeedSize)
			}
			if got := len(result.capsule); got != mlkem.CiphertextSize768 {
				t.Errorf("capsule length = %d, want %d", got, mlkem.CiphertextSize768)
			}
			if got := len(result.aliceSharedKey); got != mlkem.SharedKeySize {
				t.Errorf("Alice shared key length = %d, want %d", got, mlkem.SharedKeySize)
			}
			if got := len(result.bobSharedKey); got != mlkem.SharedKeySize {
				t.Errorf("Bob shared key length = %d, want %d", got, mlkem.SharedKeySize)
			}
			if !bytes.Equal(result.aliceSharedKey, result.bobSharedKey) {
				t.Error("Alice and Bob got different shared keys")
			}
			if got := string(result.decryptedMessage); got != tt.message {
				t.Errorf("decrypted message = %q, want %q", got, tt.message)
			}
		})
	}
}

func TestRunPrintsTheImportantSteps(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	err := run(&output, []string{"-message", "A tiny secret"})
	if err != nil {
		t.Fatalf("run() error = %v", err)
	}

	for _, text := range []string{
		"Bob makes a public key and a secret key.",
		"Alice and Bob got the same 32-byte shared key: yes",
		"Message Bob can read: \"A tiny secret\"",
		"This demo is for learning, not production.",
	} {
		if !strings.Contains(output.String(), text) {
			t.Errorf("run() output does not contain %q\noutput:\n%s", text, output.String())
		}
	}
}

func TestRunCanPrintAllDemoValues(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	err := run(&output, []string{"-show-values", "-message", "A tiny secret"})
	if err != nil {
		t.Fatalf("run() error = %v", err)
	}

	for _, text := range []string{
		"VALUES FROM THIS RUN (hexadecimal)",
		"Bob's secret key - keep private (64 bytes)",
		"Bob's public key - Bob sends this to Alice (1184 bytes)",
		"Alice's shared key - never sent (32 bytes)",
		"ML-KEM capsule - Alice sends this to Bob (1088 bytes)",
		"Bob's shared key - recovered locally, never sent (32 bytes)",
		"AES-GCM nonce - Alice sends this to Bob (12 bytes)",
		"Encrypted message and tag - Alice sends this to Bob (29 bytes)",
	} {
		if !strings.Contains(output.String(), text) {
			t.Errorf("run() output does not contain %q\noutput:\n%s", text, output.String())
		}
	}
}

func TestRunDoesNotPrintDemoValuesByDefault(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	err := run(&output, nil)
	if err != nil {
		t.Fatalf("run() error = %v", err)
	}

	if strings.Contains(output.String(), "VALUES FROM THIS RUN") {
		t.Errorf("run() printed demo values without -show-values\noutput:\n%s", output.String())
	}
}

func TestRunRejectsUnexpectedArguments(t *testing.T) {
	t.Parallel()

	err := run(&bytes.Buffer{}, []string{"not-an-option"})
	if err == nil {
		t.Fatal("run() error = nil, want an error")
	}
}
