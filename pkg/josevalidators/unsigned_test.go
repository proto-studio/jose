package josevalidators_test

import (
	"context"
	"testing"

	"proto.zip/studio/jose/internal/base64url"
	"proto.zip/studio/jose/pkg/jose"
	"proto.zip/studio/jose/pkg/josevalidators"
	"proto.zip/studio/validate/pkg/rules"
)

// Requirements:
// - Without a verifier, no compact token is accepted unless EnableNone() was called, whatever its header says.
// - With EnableNone(), only alg "none" is accepted.
func TestCompact_NoVerifier(t *testing.T) {
	tests := []struct {
		name         string
		header       string
		noneAccepted bool // accepted once EnableNone() is called
	}{
		{"none", `{"alg":"none"}`, true},
		{"missing", `{"typ":"JWT"}`, false},
		{"empty string", `{"alg":""}`, false},
		{"number", `{"alg":123}`, false},
		{"null", `{"alg":null}`, false},
		{"array", `{"alg":["none"]}`, false},
		{"different case", `{"alg":"None"}`, false},
		{"signing algorithm", `{"alg":"HS256"}`, false},
		{"null header", `null`, false},
		{"header is not an object", `[]`, false},
	}
	payload := base64url.Encode([]byte(`{"sub":"admin","scope":"openid"}`))
	jwtRules := josevalidators.JWT().WithClaim("scope", rules.String().Any())

	for _, enabled := range []bool{false, true} {
		for _, tt := range tests {
			for _, sig := range []string{"", "ZmFrZQ"} {
				t.Run(tt.name, func(t *testing.T) {
					if enabled {
						jose.EnableNone()
						defer jose.DisableNone()
					}
					want := enabled && tt.noneAccepted
					token := base64url.Encode([]byte(tt.header)) + "." + payload + "." + sig
					if _, err := josevalidators.JWS().Apply(context.Background(), token); (err == nil) != want {
						t.Errorf("JWS: EnableNone=%v sig=%q: accepted=%v, want %v (%v)", enabled, sig, err == nil, want, err)
					}
					if _, err := jwtRules.Apply(context.Background(), token); (err == nil) != want {
						t.Errorf("JWT: EnableNone=%v sig=%q: accepted=%v, want %v (%v)", enabled, sig, err == nil, want, err)
					}
				})
			}
		}
	}
}

// Requirements:
// - An empty protected header is rejected unless EnableNone() was called.
func TestCompact_NoVerifier_EmptyHeader(t *testing.T) {
	if _, err := josevalidators.JWS().Apply(context.Background(), ".e30."); err == nil {
		t.Error("expected an error when the header is empty and unsigned tokens are disabled")
	}
}

// Requirements:
// - The expanded form always needs a verifier, because its algorithms are named per signature.
func TestExpanded_NoVerifier(t *testing.T) {
	for _, header := range []string{`{"alg":"HS256"}`, `{"alg":"none"}`, `{}`} {
		jws := &jose.JWS{
			Payload:    "e30",
			Signatures: []jose.Signature{{Protected: base64url.Encode([]byte(header)), Signature: "ZmFrZQ"}},
		}
		if err := josevalidators.JWS().Evaluate(context.Background(), jws); err == nil {
			t.Errorf("header %s: expected an error without a verifier", header)
		}
	}
}

// Requirements:
// - A JWT with no algorithm is rejected by Evaluate unless EnableNone() was called.
func TestJWT_Evaluate_NoAlgorithm(t *testing.T) {
	jwt := jose.NewJWT(nil)
	if err := josevalidators.JWT().Evaluate(context.Background(), jwt); err == nil {
		t.Error("expected an error when unsigned tokens are disabled")
	}
	jose.EnableNone()
	defer jose.DisableNone()
	if err := josevalidators.JWT().Evaluate(context.Background(), jwt); err != nil {
		t.Errorf("expected no error when unsigned tokens are enabled: %v", err)
	}
}
