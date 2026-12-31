package jose_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"testing"

	"proto.zip/studio/jose/internal/base64url"
	"proto.zip/studio/jose/pkg/jose"
)

// Requirements:
// - A correctly signed JWS is rejected when it has a "crit" header, protected or not, flat or expanded.
// - The same JWS without "crit" is accepted.
func TestJWS_Verify_Crit(t *testing.T) {
	secret := []byte("test-secret-for-crit-header-tests")
	jwk := &jose.JWK{Kty: "oct", Alg: "HS256", K: base64url.Encode(secret)}
	payload := base64url.Encode([]byte(`{"sub":"test"}`))

	tests := []struct {
		name        string
		protected   string
		unprotected jose.Header
		want        bool
	}{
		{"no crit", `{"alg":"HS256"}`, nil, true},
		{"unknown extension", `{"alg":"HS256","crit":["example"],"example":1}`, nil, false},
		{"empty list", `{"alg":"HS256","crit":[]}`, nil, false},
		{"null", `{"alg":"HS256","crit":null}`, nil, false},
		{"unprotected", `{"alg":"HS256"}`, jose.Header{"crit": []any{"example"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			protected := base64url.Encode([]byte(tt.protected))
			mac := hmac.New(sha256.New, secret)
			mac.Write([]byte(protected + "." + payload))
			sig := base64url.Encode(mac.Sum(nil))

			flat := &jose.JWS{Payload: payload, Protected: protected, Header: tt.unprotected, Signature: sig}
			if got := flat.Verify(jwk); got != tt.want {
				t.Errorf("flat: Verify = %v, want %v", got, tt.want)
			}
			// Verify reads alg from the top-level header, even in the expanded form.
			expanded := &jose.JWS{Payload: payload, Header: jose.Header{"alg": "HS256"}, Signatures: []jose.Signature{{Protected: protected, Header: tt.unprotected, Signature: sig}}}
			if got := expanded.Verify(jwk); got != tt.want {
				t.Errorf("expanded: Verify = %v, want %v", got, tt.want)
			}
		})
	}
}

// Requirements:
// - A signature whose header can't be decoded is skipped, and a valid one after it is still accepted.
func TestJWS_Verify_Expanded_InvalidHeader(t *testing.T) {
	secret := []byte("test-secret-for-crit-header-tests")
	jwk := &jose.JWK{Kty: "oct", Alg: "HS256", K: base64url.Encode(secret)}
	payload := base64url.Encode([]byte(`{"sub":"test"}`))
	valid, err := jose.NewHS256(secret).Sign("JWT", []byte(payload))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	invalid := jose.Signature{Protected: "!!!", Signature: valid.Signature}

	jws := &jose.JWS{Payload: payload, Header: jose.Header{"alg": "HS256"}, Signatures: []jose.Signature{invalid}}
	if jws.Verify(jwk) {
		t.Error("expected a signature with an invalid header to be rejected")
	}
	jws.Signatures = append(jws.Signatures, *valid)
	if !jws.Verify(jwk) {
		t.Error("expected the valid signature to be accepted")
	}
}

// Requirements:
// - A protected header of null is an error, not a panic, when there is also an unprotected header.
// - Verify rejects it in both forms, and still accepts a valid signature after it.
func TestJWS_NullProtectedHeader(t *testing.T) {
	secret := []byte("test-secret-for-crit-header-tests")
	jwk := &jose.JWK{Kty: "oct", Alg: "HS256", K: base64url.Encode(secret)}
	payload := base64url.Encode([]byte(`{"sub":"test"}`))
	valid, err := jose.NewHS256(secret).Sign("JWT", []byte(payload))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	null := base64url.Encode([]byte("null"))
	unprotected := jose.Header{"alg": "HS256"}

	t.Run("flat", func(t *testing.T) {
		jws := &jose.JWS{Payload: payload, Protected: null, Header: unprotected, Signature: valid.Signature}
		if _, err := jws.FullHeader(); err == nil {
			t.Error("FullHeader: expected an error")
		}
		if jws.Verify(jwk) {
			t.Error("Verify: expected false")
		}
	})
	t.Run("expanded", func(t *testing.T) {
		jws := &jose.JWS{Payload: payload, Header: unprotected, Signatures: []jose.Signature{
			{Protected: null, Header: jose.Header{"kid": "a"}, Signature: valid.Signature},
		}}
		if jws.Verify(jwk) {
			t.Error("expected false when the only signature has a null header")
		}
		jws.Signatures = append(jws.Signatures, *valid)
		if !jws.Verify(jwk) {
			t.Error("expected the valid signature to be accepted")
		}
	})
}
