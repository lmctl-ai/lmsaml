package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSamlEngineLifecycleAndAssertions(t *testing.T) {
	eng, err := NewSamlEngine("127.0.0.1", 18080, 0, "", "admin", "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	idpXML, err := eng.IDPMetadataXML()
	if err != nil || !strings.Contains(idpXML, "IDPSSODescriptor") {
		t.Fatalf("IDP metadata: %v", err)
	}
	spXML, err := eng.SPMetadataXML()
	if err != nil || !strings.Contains(spXML, "SPSSODescriptor") {
		t.Fatalf("SP metadata: %v", err)
	}
	if !eng.AuthenticateUser("admin", "secret") || eng.AuthenticateUser("admin", "wrong") {
		t.Fatal("admin authentication failed")
	}

	u, err := eng.UpsertUser("alice", UserInput{
		Password:   "pw123",
		Email:      "alice@example.com",
		CommonName: "Alice Smith",
		Groups:     []string{"eng"},
	})
	if err != nil || u.Email != "alice@example.com" {
		t.Fatalf("UpsertUser: %v %+v", err, u)
	}

	issued, err := eng.IssueAssertion("alice", "", "", "")
	if err != nil || issued.SAMLResponseB64 == "" {
		t.Fatalf("IssueAssertion: %v", err)
	}

	verified, err := eng.VerifyAssertion(issued.SAMLResponseB64, "", "", "")
	if err != nil || !verified.Valid || verified.Subject != "alice@example.com" {
		t.Fatalf("VerifyAssertion: %v %+v", err, verified)
	}

	tampered := strings.Replace(issued.XML, "alice@example.com", "evil@example.com", 1)
	if _, err := eng.VerifyAssertion(tampered, "", "", ""); err == nil {
		t.Fatal("expected tampered assertion to fail verification")
	}
}

func TestLmcodeRegistryMatchesEmbeddedSchema(t *testing.T) {
	reg, _, err := buildLmcodeRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.StdSignatures()) != 226 {
		t.Fatalf("std signatures = %d, want 226", len(reg.StdSignatures()))
	}
	if len(reg.HostSignatures()) != 22 {
		t.Fatalf("host signatures = %d, want 22: %v", len(reg.HostSignatures()), reg.HostSignatures())
	}
}

func TestIDPKeyPairIsKeptAcrossRestarts(t *testing.T) {
	key, cert, err := generateSelfSignedCert("idp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile, certFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	for path, block := range map[string]*pem.Block{
		keyFile:  {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
		certFile: {Type: "CERTIFICATE", Bytes: cert.Raw},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := func() *SamlEngine {
		eng, err := newSamlEngine("127.0.0.1", 18080, 0, "", "admin", "secret", false, keyFile, certFile)
		if err != nil {
			t.Fatal(err)
		}
		return eng
	}
	first, second := start(), start()
	if until := first.IDPServer.IDP.Metadata().ValidUntil; until.Before(cert.NotAfter.Add(-time.Hour)) {
		t.Fatalf("metadata expires at %s, before the certificate", until)
	}
	rec := httptest.NewRecorder()
	first.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/idp/metadata", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("metadata: %d, Content-Length %q for %d bytes", rec.Code, rec.Header().Get("Content-Length"), rec.Body.Len())
	}
	if !strings.Contains(rec.Body.String(), `WantAuthnRequestsSigned="false"`) {
		t.Fatalf("metadata does not state WantAuthnRequestsSigned: %s", rec.Body.String())
	}
	issued, err := first.IssueAssertion("admin", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.VerifyAssertion(issued.SAMLResponseB64, "", "", ""); err != nil {
		t.Fatalf("restarted IdP does not accept the earlier assertion: %v", err)
	}
	if _, err := newSamlEngine("127.0.0.1", 18080, 0, "", "admin", "secret", false, keyFile, ""); err == nil {
		t.Fatal("a key without a certificate was accepted")
	}
	if _, err := newSamlEngine("127.0.0.1", 18080, 0, "", "admin", "secret", false, keyFile, keyFile); err == nil {
		t.Fatal("an invalid certificate file was accepted")
	}
}

func TestIDPInitiatedLogin(t *testing.T) {
	eng, err := NewSamlEngine("127.0.0.1", 18080, 0, "", "admin", "secret", false)
	if err != nil {
		t.Fatal(err)
	}
	target := "/idp/initiate?" + url.Values{"sp": {eng.SP.ServiceProvider.MetadataURL.String()}, "RelayState": {"next"}}.Encode()
	serve := func(method, password string) *httptest.ResponseRecorder {
		form := strings.NewReader(url.Values{"user": {"admin"}, "password": {password}}.Encode())
		req := httptest.NewRequest(method, target, form)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		eng.Mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := serve(http.MethodGet, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="password"`) {
		t.Fatalf("login form: %d %s", rec.Code, rec.Body.String())
	}
	if rec := serve(http.MethodPost, "wrong"); rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "SAMLResponse") {
		t.Fatalf("wrong password: %d %s", rec.Code, rec.Body.String())
	}
	if rec := serve(http.MethodPost, "secret"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SAMLResponse") || !strings.Contains(rec.Body.String(), `value="next"`) {
		t.Fatalf("IdP-initiated login: %d %s", rec.Code, rec.Body.String())
	}
}
