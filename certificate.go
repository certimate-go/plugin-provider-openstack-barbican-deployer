package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func certificatePair(payload *plugin.DeployPayload) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(payload.CertificatePEM), []byte(payload.PrivateKeyPEM))
	if err != nil {
		return tls.Certificate{}, errors.New("certificate and private key do not form a valid pair")
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, errors.New("invalid leaf certificate")
		}
	}
	return pair, nil
}

func certificateName(cert *x509.Certificate) string {
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0]
	}
	if len(cert.IPAddresses) > 0 {
		return cert.IPAddresses[0].String()
	}
	return ""
}

func selectName(name string, cert *x509.Certificate) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = certificateName(cert)
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00\r\n") {
		return "", errors.New("certificate name must be a nonempty path segment")
	}
	return name, nil
}
