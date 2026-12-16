package clean

import (
	"crypto/x509"
	"errors"
)

func ValidateClean(email string, domains []string, cert *x509.Certificate, pool *x509.CertPool) error {
	if len(domains) > 0 {
		if email == "" {
			return errors.New("missing email")
		}
		if !domainMatch(email, domains) {
			return errors.New("bad domain")
		}
	}
	if pool == nil {
		return errors.New("missing trust roots")
	}
	_, err := cert.Verify(x509.VerifyOptions{Roots: pool})
	return err
}
