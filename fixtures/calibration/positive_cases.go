package calibration

import (
	"crypto/x509"
	"errors"
)

// 1. Sibling Drift (positive: AuthorizeSSHSign drops AllowedDomains/AllowedRoles/Allowlist and discards vars)
type ServiceProvisioner struct {
	AllowedDomains []string
	AllowedRoles   []string
	Allowlist      []string
}

func (p *ServiceProvisioner) AuthorizeSign(tok string) error {
	domain, name, role, tenant, err := parseToken(tok)
	if err != nil {
		return err
	}
	if len(p.AllowedDomains) > 0 && !contains(p.AllowedDomains, domain) {
		return errors.New("bad domain")
	}
	if len(p.AllowedRoles) > 0 && !contains(p.AllowedRoles, role) {
		return errors.New("bad role")
	}
	if len(p.Allowlist) > 0 && !contains(p.Allowlist, tenant) {
		return errors.New("not allowlisted")
	}
	_ = name
	return nil
}

func (p *ServiceProvisioner) AuthorizeSSHSign(tok string) error {
	_, name, _, _, err := parseToken(tok)
	if err != nil {
		return err
	}
	return allowHost(name)
}

// 2. Struct Merge Omission (positive: MergePolicyRules omits RequireAdmin on ok == true branch)
type PathRules struct {
	Capabilities int
	RequireAdmin bool
	MFAMethods   []string
}

func MergePolicyRules(policies []PathRules) map[string]*PathRules {
	exact := map[string]*PathRules{}
	for _, pr := range policies {
		existing, ok := exact["secret/*"]
		if !ok {
			exact["secret/*"] = &PathRules{
				Capabilities: pr.Capabilities,
				RequireAdmin: pr.RequireAdmin,
				MFAMethods:   pr.MFAMethods,
			}
		}
		if ok {
			existing.Capabilities |= pr.Capabilities
			existing.MFAMethods = append(existing.MFAMethods, pr.MFAMethods...)
		}
	}
	return exact
}

// 3. Unbound Sub-Proof (positive: TPM verifier parses pubArea without hardware residency attributes)
func VerifyTPMAttestation(pubArea []byte) error {
	pub, err := decodePublic(pubArea)
	if err != nil {
		return err
	}
	return checkTPMProof(pub)
}

// 4. Split-Predicate Dispatch (positive: hasV1Envelope vs !IsV2Format dead zone)
func VerifyLogEntry(entry Entry) error {
	if hasV1Envelope(entry) {
		return verifyInclusion(entry)
	}
	if !entry.IsV2Format() {
		return verifyBundleBinding(entry)
	}
	return nil
}

// 5. Wrapper-Blind Concrete Type Assertion (positive: v.(*ED25519Verifier) behind wrapper)
func VerifyMessageSignature(verifier Verifier, msg []byte) error {
	if _, ok := verifier.(*ED25519Verifier); ok {
		return errors.New("ed25519 digest unsupported")
	}
	return verifier.Verify(msg)
}

// 6. Loop-Carry Fail-Open Fallback (positive: ocspRes survives continue into post-loop fallback)
func retryOCSP(servers []string) (*OCSPResp, error) {
	var ocspRes *OCSPResp
	var retErr error
	for _, s := range servers {
		ocspRes, retErr = fetchOCSP(s)
		if retErr != nil {
			continue
		}
		if !checkSig(ocspRes) {
			retErr = errors.New("bad sig")
			continue
		}
		return ocspRes, nil
	}
	if ocspRes != nil {
		retErr = nil
		return ocspRes, nil
	}
	return nil, retErr
}

// 7. Zero-Value Fail-Open (positive: empty email skips Domains + nil Roots)
func ValidatePayload(email string, domains []string, cert *x509.Certificate) error {
	if email != "" && len(domains) > 0 {
		if !domainMatch(email, domains) {
			return errors.New("domain mismatch")
		}
	}
	_, err := cert.Verify(x509.VerifyOptions{Roots: nil})
	return err
}

// 9. Cache-Key Omission (positive: unescaped colon delimiter join into cache lookup)
func LookupScopedCache(tenant string, role string) bool {
	var key strings.Builder
	key.WriteString(tenant)
	key.WriteString(":")
	key.WriteString(role)
	return cacheLookup(key.String())
}

// 10. Broken Merge Comparator (positive: 3-way Merge comparator never returns 0)
func MergeStreams(a, b Iter) Iter {
	return Merge(a, b, func(x, y Item) int {
		if x.ID < y.ID {
			return -1
		}
		return 1
	})
}

// 11. Dropped Security Flag / Discarded Validator Callback Error (positive: `_ = v.Iter(...)` discards error)
func ValidateCritList(v *Array) error {
	seen := map[string]bool{}
	_ = v.Iter(func(elem string) error {
		if elem == "" {
			return errors.New("crit must be non-empty")
		}
		seen[elem] = true
		return nil
	})
	if len(seen) == 0 {
		return errors.New("empty")
	}
	return nil
}
