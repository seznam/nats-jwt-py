// Command goclaims generates the JSON claim fixtures consumed by the
// nats-jwt-py interop tests. Each file is a direct json.MarshalIndent of the
// official Go claim model from github.com/nats-io/jwt/v2 (pinned in go.mod).
// Nothing is signed or encoded, and no key material is used: subjects and
// issuers are synthetic strings, and iat is fixed, so output is deterministic.
//
// Regenerate (from this directory):
//
//	go run .
//
// Files are written to the current working directory.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	jwt "github.com/nats-io/jwt/v2"
)

const (
	fixedIssuedAt = 1700000000
	claimVersion  = 2

	operatorSubject = "SYNTHETIC_OPERATOR_SUBJECT"
	accountSubject  = "SYNTHETIC_ACCOUNT_SUBJECT"
	userSubject     = "SYNTHETIC_USER_SUBJECT"
)

func operatorClaims() *jwt.OperatorClaims {
	c := jwt.NewOperatorClaims(operatorSubject) // issuer = subject
	c.Name = "synthetic-operator"
	c.IssuedAt = fixedIssuedAt
	c.Type = jwt.OperatorClaim
	c.Version = claimVersion
	c.StrictSigningKeyUsage = true
	return c
}

func accountClaims() *jwt.AccountClaims {
	c := jwt.NewAccountClaims(accountSubject)
	c.Name = "synthetic-account"
	c.Issuer = operatorSubject
	c.IssuedAt = fixedIssuedAt
	c.Type = jwt.AccountClaim
	c.Version = claimVersion
	c.Limits.Conn = 42
	c.DefaultPermissions.Pub.Allow.Add("orders.*")
	return c
}

func accountJetStreamClaims() *jwt.AccountClaims {
	c := accountClaims()
	c.Name = "synthetic-account-jetstream"
	c.Limits.JetStreamLimits = jwt.JetStreamLimits{
		MemoryStorage:        1024,
		MemoryMaxStreamBytes: 256,
		DiskStorage:          jwt.NoLimit,
		Streams:              0,
	}
	return c
}

func accountTieredClaims() *jwt.AccountClaims {
	c := accountClaims()
	c.Name = "synthetic-account-tiered"
	c.Limits.JetStreamTieredLimits = jwt.JetStreamTieredLimits{
		"R1": {MemoryStorage: 2048, MemoryMaxStreamBytes: 512, DiskStorage: jwt.NoLimit},
		"R3": {MemoryStorage: jwt.NoLimit, DiskStorage: 4096},
	}
	return c
}

func userClaims() *jwt.UserClaims {
	c := jwt.NewUserClaims(userSubject)
	c.Name = "synthetic-user"
	c.Issuer = accountSubject
	c.IssuedAt = fixedIssuedAt
	c.Type = jwt.UserClaim
	c.Version = claimVersion
	c.BearerToken = true
	c.AllowedConnectionTypes.Add(jwt.ConnectionTypeStandard)
	c.Pub.Allow.Add("orders.*")
	c.Sub.Deny.Add("private.>")
	return c
}

func userDefaultsClaims() *jwt.UserClaims {
	c := jwt.NewUserClaims(userSubject)
	c.Name = "synthetic-user-defaults"
	c.Issuer = accountSubject
	c.IssuedAt = fixedIssuedAt
	c.Type = jwt.UserClaim
	c.Version = claimVersion
	return c
}

func write(path string, claims any) error {
	data, err := json.MarshalIndent(claims, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", path, err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func main() {
	fixtures := []struct {
		path   string
		claims any
	}{
		{"operator.json", operatorClaims()},
		{"account.json", accountClaims()},
		{"account_jetstream.json", accountJetStreamClaims()},
		{"account_tiered.json", accountTieredClaims()},
		{"user.json", userClaims()},
		{"user_defaults.json", userDefaultsClaims()},
	}
	for _, f := range fixtures {
		if err := write(f.path, f.claims); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
