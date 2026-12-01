package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// The second factor (docs/design/supabase-issuer.md §3.8.4, §3.11): a TOTP factor of the project's Supabase Auth,
// optional. Once a user has a verified one, the issuer's owner routes (and a member's adding of devices) need an access
// token whose claim aal is aal2; without one they take aal1. A user's own routes take aal1.
//
// Every path, body and answer field below is read from the sources, as login.go's are:
//   - supabase/auth at 0725a1d (https://github.com/supabase/auth/tree/0725a1d90cd9fbbb2a26f3baf18afd400a436f66):
//     internal/api/api.go routes GET /user (UserGet answers the user), POST /factors (EnrollFactor), and under
//     /factors/{factor_id} POST /challenge (ChallengeFactor) and POST /verify (VerifyFactor), all behind
//     requireAuthentication, so with the user's own access token as the bearer;
//     internal/api/mfa.go EnrollFactorParams {friendly_name, factor_type, issuer}, EnrollFactorResponse {id, type,
//     friendly_name, totp: {qr_code, secret, uri}}, ChallengeFactorResponse {id, type, expires_at} (challengeTOTPFactor
//     reads no body), VerifyFactorParams {challenge_id, code}; verifyTOTPFactor answers the AccessTokenResponse of a
//     grant, of the session raised to aal2, and refuses a wrong code with 422 "Invalid TOTP code entered";
//     validateChallenge takes a verify only from the challenge's IP address, so both calls are made at once;
//     validateFactors refuses a friendly_name the user's factors already have, so each enroll names its own;
//     internal/models/factor.go Factor JSON {id, status "verified"|"unverified", friendly_name, factor_type "totp"};
//     internal/models/user.go User.Factors `json:"factors,omitempty"`, loaded with the user (findUser is Eager);
//     internal/tokens/service.go AccessTokenClaims.AuthenticatorAssuranceLevel `json:"aal"` ("aal1" or "aal2",
//     internal/models/sessions.go AuthenticatorAssuranceLevel.String).
//   - supabase-js packages/core/auth-js/src/GoTrueClient.ts at f39eb72 (the client the project's docs ship): _enroll
//     posts {friendly_name, factor_type, issuer} to /factors, _challenge posts to /factors/{id}/challenge, _verify
//     posts {challenge_id, code} to /factors/{id}/verify and keeps the answer as the session, _listFactors takes the
//     user's factors whose status is "verified", and _getAuthenticatorAssuranceLevel reads `aal` from the JWT payload
//     without checking its signature (the issuer function checks it; here it only decides whether to ask a code).

const (
	totpFactor = "totp"
	aal1       = "aal1"
	aal2       = "aal2"
	// totpIssuer is the name an authenticator app shows for the factor; without it Supabase Auth names the site URL's
	// host (enrollTOTPFactor), here the loopback of the login's redirect.
	totpIssuer = "device-access"
)

// authUUID: the ids Supabase Auth gives factors and challenges (uuid.UUID marshals lowercase); a factor id is checked
// before it goes into a URL path.
var authUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// authFactor is one factor of GET /user.
type authFactor struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	FriendlyName string `json:"friendly_name"`
	FactorType   string `json:"factor_type"`
}

// tokenAAL is the claim aal of a Supabase access token, read from its payload without the signature check.
func tokenAAL(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("the access token from Supabase Auth is not a JWT (three parts)")
	}
	raw, err := wire.Unb64(parts[1])
	var claims struct {
		AAL string `json:"aal"`
	}
	if err == nil {
		err = json.Unmarshal(raw, &claims)
	}
	if err != nil || claims.AAL == "" {
		return "", errors.New("the access token from Supabase Auth carries no aal claim in its payload")
	}
	return claims.AAL, nil
}

// verifiedTOTP is the user's first verified TOTP factor (GET /user), or false when there is none.
func (c *issuer) verifiedTOTP(token string) (authFactor, bool, error) {
	var user struct {
		Factors []authFactor `json:"factors"`
	}
	if err := c.authCall(http.MethodGet, "/user", token, nil, &user); err != nil {
		return authFactor{}, false, err
	}
	for _, factor := range user.Factors {
		if factor.FactorType == totpFactor && factor.Status == "verified" {
			if !authUUID.MatchString(factor.ID) {
				return authFactor{}, false, fmt.Errorf("Supabase Auth names a factor %q, which is not a UUID", printable(factor.ID))
			}
			return factor, true, nil
		}
	}
	return authFactor{}, false, nil
}

// enrolledTOTP is the answer of POST /factors for a TOTP factor.
type enrolledTOTP struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	TOTP struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
	} `json:"totp"`
}

var (
	totpSecret = regexp.MustCompile(`^[A-Z2-7]+=*$`) // base32, RFC 4648 §6
	totpURI    = regexp.MustCompile(`^otpauth://totp/[!-~]+$`)
)

// enrollTOTP is POST /factors {factor_type totp}: a new unverified factor and its secret.
func (c *issuer) enrollTOTP(token, friendlyName string) (enrolledTOTP, error) {
	var answer enrolledTOTP
	body := map[string]string{"friendly_name": friendlyName, "factor_type": totpFactor, "issuer": totpIssuer}
	if err := c.authCall(http.MethodPost, "/factors", token, body, &answer); err != nil {
		return answer, err
	}
	if answer.Type != totpFactor || !authUUID.MatchString(answer.ID) || !totpSecret.MatchString(answer.TOTP.Secret) || !totpURI.MatchString(answer.TOTP.URI) {
		return answer, errors.New("the answer of Supabase Auth to POST /factors is not a TOTP factor with a UUID id, a base32 secret and an otpauth://totp/ URI")
	}
	return answer, nil
}

// verifyTOTP is POST /factors/{id}/challenge, then POST /factors/{id}/verify with the code: the session Auth answers,
// which must be aal2.
func (c *issuer) verifyTOTP(token, factorID, code string) (issuerSession, error) {
	if code == "" {
		return issuerSession{}, errors.New("no code was typed")
	}
	var challenge struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	if err := c.authCall(http.MethodPost, "/factors/"+factorID+"/challenge", token, map[string]string{}, &challenge); err != nil {
		return issuerSession{}, err
	}
	if challenge.Type != totpFactor || !authUUID.MatchString(challenge.ID) {
		return issuerSession{}, fmt.Errorf("the answer of Supabase Auth to POST /factors/%s/challenge is not a TOTP challenge with a UUID id", factorID)
	}
	path := "/factors/" + factorID + "/verify"
	what := "POST " + path
	raw, err := c.authSend(http.MethodPost, path, token, what, map[string]string{"challenge_id": challenge.ID, "code": code})
	if err != nil {
		return issuerSession{}, err
	}
	session, err := sessionFrom(raw, what)
	if err != nil {
		return issuerSession{}, err
	}
	if level, err := tokenAAL(session.AccessToken); err != nil || level != aal2 {
		return issuerSession{}, fmt.Errorf("Supabase Auth verified the code, but the session it answered is %q, not %s (%v)", level, aal2, err)
	}
	return session, nil
}

// secondFactor raises an aal1 session to aal2 when the user has a verified TOTP factor: it asks the code and verifies
// it. Without a factor the session stays aal1, which is enough for a user's own passes. It returns the session and its
// level, read once here (verifyTOTP checks that a raised session is aal2).
func (c *issuer) secondFactor(session issuerSession, p *prompt) (issuerSession, string, error) {
	level, err := tokenAAL(session.AccessToken)
	if err != nil {
		return session, "", err
	}
	if level != aal1 {
		return session, level, nil
	}
	factor, found, err := c.verifiedTOTP(session.AccessToken)
	if err != nil {
		return session, "", err
	}
	if !found {
		p.out.say("this account has no second factor, so the session is %s: enough for every command; device-access mfa enroll adds one, and from then on the owner's commands need a login with its code", aal1)
		return session, aal1, nil
	}
	code, err := p.line(fmt.Sprintf("type the code your authenticator app shows for %q:", printable(factor.FriendlyName)))
	if err != nil {
		return session, "", err
	}
	raised, err := c.verifyTOTP(session.AccessToken, factor.ID, strings.TrimSpace(code))
	if err != nil {
		return session, "", fmt.Errorf("the second factor failed (%w); nothing was stored: run device-access login again", err)
	}
	return raised, aal2, nil
}

// mfaEnroll adds a TOTP factor to the logged-in user: it prints the otpauth URI and the secret for an authenticator
// app, asks one code and verifies it; the aal2 session that Auth answers is stored, as login stores one.
func mfaEnroll(c *issuer, p *prompt) error {
	token, err := c.accessToken()
	if err != nil {
		return err
	}
	friendlyName := "device-access " + time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	factor, err := c.enrollTOTP(token, friendlyName)
	if err != nil {
		return err
	}
	p.out.print(factor.TOTP.URI)
	p.out.print(factor.TOTP.Secret)
	p.out.say("the two lines above are the factor's otpauth URI and its secret, a secret like a password: add the factor %q to an authenticator app (a QR code made of the URI, or the secret typed in), then type the code the app shows", friendlyName)
	code, err := p.line("code:")
	if err != nil {
		return err
	}
	session, err := c.verifyTOTP(token, factor.ID, strings.TrimSpace(code))
	if err != nil {
		return fmt.Errorf("%w; the factor stays unverified and nothing was stored: run device-access mfa enroll again", err)
	}
	if err := writeJSON(c.store, issuerSessionAccount, session); err != nil {
		return err
	}
	p.out.say("the second factor %q is verified; the session in %s is %s now; on another machine run device-access login again", friendlyName, c.store.Where(), aal2)
	return nil
}
