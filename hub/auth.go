package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// Session is a login to the hub's Auth. ExpiresAt is when AccessToken expires, in Unix seconds.
type Session struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	UserID       string `json:"user_id"`
	Email        string `json:"email"`
}

// DecodeSession reads Auth's token reply {"access_token", "refresh_token", "expires_at", "user": {"id", "email"}},
// which every grant and a TOTP verify return.
func DecodeSession(raw []byte) (Session, error) {
	var reply struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresAt    int64  `json:"expires_at"`
		User         struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return Session{}, errors.New("the hub's session reply is not the JSON expected")
	}
	if reply.AccessToken == "" || reply.RefreshToken == "" || reply.ExpiresAt <= 0 || reply.User.ID == "" {
		return Session{}, errors.New("the hub's session reply lacks the access token, the refresh token, expires_at or the user id")
	}
	return Session{AccessToken: reply.AccessToken, RefreshToken: reply.RefreshToken, ExpiresAt: reply.ExpiresAt,
		UserID: reply.User.ID, Email: reply.User.Email}, nil
}

// Auth calls the hub's Auth, <method> /auth/v1<path>; token is "" for a call without a session.
func (c *Client) Auth(ctx context.Context, token, method, path string, body, out any) error {
	return c.call(ctx, token, method, "/auth/v1"+path, body, out)
}

func (c *Client) PasswordLogin(ctx context.Context, email, password string) (Session, error) {
	return c.grant(ctx, "password", map[string]string{"email": email, "password": password})
}

func (c *Client) Refresh(ctx context.Context, refreshToken string) (Session, error) {
	return c.grant(ctx, "refresh_token", map[string]string{"refresh_token": refreshToken})
}

func (c *Client) grant(ctx context.Context, grant string, body any) (Session, error) {
	var raw json.RawMessage
	if err := c.Auth(ctx, "", http.MethodPost, "/token?grant_type="+grant, body, &raw); err != nil {
		return Session{}, err
	}
	return DecodeSession(raw)
}
