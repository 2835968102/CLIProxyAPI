package management

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/auth/codex"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
)

var codexOAuthCallbackExchange = func(ctx context.Context, h *Handler, session oauthSession, code string) (string, error) {
	return h.exchangeAndSaveCodexOAuthCallback(ctx, session, code)
}

func (h *Handler) exchangeAndSaveCodexOAuthCallback(ctx context.Context, session oauthSession, code string) (string, error) {
	if h == nil || h.cfg == nil {
		return "", fmt.Errorf("handler not initialized")
	}
	pkceCodes := &codex.PKCECodes{
		CodeVerifier:  strings.TrimSpace(session.CodeVerifier),
		CodeChallenge: strings.TrimSpace(session.CodeChallenge),
	}
	if pkceCodes.CodeVerifier == "" {
		return "", fmt.Errorf("missing codex code verifier")
	}
	redirectURI := strings.TrimSpace(session.RedirectURI)
	if redirectURI == "" {
		redirectURI = codex.RedirectURI
	}

	authSvc := codex.NewCodexAuth(h.cfg)
	bundle, err := authSvc.ExchangeCodeForTokensWithRedirect(ctx, code, redirectURI, pkceCodes)
	if err != nil {
		return "", err
	}
	return h.saveTokenRecord(ctx, buildCodexTokenRecord(authSvc, bundle))
}

func buildCodexTokenRecord(authSvc *codex.CodexAuth, bundle *codex.CodexAuthBundle) *coreauth.Auth {
	claims, _ := codex.ParseJWTToken(bundle.TokenData.IDToken)
	planType := ""
	hashAccountID := ""
	if claims != nil {
		planType = strings.TrimSpace(claims.CodexAuthInfo.ChatgptPlanType)
		if accountID := claims.GetAccountID(); accountID != "" {
			digest := sha256.Sum256([]byte(accountID))
			hashAccountID = hex.EncodeToString(digest[:])[:8]
		}
	}

	tokenStorage := authSvc.CreateTokenStorage(bundle)
	fileName := codex.CredentialFileName(tokenStorage.Email, planType, hashAccountID, true)
	metadata := map[string]any{
		"email":      tokenStorage.Email,
		"account_id": tokenStorage.AccountID,
	}
	attributes := map[string]string{}
	if planType != "" {
		metadata["plan_type"] = planType
		attributes["plan_type"] = planType
	}
	return &coreauth.Auth{
		ID:         fileName,
		Provider:   "codex",
		FileName:   fileName,
		Storage:    tokenStorage,
		Metadata:   metadata,
		Attributes: attributes,
	}
}
