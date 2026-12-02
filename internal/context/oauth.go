package context

import (
	"context"
	"errors"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/oauth"
)

type oauthPolicy struct {
	required bool
	issuer   string
	err      error
}

// ApplyNRFPolicy publishes the entire registration result to concurrent SBI handlers.
func (c *BSFContext) ApplyNRFPolicy(profile *models.Nrf_NFMgmt_NFProfile) error {
	policy := &oauthPolicy{}
	explicit := false
	switch {
	case profile == nil:
		policy.err = errors.New("missing NRF registration profile")
	case profile.CustomInfo != nil:
		info, ok := profile.CustomInfo.(map[string]interface{})
		if !ok {
			policy.err = errors.New("invalid NRF customInfo")
		} else if flag, present := info["oauth2"]; present {
			explicit = true
			policy.required, ok = flag.(bool)
			if !ok {
				policy.err = errors.New("invalid NRF oauth2 flag")
			}
		}
	}
	previous := c.oauthState.Load()
	if policy.err == nil && !explicit && previous != nil && (previous.required || previous.err != nil) {
		policy.err = errors.New("NRF omitted oauth2 policy during re-registration")
	}
	if policy.required {
		policy.issuer, policy.err = oauth.NFInstanceIDFromCertificate(c.NrfCertPem)
		if policy.err == nil {
			_, policy.err = oauth.ParsePublicKeyFromPEM(c.NrfCertPem)
		}
	}
	c.oauthState.Store(policy)
	return policy.err
}

func (c *BSFContext) ManagementAuthorization(header string) (required bool, err error) {
	state := c.oauthState.Load()
	switch {
	case state == nil:
		return true, errors.New("awaiting NRF registration")
	case state.err != nil:
		return true, state.err
	case !state.required:
		return false, nil
	}
	return true, oauth.VerifyOAuth(header, string(models.Nrf_NFMgmt_ServiceName_NBSF_MANAGEMENT),
		oauth.AudiencePolicy{NFInstanceID: c.NfId, NFType: models.Nrf_NFMgmt_NFType_BSF},
		state.issuer, c.NrfCertPem)
}

func (c *BSFContext) NRFManagementContext(parent context.Context) (context.Context, error) {
	state := c.oauthState.Load()
	if state != nil && state.err != nil {
		return nil, state.err
	}
	if state == nil || !state.required {
		return parent, nil
	}
	tokenCtx, _, err := oauth.GetTokenCtx(oauth.TokenRequest{
		ConsumerNFType: models.Nrf_NFMgmt_NFType_BSF, ConsumerNFInstanceID: c.NfId,
		TargetNFType: models.Nrf_NFMgmt_NFType_NRF, TargetNFInstanceID: state.issuer,
		NRFURI: c.NrfUri, Scope: string(models.Nrf_NFMgmt_ServiceName_NNRF_NFM),
	})
	if err != nil {
		return nil, err
	}
	return context.WithValue(parent, openapi.ContextOAuth2, tokenCtx.Value(openapi.ContextOAuth2)), nil
}
