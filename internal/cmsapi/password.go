package cmsapi

import (
	"context"
	"net/url"
)

const (
	PathAccountPasswordChange = "/account/password/change"
	PathAccountPasswordSend   = "/account/password/send"
)

// PasswordMinLength and PasswordMaxLength are the bounds enforced by the CMS.
const (
	PasswordMinLength = 6
	PasswordMaxLength = 12
)

// PasswordChange changes the account password.
//
// The CMS sends the user a message informing them of the change.
func PasswordChange(ctx context.Context, callsign, oldPassword, newPassword string) error {
	params := url.Values{
		"callsign":    []string{callsign},
		"oldpassword": []string{oldPassword},
		"newpassword": []string{newPassword},
	}
	req := newJSONRequest("POST", PathAccountPasswordChange, params, nil).WithContext(ctx)
	var resp struct{ ResponseStatus responseStatus }
	if err := doJSON(req, &resp); err != nil {
		return err
	}
	return resp.ResponseStatus.errorOrNil()
}

// PasswordSend asks the CMS to email the account password to the registered
// recovery address. An error is returned if no recovery address is set.
func PasswordSend(ctx context.Context, callsign string) error {
	params := url.Values{"callsign": []string{callsign}}
	req := newJSONRequest("POST", PathAccountPasswordSend, params, nil).WithContext(ctx)
	var resp struct {
		ResponseMessage string
		ResponseStatus  responseStatus
	}
	if err := doJSON(req, &resp); err != nil {
		return err
	}
	return resp.ResponseStatus.errorOrNil()
}
