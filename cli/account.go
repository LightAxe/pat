package cli

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/la5nta/pat/app"
	"github.com/la5nta/pat/internal/cmsapi"
)

const (
	AccountUsage = `property [value]

properties:
  password.recovery.email
  password.change
  password.send
`
	AccountExample = `
  account password.recovery.email                 Get your current password recovery email for winlink.org.
  account password.recovery.email me@example.com  Set your password recovery email to for winlink.org to "me@example.com".
  account password.change NewPassw0rd             Change your winlink.org password and update the config.
  account password.send                           Email your password to your recovery address.
`
)

func AccountHandle(ctx context.Context, app *app.App, args []string) {
	switch cmd, args := shiftArgs(args); cmd {
	case "password.recovery.email":
		if err := passwordRecoveryEmailHandle(ctx, app, args); err != nil {
			fmt.Println("ERROR:", err)
			os.Exit(1)
		}
	case "password.change":
		if err := passwordChangeHandle(ctx, app, args); err != nil {
			fmt.Println("ERROR:", err)
			os.Exit(1)
		}
	case "password.send":
		if err := passwordSendHandle(ctx, app, args); err != nil {
			fmt.Println("ERROR:", err)
			os.Exit(1)
		}
	default:
		fmt.Println("Missing argument, try 'account help'.")
	}
}

// getPasswordForCallsign gets the password for the specified callsign
// It tries the configured SecureLoginPassword first, then prompts if not available
func getPasswordForCallsign(ctx context.Context, a *app.App, callsign string) string {
	password := a.Config().SecureLoginPassword
	if password != "" {
		return password
	}

	select {
	case <-ctx.Done():
		return ""
	case resp := <-a.PromptHub().Prompt(ctx, time.Minute, app.PromptKindPassword, "Enter account password for "+callsign):
		if resp.Err != nil {
			log.Printf("Password prompt error: %v", resp.Err)
			return ""
		}
		return resp.Value
	}
}

func passwordRecoveryEmailHandle(ctx context.Context, a *app.App, args []string) error {
	mycall := a.Options().MyCall
	password := getPasswordForCallsign(ctx, a, mycall)

	arg, _ := shiftArgs(args)
	if arg != "" {
		if err := cmsapi.PasswordRecoveryEmailSet(ctx, mycall, password, arg); err != nil {
			return fmt.Errorf("failed to set value: %w", err)
		}
	}
	email, err := cmsapi.PasswordRecoveryEmailGet(ctx, mycall, password)
	switch {
	case err != nil:
		return fmt.Errorf("failed to get value: %w", err)
	case strings.TrimSpace(email) == "":
		email = "[not set]"
	}
	fmt.Println(email)
	return nil
}

func passwordChangeHandle(ctx context.Context, a *app.App, args []string) error {
	newPassword, _ := shiftArgs(args)
	if newPassword == "" {
		return fmt.Errorf("missing new password")
	}
	if n := len(newPassword); n < cmsapi.PasswordMinLength || n > cmsapi.PasswordMaxLength {
		return fmt.Errorf("password must be %d-%d characters (got %d)",
			cmsapi.PasswordMinLength, cmsapi.PasswordMaxLength, n)
	}

	mycall := a.Options().MyCall
	oldPassword := getPasswordForCallsign(ctx, a, mycall)
	if oldPassword == "" {
		return fmt.Errorf("current password unavailable")
	}
	if err := cmsapi.PasswordChange(ctx, mycall, oldPassword, newPassword); err != nil {
		return fmt.Errorf("failed to change password: %w", err)
	}

	// The remote password has changed, so a stale value in the config would
	// lock the user out of their own client. Update it, but don't treat a
	// write failure as fatal - the change itself already succeeded.
	config := a.Config()
	config.SecureLoginPassword = newPassword
	if err := app.WriteConfig(config, a.Options().ConfigPath); err != nil {
		fmt.Println("Password changed, but writing it to the config failed:", err)
		fmt.Println("Set secure_login_password manually before your next connection.")
		return nil
	}
	fmt.Println("Password changed and written to config.")
	return nil
}

func passwordSendHandle(ctx context.Context, a *app.App, _ []string) error {
	mycall := a.Options().MyCall
	if err := cmsapi.PasswordSend(ctx, mycall); err != nil {
		return fmt.Errorf("failed to send password: %w", err)
	}
	fmt.Println("Password sent to the account's recovery address.")
	return nil
}
