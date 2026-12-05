// Package hw detects the firmware and security hardware the install depends
// on: UEFI, the Secure Boot state and a TPM 2.0.
package hw

import (
	"os"
	"path/filepath"
	"strings"
)

// globalVar is the EFI global variable GUID.
const globalVar = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// Info is what the machine has.
type Info struct {
	UEFI bool
	// SecureBoot is true when the firmware enforces Secure Boot.
	SecureBoot bool
	// SetupMode is true when the firmware accepts new Secure Boot keys
	// without a signature, which is what enrolling our own keys needs.
	SetupMode bool
	TPM2      bool
}

// Detect reads sysfs under root ("/" on a real machine).
func Detect(root string) Info {
	var i Info
	if fi, err := os.Stat(filepath.Join(root, "sys/firmware/efi")); err == nil && fi.IsDir() {
		i.UEFI = true
		i.SecureBoot = efiBool(root, "SecureBoot")
		i.SetupMode = efiBool(root, "SetupMode")
	}
	if b, err := os.ReadFile(filepath.Join(root, "sys/class/tpm/tpm0/tpm_version_major")); err == nil && strings.TrimSpace(string(b)) == "2" {
		i.TPM2 = true
	}
	return i
}

// efiBool reads a one-byte EFI variable; sysfs prefixes the value with four
// bytes of attributes.
func efiBool(root, name string) bool {
	b, err := os.ReadFile(filepath.Join(root, "sys/firmware/efi/efivars", name+"-"+globalVar))
	return err == nil && len(b) >= 5 && b[4] == 1
}

// SecureBootPlan says what the installer will do about Secure Boot.
type SecureBootPlan int

const (
	// SBUnavailable: no UEFI, so the installed system cannot boot.
	SBUnavailable SecureBootPlan = iota
	// SBEnroll: Secure Boot is in setup mode; our own keys are enrolled.
	SBEnroll
	// SBOff: Secure Boot is off; install with a warning.
	SBOff
	// SBLocked: Secure Boot is on with someone else's keys and not in
	// setup mode, so our UKI would not boot.
	SBLocked
)

// Plan decides the Secure Boot path. Setup mode wins over the SecureBoot
// variable, which firmware reports as 0 while in setup mode.
func (i Info) Plan() SecureBootPlan {
	switch {
	case !i.UEFI:
		return SBUnavailable
	case i.SetupMode:
		return SBEnroll
	case i.SecureBoot:
		return SBLocked
	default:
		return SBOff
	}
}
