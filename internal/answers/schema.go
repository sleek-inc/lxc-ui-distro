// Package answers reads the install answers.
//
// Every input the installer needs is one field of a single schema. A field is
// taken from the first source that has it: cloud-init user-data (provider
// metadata or a NoCloud seed), then the user-data file on the stick's CIDATA
// partition, then an interactive prompt. All answers live under the top-level
// "lxcui:" key of a #cloud-config document; nothing else in the document is
// read, so users and keys a cloud provider injects through its own metadata
// never reach the installed system.
package answers

// Kind is the YAML shape a field must have.
type Kind int

const (
	// String is a scalar read as text.
	String Kind = iota
	// SecretKind is a scalar that is never printed or logged. The value
	// "prompt" asks for it at the console, even in an unattended install.
	SecretKind
	// Bool is a scalar: true/false, on/off or yes/no.
	Bool
	// List is a sequence of scalars.
	List
)

// Field is one answer.
type Field struct {
	// Path is the dotted key under "lxcui:", such as "console.hostname".
	Path string
	Kind Kind
	// Group names fields that are taken together from one source. A
	// static network split between two files would describe no network.
	// Empty means the field merges on its own.
	Group string
	// Required fields with no value in any source are asked for in
	// interactive mode and stop an unattended install.
	Required bool
	// Default is used when no source has the field and it is not required.
	Default string
	// Prompt is the question asked at the console.
	Prompt string
	// Help is shown under the prompt.
	Help string
}

// PromptValue, as the value of a Secret field, means: ask at the console.
const PromptValue = "prompt"

// Fields is the schema, in the order the interactive installer asks.
var Fields = []Field{
	{Path: "console.hostname", Kind: String, Required: true,
		Prompt: "Console hostname (for example lxc.example.com)",
		Help:   "A name in a zone on your Cloudflare account, with no DNS record yet."},
	{Path: "console.admin_email", Kind: String, Required: true,
		Prompt: "First admin's email",
		Help:   "Allowed through Cloudflare Access to the console."},
	{Path: "console.cloudflare_token", Kind: SecretKind, Required: true,
		Prompt: "Cloudflare API token (input hidden)",
		Help: "Used once at first boot and stored nowhere. Permissions: Account - Cloudflare Tunnel Edit; " +
			"Access: Apps and Policies Edit; Access: Organizations, Identity Providers, and Groups Read. " +
			"Zone - Zone Read; DNS Edit."},
	{Path: "hostname", Kind: String, Required: true,
		Prompt: "Machine hostname (one label, for example lab01)"},
	{Path: "admin.user", Kind: String, Required: true,
		Prompt: "Admin user name",
		Help:   "Logs in over SSH with keys only and gets passwordless sudo. Not root, lxcui or cloudflared."},
	{Path: "admin.ssh_authorized_keys", Kind: List, Required: true,
		Prompt: "Admin SSH public key (ssh-mldsa44-ed25519), one per line, empty line to finish",
		Help:   "Only ssh-mldsa44-ed25519 keys are accepted. Generate one with OpenSSH 10.6 or newer: ssh-keygen -t mldsa44-ed25519"},
	{Path: "tailscale.auth_key", Kind: SecretKind, Required: true,
		Prompt: "Tailscale auth key (input hidden)",
		Help: "Use a tagged, non-ephemeral key. Tagged devices start with key expiry disabled; otherwise " +
			"disable key expiry for this machine in the Tailscale admin console, or SSH over the tailnet stops after 180 days."},
	{Path: "disk", Kind: String, Default: "auto",
		Prompt: "Target disk"},
	{Path: "luks_passphrase", Kind: SecretKind, Default: PromptValue,
		Prompt: "Disk encryption passphrase (input hidden)"},
	{Path: "unlock.tpm_pin", Kind: SecretKind,
		Prompt: "TPM PIN (input hidden, empty for none)"},
	{Path: "network.mode", Kind: String, Group: "network", Default: "dhcp",
		Prompt: "Network: dhcp or static"},
	{Path: "network.interface", Kind: String, Group: "network"},
	{Path: "network.address", Kind: String, Group: "network",
		Prompt: "Static address with prefix (for example 192.168.1.20/24)"},
	{Path: "network.gateway", Kind: String, Group: "network",
		Prompt: "Gateway"},
	{Path: "network.dns", Kind: List, Group: "network",
		Prompt: "DNS server, one per line, empty line to finish"},
	{Path: "timezone", Kind: String, Default: "UTC"},
	{Path: "updates.arch", Kind: Bool, Group: "updates", Default: "off"},
	{Path: "updates.tailscale", Kind: Bool, Group: "updates", Default: "off"},
	{Path: "updates.cloudflared", Kind: Bool, Group: "updates", Default: "off"},
	{Path: "updates.lxc_ui", Kind: Bool, Group: "updates", Default: "off"},
	{Path: "updates.distro", Kind: Bool, Group: "updates", Default: "off"},
	{Path: "updates.window", Kind: String, Group: "updates", Default: "Sun 03:00"},
	{Path: "updates.reboot", Kind: String, Group: "updates", Default: "never"},
}

// fieldByPath indexes Fields.
var fieldByPath = func() map[string]Field {
	m := make(map[string]Field, len(Fields))
	for _, f := range Fields {
		m[f.Path] = f
	}
	return m
}()

// branches are the keys that hold other keys, such as "console".
var branches = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range Fields {
		for i := 0; i < len(f.Path); i++ {
			if f.Path[i] == '.' {
				m[f.Path[:i]] = true
			}
		}
	}
	return m
}()

// Lookup returns the field at path.
func Lookup(path string) (Field, bool) {
	f, ok := fieldByPath[path]
	return f, ok
}
