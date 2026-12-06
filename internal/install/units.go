package install

import "strings"

// Unit is a systemd unit the distro ships.
type Unit struct {
	Name    string
	Content string
}

// Units returns the distro's own systemd units.
func Units() []Unit {
	return []Unit{
		{"lxcui-firstboot.service", `# Written by lxcui-install. Runs once, at the first boot of the installed
# system: Incus, the Cloudflare edge, Tailscale, the Claude Code kit and
# LXC UI's verify. It runs again at the next boot until it succeeds.
[Unit]
Description=LXC UI first boot
Wants=network-online.target
After=network-online.target systemd-resolved.service tailscaled.service incus.socket
ConditionPathExists=/etc/lxcui/firstboot.json

[Service]
Type=oneshot
RemainAfterExit=yes
LoadCredentialEncrypted=cf-token:/etc/credstore.encrypted/cf-token
LoadCredentialEncrypted=ts-authkey:/etc/credstore.encrypted/ts-authkey
# Only TPM installs without a PIN have it; a missing one is skipped.
ImportCredential=luks-firstboot
ExecStart=/usr/local/bin/lxcui-firstboot
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=30min

[Install]
WantedBy=multi-user.target
`},
		{"lxcui-mirrors.service", `# Written by lxcui-install. Re-probes the Arch mirrors and rewrites the
# mirrorlist with those that pass a hybrid post-quantum TLS handshake.
[Unit]
Description=Post-quantum Arch mirror probe
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/lxcui-mirrors
`},
		{"lxcui-mirrors.timer", `# Written by lxcui-install.
[Unit]
Description=Weekly post-quantum Arch mirror probe

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
`},
		{"lxcui-keyring.service", `# Written by lxcui-install. Fetches the newest keyring the offline root
# signed, checks both root signatures, and keeps it where lxc-uictl reads
# it, so a revoked release key stops being trusted even with updates off.
[Unit]
Description=Release keyring refresh
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/lxcui-keyring
`},
		{"lxcui-keyring.timer", `# Written by lxcui-install.
[Unit]
Description=Daily release keyring refresh

[Timer]
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
`},
		{"lxcui-update.service", `# Written by lxcui-install. One run of the opt-in updater: snapshot,
# update what is switched on, verify, and roll back on any failure.
[Unit]
Description=LXC UI opt-in updates
Wants=network-online.target
After=network-online.target
ConditionPathExists=/etc/lxcui/updates.json

[Service]
Type=oneshot
ExecStart=/usr/local/bin/lxcui-update run
TimeoutStartSec=3h
`},
	}
}

// OnCalendar turns an update window ("Sun 03:00", "daily 03:00") into a
// systemd calendar expression.
func OnCalendar(window string) string {
	day, hm, _ := strings.Cut(window, " ")
	if day == "daily" {
		return "*-*-* " + hm + ":00"
	}
	return day + " *-*-* " + hm + ":00"
}

// UpdateTimer runs the updater in the chosen window.
func UpdateTimer(window string) Unit {
	return Unit{"lxcui-update.timer", `# Written by lxcui-install from the answers' updates.window.
[Unit]
Description=LXC UI opt-in updates

[Timer]
OnCalendar=` + OnCalendar(window) + `
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
`}
}
