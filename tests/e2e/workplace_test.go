//go:build e2e

package e2e

import (
	"time"

	"github.com/Weichwolf/ocean/tests/e2e/internal/harness"
)

func workplaceSteps(options labOptions) []harness.Step {
	tenants := regional(options, "workplace-tenants", "verify_workplace_tenants.py",
		[]string{"WORKPLACE-64"}, []string{"workplace-tenants.json"})
	directory := regional(options, "workplace-directory", "verify_workplace_tenants.py",
		[]string{"WORKPLACE-65"}, []string{"workplace-directory.json"}, "--directory")
	debian := regional(options, "workplace-debian", "verify_workplace_debian.py",
		[]string{"WORKPLACE-66"}, []string{"workplace-debian.json"})
	core := regional(options, "workplace-windows-core", "verify_workplace_windows_core.py",
		[]string{"WORKPLACE-67"}, []string{"workplace-windows-core.json"})
	core.Timeout = 35 * time.Minute
	desktops := regional(options, "workplace-desktop-placement", "verify_workplace_desktop_placement.py",
		[]string{"WORKPLACE-68"}, []string{"workplace-desktop-placement.json"})
	desktops.Timeout = 24 * time.Minute
	web := regional(options, "workplace-web-sso", "verify_workplace_web_sso.py",
		[]string{"WORKPLACE-69"}, []string{"workplace-web-sso.json"})
	files := regional(options, "workplace-personal-shares", "verify_workplace_files.py",
		[]string{"WORKPLACE-70"}, []string{"workplace-files.json"})
	interactive := regional(options, "workplace-desktop-smb", "verify_workplace_desktop_smb.py",
		[]string{"WORKPLACE-71"}, []string{"workplace-desktop-smb.json"})
	policy := regional(options, "workplace-live-access", "verify_workplace_live_access.py",
		[]string{"WORKPLACE-72"}, []string{"workplace-live-access.json"})
	recovery := regional(options, "workplace-recovery", "verify_workplace_recovery.py",
		[]string{"WORKPLACE-73"}, []string{"workplace-recovery.json"})
	cleanup := regional(options, "workplace-cleanup", "verify_workplace_cleanup.py",
		[]string{"WORKPLACE-74"}, []string{"workplace-cleanup.json", "workplace-measurements.md",
			"workplace-measurements.tsv", "workplace-versions.tsv"})
	steps := []harness.Step{tenants, directory, debian, core, desktops, web, files, interactive, policy, recovery, cleanup}
	for i := range steps {
		steps[i].LabProfile = "workplace"
	}
	return steps
}
