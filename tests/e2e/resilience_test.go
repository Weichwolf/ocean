//go:build e2e

package e2e

import (
	"os/exec"
	"path/filepath"
	"time"

	"github.com/Weichwolf/ocean/tests/e2e/internal/harness"
)

func resilienceSteps(options labOptions) []harness.Step {
	qualification := regional(options, "development-resilience", "verify_qualification_resilience.py", []string{"PROD-01"},
		[]string{"qualification-resilience.json", "qualification-resilience-measurements.tsv", "storage-recovery-data.log"},
		"--etcd-archive", options.backup, "--package", options.packageDeb, "--rack-report", options.rackQualification)
	qualification.Timeout = 30 * time.Minute
	qualification = requireFile(qualification, options.backup, "OCEAN_E2E_ETCD_ARCHIVE")
	qualification = requireFile(qualification, options.packageDeb, "OCEAN_E2E_PACKAGE")
	qualification = requireDirectory(qualification, options.rackQualification, "OCEAN_E2E_RACK_QUALIFICATION")
	restore := regional(options, "independent-restore", "verify_storage_mounts.py", []string{"HA-04"},
		[]string{"storage-recovery.json", "storage-recovery-data.log"}, "--observer", "farm-1-node-03", "--restore-from-backups", options.backup)
	restore = requireFile(restore, options.backup, "OCEAN_E2E_ETCD_ARCHIVE")
	geoQuorums := probe("geo-kvm-expansion", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_quorums.py",
		[]string{"FED-04"}, []string{"geo-quorums.json"}, "--package", options.packageDeb)
	// This probe grows the running topology and owns the gateway stop and restart.
	geoQuorums.LabState = ""
	geoQuorums = requireFile(geoQuorums, options.packageDeb, "OCEAN_E2E_PACKAGE")
	geoMesh := probe("geo-kvm-mesh", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_kvm_mesh.py",
		[]string{"FED-05"}, []string{"geo-kvm-mesh.json"}, "--profile", options.geoTopology)
	geoMesh.LabProfile = options.geoTopology
	geoMesh.Timeout = 18 * time.Minute
	geoContinuity := probe("geo-continuity", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_continuity.py",
		[]string{"PROFILE-04"}, []string{"geo-continuity.json"}, "--package", options.packageDeb)
	// This probe owns the topology transition and restores guests after each fault.
	geoContinuity.LabState = ""
	geoContinuity.Timeout = 22 * time.Minute
	geoContinuity = requireFile(geoContinuity, options.packageDeb, "OCEAN_E2E_PACKAGE")
	geoPlacement := probe("geo-placement-target", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_placements.py",
		[]string{"FED-06"}, []string{"geo-placement.json"})
	geoPlacement.LabProfile = "geo-4x4"
	geoARM := probe("geo-arm-replica-set", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_replica_sets.py",
		[]string{"FED-07"}, []string{"geo-replica-sets.json"})
	geoARM.LabProfile = "geo-4x4"
	geoRecovery := probe("geo-recovery-authority", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_recovery_authority.py",
		[]string{"FED-08"}, []string{"geo-recovery-authority.json"})
	geoRecovery.LabProfile = "geo-4x4"
	geoCheckpoint := probe("geo-checkpoint", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_checkpoint.py",
		[]string{"FED-09"}, []string{"geo-checkpoint.json", "geo-checkpoint-measurements.tsv"},
		"--source-storage", options.geoSource, "--target-storage", options.geoTarget)
	geoCheckpoint = requireDirectory(geoCheckpoint, options.geoSource, "OCEAN_E2E_GEO_SOURCE_STORAGE")
	geoCheckpoint = requireDirectory(geoCheckpoint, options.geoTarget, "OCEAN_E2E_GEO_TARGET_STORAGE")
	geoWriter := probe("geo-writer-recovery", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_checkpoint.py",
		[]string{"FED-10"}, []string{"geo-writer-recovery.json", "geo-writer-recovery-measurements.tsv"},
		"--source-storage", options.geoSource, "--target-storage", options.geoTarget, "--source-profile", options.geoSourceProfile)
	geoWriter = requireDirectory(geoWriter, options.geoSource, "OCEAN_E2E_GEO_SOURCE_STORAGE")
	geoWriter = requireDirectory(geoWriter, options.geoTarget, "OCEAN_E2E_GEO_TARGET_STORAGE")
	geoWriter = requireFile(geoWriter, options.geoSourceProfile, "OCEAN_E2E_GEO_SOURCE_PROFILE")
	geoSite := probe("geo-site-recovery", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_site_recovery.py",
		[]string{"PROFILE-05"}, []string{"geo-site-recovery.json", "geo-site-recovery-measurements.tsv"})
	geoSite.LabProfile = "geo-recovery-4x4"
	geoSite.Timeout = 15 * time.Minute
	geoAutoscale := probe("geo-autoscale", options.geo, "OCEAN_E2E_GEO_STATE", "verify_geo_autoscale.py",
		[]string{"PROFILE-06"}, []string{"geo-autoscale.json"}, "--package", options.packageDeb)
	geoAutoscale.LabProfile = "geo-4x4"
	geoAutoscale = requireFile(geoAutoscale, options.packageDeb, "OCEAN_E2E_PACKAGE")
	return []harness.Step{
		qualification,
		regional(options, "local-replicas", "verify_replica_sets.py", []string{"SCALE-01", "HA-01"}, []string{"replica-sets.json"}),
		regional(options, "partition-and-writer-fence", "verify_storage_mounts.py", []string{"HA-01", "HA-02"},
			[]string{"storage-fencing.json"}, "--fence"),
		regional(options, "workload-quorum-loss", "verify_workload_quorum.py", []string{"HA-03"}, []string{"workload-quorum.json"}),
		regional(options, "region-failover", "verify_region.py", []string{"HA-05", "HA-06"}, []string{"region-failover.json"}, "--profile", "lab/profiles/storage-ha.yaml", "--cli"),
		restore,
		farmPairingStep(options.evidence, false),
		farmPairingStep(options.evidence, true),
		geoIngressStep(options.evidence),
		geoQuorums,
		geoMesh,
		geoContinuity,
		geoPlacement,
		geoARM,
		geoRecovery,
		geoCheckpoint,
		geoWriter,
		geoSite,
		geoAutoscale,
	}
}

func farmPairingStep(evidence string, routing bool) harness.Step {
	name, id, filename := "wireguard-farm-pairing", "FED-01", "farm-pairing.json"
	if routing {
		name, id, filename = "wireguard-farm-routing", "FED-02", "farm-routing.json"
	}
	output := filepath.Join(evidence, filename)
	step := harness.Step{
		Name: name, Cases: []string{id}, Timeout: 3 * time.Minute,
		Command:  []string{"unshare", "-Urn", "--", "python3", "-B", "lab/verify_farm_pairing.py", "--output", output},
		Evidence: []harness.EvidenceSource{{Name: filename, Path: output}},
	}
	addFederationTool(&step, "--etcd", "OCEAN_E2E_ETCD_BINARY", "etcd")
	addFederationTool(&step, "--etcdctl", "OCEAN_E2E_ETCDCTL_BINARY", "etcdctl")
	addFederationTool(&step, "", "", "ping")
	addWireGuardTools(&step)
	if routing {
		addBirdTools(&step)
	}
	return step
}

func geoIngressStep(evidence string) harness.Step {
	const filename = "geo-ingress.json"
	output := filepath.Join(evidence, filename)
	step := harness.Step{
		Name: "geo-https-ingress", Cases: []string{"FED-03"}, Timeout: time.Minute,
		Command:  []string{"unshare", "-Urn", "--", "python3", "-B", "lab/verify_geo_ingress.py", "--output", output},
		Evidence: []harness.EvidenceSource{{Name: filename, Path: output}},
	}
	addWireGuardTools(&step)
	addBirdTools(&step)
	addFederationTool(&step, "--haproxy", "OCEAN_E2E_HAPROXY_BINARY", "/usr/sbin/haproxy")
	return step
}

func addWireGuardTools(step *harness.Step) {
	addFederationTool(step, "--wg", "OCEAN_E2E_WG_BINARY", "wg")
	addFederationTool(step, "--dnsmasq", "OCEAN_E2E_DNSMASQ_BINARY", "/usr/sbin/dnsmasq")
	for _, name := range []string{"unshare", "nsenter", "ip", "openssl", "curl", "dig", "python3"} {
		addFederationTool(step, "", "", name)
	}
}

func addBirdTools(step *harness.Step) {
	bird := addFederationTool(step, "--bird", "OCEAN_E2E_BIRD_BINARY", "/usr/sbin/bird")
	addFederationTool(step, "--birdc", "OCEAN_E2E_BIRDC_BINARY", filepath.Join(filepath.Dir(bird), "birdc"))
	addFederationTool(step, "", "", "/usr/sbin/sysctl")
}

func addFederationTool(step *harness.Step, option, variable, name string) string {
	command := name
	if variable != "" {
		command = envOr(variable, name)
	}
	path, err := exec.LookPath(command)
	if err != nil && step.BlockedReason == "" {
		step.BlockedReason = "Install " + name + " for the federation probe."
		if variable != "" {
			step.BlockedReason = "Install " + name + " or provide " + variable + "."
		}
	}
	if option != "" {
		step.Command = append(step.Command, option, path)
	}
	return path
}
