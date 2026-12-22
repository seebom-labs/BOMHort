package main

import (
	"log"
	"regexp"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/imageid"
	"github.com/seebom-labs/bomhort/backend/internal/sanitize"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

// ownership carries the three orthogonal dimensions (#131 cluster, #138
// namespace, #57 project) from an ingestion job onto the rows produced for it.
//
// This exists so the copy happens in one place instead of six. Each data table
// is written by a different part of processSBOMJob, and a single forgotten
// assignment produces rows that are silently DEFAULT ” — indistinguishable
// from "genuinely unassigned" and only fixable by re-ingesting. Centralising it
// makes that class of bug a compile-or-test failure rather than a data one.
type ownership struct {
	cluster             string
	namespace           string
	project             string
	workloadKind        string
	workloadName        string
	workloadUID         string
	producerIdentifiers map[string]string
	// tags (#357) ride along on the same carrier because they arrive from the
	// same place -- the job -- but they are stamped onto the sboms row only.
	// The derived tables reach tags by joining on sbom_id, so denormalising an
	// Array column onto every row of every table would multiply storage for a
	// value that never varies within one document.
	tags []string
	// parent is an explicit parent assignment (bucket config, path layout,
	// ?parent=). Like tags it lives on the sboms row only: the parent is
	// resolved per project at query time, never per finding.
	parent string
	origin string
	// uploadedBy (#456) records which named API key uploaded the document.
	// Carried on sboms only.
	uploadedBy string
}

// ownershipOf reads the dimensions assigned to a job by the ingestion watcher
// (or the upload endpoint).
func ownershipOf(job models.IngestionJob) ownership {
	project := job.Project
	if project == "" && job.WorkloadName != "" {
		project = job.WorkloadName
	}
	return ownership{
		cluster:      job.Cluster,
		namespace:    job.Namespace,
		project:      project,
		workloadKind: job.WorkloadKind,
		workloadName: job.WorkloadName,
		workloadUID:  job.WorkloadUID,
		tags:         job.Tags,
		parent:       job.Parent,
		origin:       job.Origin,
		uploadedBy:   job.UploadedBy,
	}
}

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

	recognizedWorkloadKinds = map[string]string{
		"deployment":            "Deployment",
		"daemonset":             "DaemonSet",
		"statefulset":           "StatefulSet",
		"job":                   "Job",
		"cronjob":               "CronJob",
		"pod":                   "Pod",
		"replicaset":            "ReplicaSet",
		"replicationcontroller": "ReplicationController",
		"rollout":               "Rollout",
	}
)

// withProducerIdentifiers fills empty cluster/namespace/project and workload
// identity dimensions from document-extracted producer identifiers (#461).
// Explicit job/config values always win; conflicts are logged at warning level.
func (o ownership) withProducerIdentifiers(ids map[string]string) ownership {
	if len(ids) == 0 {
		return o
	}
	o.producerIdentifiers = make(map[string]string, len(ids))
	for key, value := range ids {
		valid := validProducerIdentifier(value)
		if key == "image" {
			valid = imageid.ValidRefPrefix(value) && sanitize.LogParamLimit(value, 0) == value
		}
		if !valid {
			log.Printf("  WARNING: ignoring invalid provenance identifier %q", sanitize.LogParamLimit(key, 200))
			continue
		}
		o.producerIdentifiers[key] = value
	}
	ids = o.producerIdentifiers
	o.cluster = mergeOwnershipDim("k8s_cluster", "cluster", o.cluster, ids["k8s_cluster"])
	o.namespace = mergeOwnershipDim("k8s_namespace", "namespace", o.namespace, ids["k8s_namespace"])
	if kind := recognizedWorkloadKinds[strings.ToLower(strings.TrimSpace(ids["k8s_workload_kind"]))]; kind != "" {
		o.workloadKind = mergeOwnershipDim("k8s_workload_kind", "workload_kind", o.workloadKind, kind)
	}
	o.workloadName = mergeOwnershipDim("k8s_workload_name", "workload_name", o.workloadName, ids["k8s_workload_name"])
	if uid := strings.TrimSpace(ids["k8s_workload_uid"]); uuidPattern.MatchString(uid) {
		o.workloadUID = mergeOwnershipDim("k8s_workload_uid", "workload_uid", o.workloadUID, uid)
	}
	if o.project == "" && o.workloadName != "" {
		o.project = o.workloadName
	}
	return o
}

func mergeOwnershipDim(srcKey, dimName, explicit, extracted string) string {
	// Reject values with control characters or exceeding 200 bytes so
	// document-derived dimensions match api-gateway detail/filter limits.
	if !validProducerIdentifier(extracted) {
		return explicit
	}
	if explicit == "" {
		return extracted
	}
	if explicit != extracted {
		log.Printf("  WARNING: provenance %s=%q conflicts with explicit %s=%q (explicit wins)",
			srcKey, sanitize.LogParamLimit(extracted, 0), dimName, sanitize.LogParamLimit(explicit, 0))
	}
	return explicit
}

func validProducerIdentifier(value string) bool {
	return value != "" && len(value) <= 200 && sanitize.LogParamLimit(value, 200) == value
}

func (o ownership) applySBOM(m *models.SBOM) {
	m.Cluster, m.Namespace, m.Project = o.cluster, o.namespace, o.project
	m.WorkloadKind = o.workloadKind
	m.WorkloadName = o.workloadName
	m.WorkloadUID = o.workloadUID
	m.ProducerIdentifiers = o.producerIdentifiers
	m.Tags = o.tags
	m.Parent = o.parent
	m.Origin = o.origin
	m.UploadedBy = o.uploadedBy
}

func (o ownership) applyPackages(m *models.SBOMPackages) {
	m.Cluster, m.Namespace, m.Project = o.cluster, o.namespace, o.project
}

func (o ownership) applyVulnerability(m *models.Vulnerability) {
	m.Cluster, m.Namespace, m.Project = o.cluster, o.namespace, o.project
}

func (o ownership) applyLicenseCompliance(m *models.LicenseCompliance) {
	m.Cluster, m.Namespace, m.Project = o.cluster, o.namespace, o.project
}

func (o ownership) applyStoredDocument(m *models.StoredDocument) {
	m.Cluster, m.Namespace, m.Project = o.cluster, o.namespace, o.project
}

// applyVEXStatements stamps every statement in a parsed VEX document.
// The VEX parser only sees the document, never the job, so without this the
// rows land unattributed — which is exactly what happened to `cluster` between
// #131 and #138.
func (o ownership) applyVEXStatements(stmts []models.VEXStatement) {
	for i := range stmts {
		o.applyVEXStatement(&stmts[i])
	}
}

func (o ownership) applyVEXStatement(m *models.VEXStatement) {
	m.Cluster, m.Namespace, m.Project = o.cluster, o.namespace, o.project
}
