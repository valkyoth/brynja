"""Vocabulary and closed sets for the cryptographic API-profile register."""

import re

MILESTONE = "0.24.15"
PROFILE_KEYS = {
    "kind",
    "secret_template",
    "required",
    "forbidden",
    "caller_owned",
    "not_applicable",
    "optional_isolated",
    "internal_only",
    "operations",
    "consumers",
}
OPERATION_KEYS = {
    "output_classification", "partial_failure_policy", "verification",
}
BUCKETS = {
    "required": "required",
    "forbidden": "forbidden",
    "caller_owned": "caller-owned",
    "not_applicable": "not-applicable",
    "optional_isolated": "optional-isolated",
    "internal_only": "internal-only",
}
LIFECYCLE_EDGES = (
    "creation",
    "success",
    "error",
    "cancellation",
    "replacement",
    "rekey",
    "failed-construction",
    "recoverable-unwind",
    "drop",
)
RESIDUALS = (
    "mem-forget",
    "process-abort",
    "forced-termination",
    "power-loss",
    "register-copies",
    "cpu-caches",
    "compiler-created-copies",
    "crash-dumps",
    "suspend-images",
    "os-swap-and-paging",
    "dma-visible-copies",
    "physical-memory-remanence",
)
REJECTIONS = (
    "copy-secret-state",
    "clone-secret-state",
    "format-secret-state",
    "serialize-secret-state",
    "raw-secret-state-access",
    "snapshot-secret-state",
    "reset-secret-into-ordinary-state",
    "downstream-hardened-marker-implementation",
    "downstream-hardened-marker-forgery",
    "optional-only-core-cleanup",
    "partial-secret-output-without-clearing",
    "unreviewed-secret-accelerated-backend",
    "implicit-secret-output-declassification",
    "unsafe-convenience-api",
    "nonstandard-convenience-api",
)
HASH = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"(?:H?[0-9]+\.[0-9]+(?:\.[0-9]+)?)")
