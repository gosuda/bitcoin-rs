This directory vendors the Kubernetes schemas that
`scripts/deploy-check.sh lint` validates the rendered chart against, so
lint does not depend on the schema CDN. Only the kinds the chart renders
are stored, in kubeconform strict layout:

    v1.33.0-standalone-strict/<kind>-<version>.json         (core group)
    v1.33.0-standalone-strict/<kind>-<group>-<version>.json (named groups)

ServiceMonitor is not stored: lint skips that kind because it is a
CustomResourceDefinition without an upstream standalone schema.

Refresh procedure. Kubeconform derives the schema subdirectory from the
`-kubernetes-version` value. When the pinned version in
`scripts/deploy-check.sh` (`kubeconform_version`) changes, rename or
recreate the versioned directory to match the new version, and remove
the old directory. Replace every file in it with the same names from

    https://raw.githubusercontent.com/yannh/kubernetes-json-schema/master/<version>-standalone-strict/

and rerun `./scripts/deploy-check.sh lint` with the schema CDN blocked.
Lint must pass, and a manifest with an added unknown field must still
fail. Do not use `-ignore-missing-schemas`: a missing schema must fail
lint instead of silently skipping validation.
