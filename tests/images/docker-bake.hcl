// The three images, built from the cache the release job filled.
//
// Only the pull-request path uses this: nothing was published, so the smoke test
// needs local images, and rebuilding what the job before it already compiled
// would double the slowest part of the run. `cache-from` with the same scopes
// turns that into a load.
group "default" {
  targets = ["gateway", "api", "console"]
}

target "_common" {
  context = "../.."
  platforms = ["linux/amd64"]
}

target "gateway" {
  inherits   = ["_common"]
  dockerfile = "gateway.dockerfile"
  tags       = ["confidential-s3-gateway:local"]
  cache-from = ["type=gha,scope=gateway"]
}

target "api" {
  inherits   = ["_common"]
  dockerfile = "api.dockerfile"
  tags       = ["confidential-s3-api:local"]
  cache-from = ["type=gha,scope=api"]
}

target "console" {
  inherits   = ["_common"]
  dockerfile = "console.dockerfile"
  tags       = ["confidential-s3-console:local"]
  cache-from = ["type=gha,scope=console"]
}
