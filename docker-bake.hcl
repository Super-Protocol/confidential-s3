// The three images, as one build.
//
// `release-images.yml` uses it on the pull-request path, where nothing is
// published and the smoke test therefore needs local images: `cache-from` with
// the scopes the release job filled turns that into a load rather than a second
// compile of the same sources.
//
// At the repository root deliberately. Bake resolves `context` and `dockerfile`
// relative to the file it read them from, so a copy of this under `tests/` would
// name every path twice over — and get it wrong once.
//
//   docker buildx bake --load
//   docker buildx bake gateway --load
group "default" {
  targets = ["gateway", "api", "console"]
}

target "_common" {
  context   = "."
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
