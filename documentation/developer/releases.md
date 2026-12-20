# GitHub and Maven Central releases

Push `release@x.y.z` (for example `release@1.2.3`) to run the GitHub release workflow.
Every Java publication uses this version and group `org.egothor`; artifact IDs remain
`ZeroEcho-app`, `ZeroEcho-ext`, `ZeroEcho-lib`, `ZeroEcho-pki`
and `ZeroEcho-pki-server`. The internal `api-spec` generator remains part of
the build and Javadoc checks but is excluded from Maven Central publication. Development builds retain `0.0.0-LOCAL`.
Conflux resolves exclusively from Maven Central at version `1.1.5`.

The repository owner configures these GitHub Actions secrets:

- `CENTRAL_BEARER_TOKEN`: the complete bearer value generated from a Central Portal user token.
  Its account must own the verified `org.egothor` namespace.
- `MAVEN_SIGNING_KEY`: ASCII-armored private PGP key; its public key must be available
  to Maven Central validators.
- `MAVEN_SIGNING_PASSWORD`: the private key passphrase.

The workflow uses Java 25, runs `clean check`, strict Javadoc and license validation,
then stages five signed publications locally. Each contains the JAR, sources JAR,
Javadoc JAR, POM and detached signatures. Binary artifacts use BSD 3-Clause terms;
sources use BSD 4-Clause terms. The Central bundle includes artifact MD5/SHA1
checksums and excludes Gradle/Maven metadata and signature checksums.
The ZIP is retained as a workflow artifact before uploading through the Central
Publisher API using `AUTOMATIC`. The deployment UUID is recorded in the workflow summary. Once Central accepts the
upload, the workflow creates the GitHub release with application TAR/ZIP
distributions. Central validation and publication continue asynchronously; the
GitHub release does not imply that the packages are already available on Central.
Automatic publication is irreversible. Inspect the deployment UUID in Central
Portal for its final result and before retrying if validation later fails;
do not blindly upload the same immutable version again.

## Prepare a local release bundle

Use local staging to inspect the artifacts before publishing. Set the signing
environment variables listed above to a disposable signing identity for a local
trial, and run from the repository root with JDK 25:

```sh
./gradlew check javadoc
python3 -m unittest discover -s tools -p 'test_prepare_central_bundle.py'
./gradlew publishMavenJavaPublicationToCentralBundleRepository -PreleaseVersion=1.2.3
python3 tools/prepare_central_bundle.py --repository build/central-repository --output build/central-bundle.zip --version 1.2.3
```

Replace `1.2.3` consistently with the intended release version. Inspect
`build/central-bundle.zip` for all five publications, sources, Javadoc, POMs and
signatures. Local staging does not upload to a remote publishing repository.

## Publish and recover from a failed release

After the release is approved, push the corresponding `release@x.y.z` tag.
Observe the GitHub workflow and the retained Central deployment UUID. Confirm
Central publication separately before directing consumers to the new version.

If Central rejects the upload, inspect the validation result for that deployment
before retrying. A published Central version cannot be overwritten or removed
through this workflow. Publish corrections under a new version and update the
GitHub release notes with the compatibility impact and required upgrade actions.

## Publish container images

The `Publish container images` workflow builds the three production `runtime`
targets (`linux/amd64`) and publishes them to:

- `ghcr.io/egothor/zeroecho-pki-server`
- `ghcr.io/egothor/zeroecho-pki-nginx`
- `ghcr.io/egothor/zeroecho-pki-cli`

Initially, run the workflow manually from the repository's **Actions → Publish
container images → Run workflow** screen. Select the source branch or tag and
enter `x.y.z` in the optional `version` field to publish that version of all three
images. Leave the field empty to generate a unique development-build tag.
The authenticated GitHub CLI accepts the same input:

```sh
gh workflow run container-images.yml --ref main -f version=1.2.3
gh run list --workflow container-images.yml
```

After selecting the run, use `gh run watch RUN_ID --exit-status` and inspect its
summary for all three image tags, digests and the source revision. Manual runs without
a version publish unique tags of the form `manual-<commit>-<run-id>-<attempt>`.
Manual runs with a version use that exact numeric image tag and Java build version.
All three images must be built successfully and the PKI CLI lifecycle smoke test
must pass before publication begins. If publication fails partway through,
confirm all package versions before announcing the release;
an unversioned manual retry uses a new tag. For every numeric version, a retry of the container
job retains any already published image whose OCI revision and version match the
publication. A conflicting existing tag or an unclassified registry failure stops
publication. A later automatic release of a manually published numeric version
must reference the same source commit to reuse the existing images.

The job grants `packages: write` and uses the ephemeral `GITHUB_TOKEN` for registry
login. It attaches OCI title, description, source repository, exact-commit
installation guide, version, revision and license labels. GitHub Packages uses
the source label to associate an image with its repository and displays package
metadata and pull commands. GHCR does not provide a Docker Hub-style editable
Markdown README field through the container push API; keep the linked installation
guide current. The package owner should check the first publication in the
GitHub organization Packages UI, grant this repository Actions access if needed,
and set all three packages to public if anonymous pull is intended. This is a package
visibility decision separate from workflow permissions.

After qualifying manual publication and installation, enable the repository
Actions variable `ZEROECHO_PUBLISH_RELEASE_IMAGES` with value `true`:

```sh
gh variable set ZEROECHO_PUBLISH_RELEASE_IMAGES --body true
```

Subsequent pushes of `release@x.y.z` run the existing release workflow. Its
container job calls the same publishing workflow after the GitHub release job
succeeds, and uses `x.y.z` for all three image tags and the Java build version. No
moving `latest` tag is published. Unset the variable to return to manual-only
publication:

```sh
gh variable delete ZEROECHO_PUBLISH_RELEASE_IMAGES
```

Distribution users choose a matching published pair in the
[container installation guide](../deployment/containers.md). Verify access to
all three packages and record their immutable digests before announcing a release.


The workflow attaches OCI source, exact revision, product version, build time,
binary license, vendor, image-specific description and revision-pinned
documentation metadata. All three images include their own runtime reference
and binary license. The OCI source metadata links GHCR packages to the repository.
The repository README includes a container package table linking directly to the individual
image references. The workflow summary also links to the revision-specific guides.

The [PKI CLI image](../deployment/image-pki-cli.md) is published alongside the
server and web console with the same version and revision. The container-images
workflow executes its actual one-shot CA, CSR and certificate issuance smoke
test before publishing any image, and verifies all three registry digests.
