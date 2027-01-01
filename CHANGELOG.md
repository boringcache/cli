# Changelog

All notable changes to BoringCache CLI are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [1.61.0] - 2027-01-01

### Added

- Automatic CI mode now saves and restores the Pants named caches folder. It
  follows `PANTS_NAMED_CACHES_DIR`, `named_caches_dir` in the Pants
  configuration and `XDG_CACHE_HOME`, then uses Pants's default location. Shared
  Pants caching stays off for projects that use `resolver = "uv"`. Workflow
  migration also recognizes cache steps for this folder.
- `boringcache cargo --skip-local-target` runs one Cargo command without
  restoring or saving the local target snapshot configured by
  `[adapters.cargo.local-target-cache]`.

### Changed

- Shared key-cache proxies download objects larger than 256 MiB in several
  64 MiB parts at the same time and check the digest of the complete object.
- One very large object no longer lowers the number of other objects that
  download at the same time.
- Startup downloads limit the temporary disk space they use at once to a share
  of the free working disk.
- Saving objects of a small-object pack again reuses the stored pack instead of
  uploading a new one, unless most of that pack is no longer used. An object
  that was stored on its own stays on its own.
- Managed BuildKit uses `v0.35.2-bc.3`, which updates OpenTelemetry to 1.48.0.

### Fixed

- Saving some objects of a small-object pack again keeps their read history, so
  the next startup download still includes them.
- A save uploads a reused object again when storage removes it during the save.
  Before, the whole save could fail.
- A parallel download that switches to its fallback connection no longer erases
  the parts that other connections already wrote.
- A short burst of disk activity no longer keeps reducing parallel downloads
  until only one is left.

## [1.60.0] - 2026-12-30

### Added

- Automatic CI mode (`boringcache ci start` and `mode: ci`) now records
  per-tool negative-ROI observations by default using wall-clock blocking
  overhead and shared cross-runner history. Opting into enforcement
  (`BORINGCACHE_CI_ROI_GUARD_ENFORCE=1`) steps down a per-tool isolated policy
  ladder (`smaller_warm_set`, `demand_only`, `read_only`, and `bypass` with
  7-day probe recovery) and resets automatically on any positive run, config
  change, or `BORINGCACHE_CI_DISABLE_ROI_GUARD=1`.
- Automatic CI mode now supports Windows job tool-cache proxies with
  cross-platform graceful shutdown, monorepo subproject detection, automatic
  shim refresh for late-installed tools, and telemetry parity with named
  adapter commands.
- Shared key-cache proxies now negotiate BCB2 small-object packs for flushes
  with two or more small blobs (`<= 256 KiB`), grouping packs by workload
  locality with per-item zstd compression, signed manifests, and read-amplification
  telemetry, falling back to loose writes when an older server does not
  advertise pack support.
- Shared key-cache proxies now negotiate streaming zstd compression for files
  of at least 1 MiB when compression saves at least 10%, verifying stored and
  decompressed digests and falling back to uncompressed writes on older servers.
- Wrapped commands (`boringcache run`) and automatic CI jobs now detect when a
  restored archive directory was wiped or replaced by the build instead of
  reused, reporting `restored_unused` in the job cache summary.
- `boringcache onboard` detects Gradle/Maven Develocity Build Cache Node
  configurations and `@nx/s3-cache` / `nx-remotecache-s3` plugins and prints
  the matching migration guide link.
- Bazel execution log collection records per-spawn input component hashes
  without retaining raw arguments or paths, seeds a cold writer's top-level
  output digests for warm startup preloading, and adds Unix domain socket
  listener support to the local REAPI server.
- BuildKit, Turborepo, and Go session reports now attach DAG miss-frontier
  attribution and confidence metadata to unit evidence.

### Changed

- Updated managed tool recommendations and digests to `sccache 0.23.0`,
  `ccache-storage-http 1.0`, `mise 2026.12.21` (Bookworm base images),
  `Nx 24.2.1`, and `Turborepo 2.11.18`.
- Automatic CI mode defers command archive saves to `boringcache ci stop`,
  starts project-detected hosted job proxies with eager warmup, overlaps
  non-Cargo adapter shutdown with archive saves, and skips injecting `--load`
  on `docker buildx build --push` / `bake --push` builds.
- Archive restore now uses a reusable decoder pool with parallel settle
  verification; Xcode publish reuses `NativeCas` handles with parallel node
  uploads; Nix advertises `WantMassQuery: 1`, overlaps startup warmup with
  evaluation, and isolates `.narinfo` entries in BCB2 metadata packs.
- Automatic Cargo jobs warn once per job when `sccache` is missing on `PATH`
  or disabled by `CARGO_INCREMENTAL`.
- Managed BuildKit startup overlaps pulling a missing pinned builder image with
  lease, volume, and network setup.

### Removed

- Retired standalone Artifacts, Container Registry, and remote-run (`--remote`
  and workspace compute connection) commands so BoringCache focuses exclusively
  on shared build caching.

### Fixed

- Automatic job-level Bazel setup no longer backs off when `.bazelrc` defines
  `--remote_cache` or `--disk_cache` only inside opt-in `--config` stanzas.
- Automatic `gradle-modules`, `gradle-wrapper`, and `maven-repository` archives
  now resolve from the OS account home directory instead of `$HOME`, fixing
  restores in container jobs that override `HOME`.
- Automatic job tool-cache startup recognizes nested subdirectories inside a
  Git checkout.
- Restored archive reuse detection checks size and modification time alongside
  inode so recreated files on Linux are not miscounted as reused.
- Session bottleneck classification compares executed native unit time against
  wall-capped storage transfer time so builds dominated by executed work or
  misses are not mislabelled `cache_transport`.
- `boringcache ci trust`, automatic `mode: ci`, and adapter runs now explain
  which CI event or branch policy downgraded a brokered run to restore-only
  instead of reporting a missing credential.
- `boringcache cargo` shim invocations pass through to the real `cargo` binary
  on `PATH` when child processes clear `BORINGCACHE_CARGO_SHIM_DIR`.

### Security

- Managed BuildKit builds now require explicit `--allow security.insecure`
  before enabling privileged build steps.

## [1.59.0] - 2026-12-28

### Added

- `boringcache onboard --automatic` replaces all the caches in a job with one
  BoringCache step in `mode: ci`, which finds the tools itself. It covers
  several and mixed caches in one workflow: `actions/cache` steps for folders
  that a known tool owns, and the caches of the Go, Node.js, Python, Java, .NET,
  Gradle, uv, Rust, Ruby, Deno, pnpm, golangci-lint and Composer actions.
  Folders that no tool owns stay in the GitHub cache. This is a candidate:
  without the option, onboarding works as before.

- `boringcache ci start` also detects projects up to three folders below the
  checkout root, any Python project that uv installs, and the caches of
  golangci-lint, the Gradle wrapper, pre-commit and Playwright.

- Onboarding can add `id-token: write` to a job when the workflow has a one-line
  `permissions` value such as `read-all`, and to more jobs that use common
  third-party actions.

- Automatic mode (`boringcache ci start` and the Action's `mode: ci`) also caches
  the folders that `[entries.NAME]` names, when no profile or adapter uses the
  entry. Before, a project needed a profile for this, and the profile switched
  detection off.

- `enabled = false` in `[adapters.NAME]` or `[entries.NAME]` keeps automatic mode
  away from one tool or folder.

- Automatic mode loads a tool's cache ahead when the tool first asks for it.
  Before, it fetched each file when a tool needed it, so Go, Bazel, Gradle and
  Maven builds with many small files took far longer than with their own
  commands.

- Automatic mode caches `./gradlew` builds with Gradle 6.0 or newer instead of
  8.14.5, also after `boringcache gradle` ran with the same Gradle home. It turns
  Gradle's build cache on unless the project or the account turned it off or
  configured a cache of its own.

- Automatic mode caches `./mvnw` builds in projects that use Maven's build cache
  extension, with Maven 3.9 or newer. Before, only `mvn` from `PATH` was cached.

- Automatic mode does not share build results for Pants projects with
  `resolver = "uv"`. Pants then stores results that point to a virtual
  environment on the machine that built them, and builds on other machines
  failed.

- Automatic mode caches the Cargo target folder when sccache is not installed, as
  on GitHub's runners. Before, such a job cached only the downloaded crates.

### Changed

- Automatic mode no longer caches `node_modules` for `pnpm install`, because the
  restore and save took longer than the install. Add `[entries.node_modules]` to
  cache it.

- A Cargo target is saved when the only change in the checkout is a `Cargo.lock`
  that Git does not track.

- The standalone Rust cache learns from prior builds instead of warming without
  read history.

- Automatic cache proxies report one tool identity per tool session.

- Updated the `quick-xml` dependency from 0.42 to 0.43.

### Removed

- BoringCache no longer runs commands on other machines. This removes `--remote`
  for commands, adapters, Docker and BuildKit, `--remote-exec` for
  `bazel-reapi`, `--shards` for commands without BuildKit, `boringcache remote
  add` and `doctor --remote`. `boringcache run` works as before on the machine
  that calls it. A remote builder that you set up in Docker or Bazel itself is
  not affected.
  - These options stop with an error. So does a selected profile that sets
    `remote`, because its command would otherwise run on the wrong machine. Pass
    `--local` to run it here, or remove the setting.
  - `[remotes]`, `[worker-defaults]` and unselected profiles with `remote` print
    a warning and change nothing. `config explain` lists them.

### Fixed

- `boringcache bazel-reapi` no longer switches off a remote executor that your
  `.bazelrc` sets. It runs the command as written, without the cache, and says
  so. With `--fail-on-cache-error` it stops instead.

### Security

- Every local cache proxy now requires a per-session or per-user credential. The
  unauthenticated exceptions for `mode: gradle`, explicit `--port`, and commands
  naming `{PORT}` or `BORINGCACHE_PROXY_PORT` are removed.

## [1.58.0] - 2026-12-27

### Added

- `boringcache config explain` shows each setting in effect in a directory and
  what set it, the dependency directories that automatic mode detects, and the
  settings that the CLI does not use. Add `--json` for scripts.

- `minimum-cli = "1.58.0"` in `.boringcache.toml` stops CLIs older than that
  version. Use it for a setting that must not be left out.

- The receipt of a native command has an optional `machine` field: the CPUs and
  memory of the host that ran it and, on Linux, its CPU, memory and disk
  activity. BuildKit receipts omit it, because the caller cannot observe the
  builder.
- `shards.json` reports when each shard started and how long its stages took.

- `boringcache onboard` moves the package cache of `actions/setup-node` (npm,
  pnpm, Yarn) and `actions/setup-python` (pip) steps. It turns off the setup
  step's own cache, adds one BoringCache step to each job, and adds a profile
  named after the package manager. Workflows that it cannot move, such as those
  with a conditional setup step or a Poetry or Pipenv cache, stay unchanged and
  are reported.

- `boringcache ci start` caches Docker builds on GitHub-hosted runners without
  any setting. Before, this needed `BORINGCACHE_EPHEMERAL_PRIVILEGED_RUNNER=1`,
  which other disposable runners still need.

- A Docker build can start from an image that only this machine's Docker has,
  for example one that an earlier step built. The CLI passes it to the managed
  builder. Before, the builder asked the registry for it and the build failed.

- GitHub Actions jobs that someone starts from an issue, comment or review, such
  as a coding agent, can save to an isolated agent cache. The Workspace needs
  isolated cache saves turned on in Trust, and the repository must be private or
  internal. Shared caches stay read-only for these jobs.

- `boringcache onboard` adds Turborepo, Nx, Gradle and Maven adapters when their
  configuration file is at the project root. It also adds a `ci` profile with
  the dependency directories it detects, except those that an adapter restores.

- `onboard` and `doctor` say when the workspace's plan does not allow saves, and
  link the page where an administrator can change that.

### Changed

- A setting in `.boringcache.toml` that the CLI does not know no longer stops the
  command. The CLI prints a warning with its line and uses the rest of the file.
  A likely misspelling, an unknown trust setting, a misplaced setting that
  limits what is saved, and a wrong value still stop it. `audit --write` and `onboard` do not save such a file, because saving
  would delete the settings.
- `boringcache gradle` no longer adds `org.gradle.caching=true` to your
  `gradle.properties`. A line that an earlier version added stays until you
  remove it.
- `boringcache maven` restores the files under `.mvn` when the command ends. It
  used to leave `extensions.xml` and `maven-build-cache-config.xml` behind.
- The Gradle and Maven adapters add flags only to a command that is Gradle or
  Maven. A script or a `make` target that starts Gradle or Maven gets the
  cache settings from the environment. Before,
  `boringcache gradle -- bash -c ...` failed because `bash` received
  `--build-cache`.
- The Bazel adapter keeps the action environment of a project that sets `PATH`,
  `CC`, `CXX` or `LD` for its actions, or turns off the strict action
  environment. It used to replace them, and such a build could fail only under
  BoringCache.
- The Nx adapter uploads an artifact as received when it needs no change. It
  used to unpack and compress every artifact again.
- Cargo target pruning reads the details of each build output once instead of
  twice, so large targets are checked faster.

- `boringcache login` and `boringcache onboard` save a token that can restore and
  save, not an administrator token that lasts a year. Commands that need
  administrator access, such as `token create`, `rm`, `workspace create` and
  `artifact delete`, ask you to approve it in the browser. It lasts 8 hours. In a
  script, run
  `boringcache login --admin` first or set `BORINGCACHE_ADMIN_TOKEN`. A login from
  an earlier version keeps its access. Sign in again to replace it, and revoke the
  old token on the Tokens page.

- With `--fail-on-cache-error`, `boringcache run` and the adapter commands exit
  with code 78 before the build starts when they find no token. They ran the
  build without caching before. A build command that uses `{ENDPOINT}`, `{PORT}`
  or `{CACHE_REF}` also stops, because it received the placeholder as text. Runs
  with `--phase`, which the Action uses, still continue without a token.

- `boringcache audit --write` adds workflow cache paths to an existing `ci`
  profile. It skipped the profile before, so a migrated job could lose a path.

- When `onboard` grants `id-token: write`, it grants it only to the job that uses
  BoringCache. It added the grant to the workflow's shared `permissions` before,
  so other jobs received it too. Reusable workflows stay unchanged, because their
  callers must grant it as well.

- `boringcache doctor` prints the number of warnings instead of "Doctor check
  passed." when it has any. Its exit code is unchanged.

- `onboard` no longer prints estimated savings when it does not know which paths
  a workflow caches.

- In automatic mode, `docker buildx build` and `docker buildx bake` put the image
  into Docker when the command does not say where it goes, as Docker's default
  builder does, also when the build pushes the image. A builder chosen with
  `docker buildx use` keeps its builds.

- In automatic mode, each Dockerfile, build context, target and Bake or Compose
  file gets its own cache tag, unless `[adapters.docker]` sets a tag. Before, all
  Docker builds in a repository saved to one tag. Builds that differ only in
  their build arguments still share a tag.

- Automatic mode wraps Docker Compose only for `build` and with `--build`.

- On a disposable runner, a second Docker build at the same time in one
  repository gets its own builder, which the CLI removes afterwards.

- A Docker build runs without the cache, with one warning, when the CLI cannot
  prepare its builder. Examples are a Docker engine on another machine, a
  builder image that cannot be pulled, or another build that is using the
  builder. Before, the command failed. `--fail-on-cache-error` still fails.
- A Docker build also runs without the cache when a firewall blocks the builder
  from the cache proxy or when the builder network has no IPv4 gateway. The CLI
  checks the connection before the build starts.

### Fixed

- A build starts after 15 seconds when the API accepts connections but does not
  answer. With `--fail-on-cache-error` it starts after 25 seconds, and the
  command fails at the end if a cache read got no answer. It used to wait
  about 90 seconds before the command and up to three minutes after it. The CLI
  prints one warning and uses the cache again when the API answers.
- Commands started at the same moment each get a cache port. Before, all but
  one could wait four seconds and then run without the cache.
- The local cache size limit counts files from earlier and concurrent runs.
  Each run used to count only its own files, so the folder could grow past the
  limit. The files unused for the longest time are removed first.
- Closing the terminal stops the command and its cache proxy, and removes the
  proxy's temporary files. Later runs remove files
  that a killed proxy left more than a day ago.
- `boringcache -v restore TAG:PATH` with a default workspace restores the
  entry. With a global flag before the command, it used to exit 0 without
  restoring anything.
- `boringcache status` and the `runs` commands name a run that needs attention,
  for example "Needs attention: Turbo cache not saved in the last 14 days". They
  used to print only the headline, which could report saved work.
- `boringcache misses` prints the hit rate over all lookups. It used to print
  only the warm hit rate, which counts only recurring misses and can be 100%
  when many lookups miss.

- Workflow migration keeps Windows line endings.

- On a machine that runs several jobs, a job for a pull request, issue, comment
  or review no longer replaces the local Cargo target snapshot that other builds
  restore. It keeps a snapshot of its own.

- `boringcache config list` and `config get` work before you sign in. An unset
  token is shown as `(not set)` instead of `***`.

- When a build command is typed without `--`, as in `boringcache turbo run
  build`, the error includes the corrected command. Errors about a missing
  workspace or token name the command that sets it up.

- Docker commands that prepare the builder stop after a time limit instead of
  waiting for an engine that does not answer.
- The managed Docker builder no longer sends cache traffic to an HTTP proxy that
  Docker's client configuration sets. Layer uploads went to that proxy, which
  usually cannot reach the machine's cache proxy.
- A download continues when the temporary login behind its S3 link has expired.
  S3 answers such a link with 400, and the CLI now asks for a new one, as it
  does after 403 and 404. Before, a long Docker build could fail when it needed
  a cached layer late.
- Downloads through the Actions cache service, and manifests for one platform of
  a multi-platform image, also ask for a new link when storage refuses the old
  one. The cache download continues from the byte it reached.

### Security

- `boringcache ci connect` sends the job's signed identity token, so the approval
  page names the repository that asks and only that repository can finish. It also
  sends the workspace from `.boringcache.toml` or `BORINGCACHE_DEFAULT_WORKSPACE`,
  and only an administrator of that workspace can approve. A job must name its
  workspace unless GitHub Actions or GitLab signs that the repository is private.
  Before, anyone who could read the job log could open the approval link and
  connect the repository to a workspace of their own.
- The proxy checks a file in the local cache against its digest before it first
  uses a file from an earlier run. A changed or incomplete file is removed and
  downloaded again. Each run checks a file once, so a change made while the proxy
  runs is not noticed.
- The default local cache folder is private to your user. On a shared machine,
  each further user gets a folder of their own. Before, the first user's folder
  stopped the proxy from starting for everyone else.
- The managed Docker builder no longer listens on a TCP port. A `RUN` step
  could connect to that port and start a privileged step. The CLI now connects
  to the builder with `docker exec`. The first Docker build after an upgrade
  replaces the old builder and keeps its cache.
- Each Docker build has its own credential for the cache proxy, and the proxy
  refuses layer cache requests without it. A `RUN` step could write any cache
  tag in the workspace, upload layers and read other tags.
- Managed BuildKit `v0.35.2-bc.2` removes `CAP_NET_RAW` from build steps that
  share the daemon's network (`--network=host` and native daemon steps, unless
  `--security=insecure`), preventing raw-socket capture of cache and registry
  credentials.
- The cache proxy that `boringcache gradle`, `maven`, `bazel`, `sccache`,
  `ccache`, `cargo`, `go`, `nix`, `turbo` and `nx` start answers only requests
  with that command's credential, which is part of the proxy address. Any
  program on the machine could use the proxy's address to read the cache or
  write to it. Use `{ENDPOINT}` where your command needs the address, or
  `BORINGCACHE_PROXY_ENDPOINT` in a script. Maven and Nix show the address in
  process arguments, so a local user who can list them can still use it. A command
  that contains `{PORT}`, `BORINGCACHE_PROXY_PORT` or the port number keeps a
  proxy without a credential.
- The cache proxies of `boringcache ci start`, of `--tool-cache` in Docker
  builds and of the GitHub Action need a credential too. The tools get it with
  the address. Another container or program that found the port could write to
  these caches. `{CACHE_REF}` contains the credential.
- No cache proxy answers a request that a web page sent.
- Each `RUN` step in the managed Docker builder has its own network, as in
  Docker's default builder. Steps shared the builder's network, where a step
  that runs as root could read the builder's cache traffic. Steps use addresses
  in `198.19.64.0/20`. Set `bridgeSubnet` under `[worker.oci]` in
  `buildkitd.toml` to choose others. `networkMode` accepts only `bridge`, and
  `grpc.address` can no longer name the old TCP address.
- The cache proxy for a Docker build accepts manifest writes only for the cache
  tags and image that the command planned. It no longer shows its status or
  accepts tool cache and archive requests. The proxies for `--tool-cache`
  accept only tool cache requests.
- On Linux the cache proxy for a Docker build listens only on the builder's
  network gateway address. It listened on every address before. It still does
  when Docker runs in a virtual machine or when that address is not available.
- `trust-policy: auto` restores without saving in GitHub jobs that anyone can
  start on a public repository, such as `issue_comment` and `issues`, and in
  `workflow_run` jobs that follow a pull request. These jobs run on the default
  branch, so they counted as trusted and a job with a save token could publish
  the shared cache from a pull request's code. Set `trust-policy: publish` when
  such a job runs only trusted code.

## [1.57.0] - 2026-12-23

### Changed

- Automatic mode no longer saves npm, pnpm, Yarn or Bun downloads unless the
  project lists the entry in `.boringcache.toml`. `npm ci` no longer restores
  `node_modules`, because it deletes that folder before it installs.

- Automatic mode saves project folders such as `node_modules` from the
  directory where the command runs. Each project below the checkout root gets
  its own tag. Installs outside the checkout are skipped.

- On Linux and macOS, `boringcache ci start` can prepare build caching for
  `./gradlew` with Gradle 8.14.5 or newer. It uses the normal Gradle User Home,
  works beside the init scripts of `gradle/actions/setup-gradle`, respects
  existing remote caches and removes its init script at `ci stop`. It covers
  included builds inside the checkout and projects up to three folders below
  its top, such as `apps/android`.

- Without `GRADLE_USER_HOME`, the Gradle setup uses `.gradle` in the account's
  home folder, as Java does. It used `HOME`, which GitHub's runner changes in
  container jobs, so Gradle never read the setup there.

- Automatic mode gives each Rust project below the checkout root its own tag
  for the Cargo target folder. Before, two projects replaced each other's
  saved folder. Automatic mode also caches `cargo ndk` builds.

- Compiling with an older ccache no longer fails under automatic mode.
  The CLI wrote the remote storage setting in a form that only newer versions
  read, and its server refused the shorter keys of older versions. Ubuntu
  24.04 ships ccache 4.9.

- `boringcache bazel-reapi --remote NAME` runs the whole Bazel command on the
  worker, as `--remote` does for the other tool adapters. Bazel and its tools
  must be on the worker, and outputs stay there. To keep Bazel on the caller
  and send its actions to the worker, use the new `--remote-exec NAME`.

- `boringcache bazel` accepts `--remote NAME`.

- CLI connections offer the hybrid post-quantum key exchange X25519MLKEM768
  and use it when the server supports it. This covers the API, storage and
  direct worker links. The CLI now uses AWS-LC for TLS instead of ring.

- Tool adapters accept `--shards N` with `--remote NAME`. `boringcache moon
  --remote NAME --shards 4 -- COMMAND` runs the command on four workers, like
  `run --shards`. Each shard only reads the cache, and the command chooses its
  work from `BORINGCACHE_SHARD_NUMBER` and `BORINGCACHE_SHARD_COUNT`.
  `--results DIR` sets the results directory. `docker` and `buildkit` keep
  their client on the caller and do not take `--shards`.

- Before the build starts, a read-only shard downloads what its own number read
  in earlier runs, instead of what every shard read. This applies to `--shards`,
  to `run --shard I/N`, and to jobs that set `BORINGCACHE_SHARD_NUMBER` and
  `BORINGCACHE_SHARD_COUNT`. A shard's first run, and a run with a new shard count,
  download the reads of the whole tag as before.

- On Linux and macOS, `boringcache ci start` prepares the HTTP cache for
  Bazel launchers that bypass PATH in a checked-out Bazel workspace.
  A temporary home rc import applies only to that checkout. Setup skips
  existing cache settings and Bazel REAPI configurations.

- Automatic mode and `boringcache run` recognize supported package commands
  after `mise exec … --` and `mise x … --`, including `bundle install`.

- `boringcache bazel` and `boringcache bazel-reapi` now pass their cache
  settings to Bazel in one file, added with `--bazelrc` after the command's
  own `--bazelrc` files and before `--bazelrc=/dev/null`. The CLI removes
  the file when the command ends. The file has lines for the command being
  run, such as `test` lines for `bazel test`, so the settings replace that
  command's lines and `build` lines in the project `.bazelrc`. A flag on
  the command line or a `--config` preset named on the command line wins
  over them. A command with `--ignore_all_rc_files`, which makes Bazel
  skip the file, and a command that starts with a program other than
  `bazel` or `bazelisk`, such as a wrapper script, get command-line flags
  instead. The CLI only probes the version of Bazel and Bazelisk so a
  wrapper runs once. Automatic mode now also caches commands with
  `--ignore_all_rc_files`. `bazel-reapi` no longer sets `BAZELRC` for the wrapped command.
  Docker builds still use it. A wrapper script that runs Bazel 9 without
  passing on its arguments therefore no longer gets the cache settings.
  `bazel-reapi` used to drop one of its settings when the command passed
  the same option, such as `--action_env` or `--remote_header`; the file
  now always applies its settings, and a command-line value for the same
  option or variable still wins.

### Fixed

- Eager Bazel and Bazel REAPI warmup keeps small cache tags eligible for full
  hydration after the first publisher reports a few reads of its own outputs.
  The existing 2 GiB and local-cache limits apply.

- `boringcache bazel-reapi` turns off `--remote_cache_compression` when a
  project's `.bazelrc` sets it. Bazel rejected the cache endpoint, which
  serves uncompressed blobs, and failed every action.

- `boringcache xcode` and automatic Xcode add `-derivedDataPath` only when
  the command has `-scheme`, `-testProductsPath` or `-xctestrun`. Xcode
  rejects the flag without one of them and exits 64, which failed
  target-only builds such as CMake compiler checks. The dry run leaves
  the derived-data path empty for these builds.

- Automatic Bazel no longer skips a project whose `.bazelrc` imports another
  file or continues a line. It reads imported files and leaves a command
  unchanged only when a line that applies sets a remote cache, remote
  executor, disk cache, remote header, instance name, credential helper,
  upload policy or build event service. A line applies when it has no config name or names
  a config the command uses. A `--bes_backend` flag on the command line now
  also leaves the command unchanged. The check, and the execution-log
  check, also read the file named by `BAZELRC`, which Bazel 9 reads after
  the home `.bazelrc`.

- The `.bazelrc` lines written for the Action, Docker builds and
  `bazel-reapi` now quote a value that contains a space, such as a `PATH`
  with a folder whose name has a space. Bazel split the unquoted value and
  the build failed.

- `boringcache bazel` and `boringcache bazel-reapi` no longer fail on Bazel 6
  and 7 with "Unrecognized option: --remote_cache_async=false". The adapter
  checks the Bazel version and uses `--remote_cache_async=false` on Bazel 8
  and later and `--experimental_remote_cache_async=false` on older releases.
  The `.bazelrc` lines written for the Action take the release from
  `USE_BAZEL_VERSION` or `.bazelversion`. When neither names one, and in
  Docker builds, they use the older name, which Bazel 6 to 9 accept; Bazel 8
  and later print a deprecation warning for it.

- When `boringcache gha` runs under a GitHub workload session and
  `--repository-id` names a different repository, the service now reports
  that mismatch at startup instead of saying the workspace refused the cache.

## [1.56.1] - 2026-12-18

### Fixed

- On Windows, `boringcache ci start` now releases the caller's pipes when startup finishes. CI steps that capture output can continue while the cache runs.

## [1.56.0] - 2026-12-18

### Added

- A Machine connection can now limit shared cache saves to a selected
  branch and let eligible jobs reuse an isolated cache on repeat builds.
  Isolated saves are off by default.

### Fixed

- The runner-local Actions cache service now reports the CI job and attempt,
  time spent restoring and saving, and missed key fingerprints. Insights can
  separate jobs in the same run without storing their cache key text.
- Automatic CI caching now handles sbt tasks that start with `-D` or `-J`
  options. Bazel and Bazelisk can use build presets from a separate rc file
  when it leaves the cache configuration to the job.
- Buck2 now receives its cache configuration after the action when global
  options take a separate value, as in `buck2 --verbose 1 build //:app`.

## [1.55.1] - 2026-12-17

### Changed

- Automatic CI caching now reads comments in `turbo.json` and respects
  existing remote cache settings. An empty `NX_CLOUD_ACCESS_TOKEN` no
  longer prevents Nx from using the job cache.

- `artifact push` works in restore-only jobs that use a Machine connection,
  such as pull requests. The upload is an Artifact that only jobs in the same
  CI run can read, and the command warns when it stores one. `--json` output
  includes `write_scope`. These jobs cannot pass `--permanent`, and uploads
  stay off when a publisher trust policy is configured. A CI broker whose job
  started with publish access refuses run-only uploads after it loses that
  access, so a job that lost trust fails instead of writing run-only
  Artifacts.
- `ci trust --json` reports `artifact_upload`: `workspace`, `run`, or `none`.
  It is `run` only for a restore-only Machine connection job that asked for
  `auto` or `restore`.

### Fixed

- Automatic CI caching now saves Composer package downloads and finds
  Pixi packages in the cache directory reported by Pixi. Dart restores
  package hashes alongside hosted packages.
- On Linux, ccache statistics and helper shutdown now work when mise
  provides the ccache executable.

## [1.55.0] - 2026-12-17

### Added

- `ci start` detects dependency stores from project files and restores them
  before the build. A writable job saves them at `ci stop`. Use `--profile`
  to choose the job archives or `--skip-archives` to disable them.

### Changed

- `boringcache gha` lets restore-only jobs, such as pull requests and merge
  queue jobs, use `actions/upload-artifact` and `actions/download-artifact`.
  The job uploads Artifacts that only jobs in the same workflow run can read,
  using a run-scoped Artifact capability from the CI broker. With a CI broker,
  `--read-only` now keeps only the Actions cache read-only. A service that uses
  static tokens still needs a save token for uploads, and `--read-only` keeps
  them off. When BoringCache refuses the run-scoped capability, or a publisher
  trust policy is configured, artifact uploads stay disabled and the service
  says why at startup.

### Fixed

- `ci start` respects Go and ccache settings in files relative to the job
  workspace. A configured Yarn cache folder also disables Yarn's global cache
  unless the job already sets the folder or global cache option.
- On Linux and macOS, `ci start` configures Go, ccache, sccache and detected
  Turbo and Nx projects through the job environment. Changing PATH or using
  an absolute executable path keeps the cache available. `ci stop` reports
  measured cache activity, errors and endpoints that received no requests.
  Hosted Runs show the writes each tool made through a shared cache proxy.

## [1.54.0] - 2026-12-15

### Added

- `onboard` adds `[adapters.go]` with the Go module cache when the repository
  has a root `go.mod`.
- `skills contract --json` lists how CI signs in (`ci_authentication`) and the
  Docker tool caches the CLI supports (`docker.tool_caches`).
- `boringcache ci start` checks hosted workspace access and prepares tool
  commands. `boringcache ci stop` saves selected job archives. Providers can
  disable Actions cache storage with `boringcache gha --no-op` while keeping
  artifact transfers.
- Standalone `ci start --storage` requires a signed license through
  `BORINGCACHE_LICENSE` or `--license-file`. It uses the same adapters and archive
  settings with a disk directory or an S3 bucket. A license in its grace
  period allows reads and writes. After grace, builds continue without caching.
- Automatic Cargo caching respects explicit incremental builds. Existing
  compiler wrappers and explicit Docker cache settings take precedence.
- `run` prints `Run: <link>` to the run's page on the BoringCache website when it
  finishes, for local and remote runs. `runs list` and `runs show` print the same
  link as `Page:`. A server that does not return the link prints nothing.
- A remote invocation reports `machine_ms`: the time its allocated machines ran,
  from the start of each attempt until release, as the shard summary already
  counts it. Borrowed SSH machines report none.

### Changed

- Luxor jobs retry a pending SSH gateway or certificate request when
  the session is still starting. Ready sessions connect immediately.
  A timeout on one session lets other shards continue after cleanup.
- With workload identity, Linux `run --remote` jobs that use the cache can
  pull images from the workspace Registry. Only jobs with publish access
  can push. Read-only shards can pull.
- Worker installation and remote previews show a release tag such as
  `v1.54.0` or a version and build ID such as `1.54.0 (build 1a54e4639244)`.
- Nix checks nested configuration includes for existing post-build hooks.
  Package cache discovery uses the project's working directory.
- Remote workers and shards name the run invocation that started them from
  their first request, so Runs no longer shows a worker that stopped before
  reporting as still running.
- A remote `run` whose successful command leaves a Cargo target in an entry
  without `kind = "cargo-target"` now skips saving that entry with a warning and
  saves the other entries. It previously failed the run and saved nothing.
  `--fail-on-cache-error` still fails the run.
- macOS and Windows remote workers run each command in the same directories,
  `boringcache-remote/{source,home,tmp,bin}` under the login's temporary
  directory, instead of a new random directory per command. A restored Cargo
  target now stays fresh on these workers; before, Cargo rebuilt every unit
  because the source and Cargo home paths changed on each run. One remote
  command at a time can use a host; another refuses to start while the
  directories exist.
- When a Windows remote worker's CLI cannot start because the Microsoft Visual
  C++ runtime is missing, `doctor --connect` and remote commands say to install
  the Visual C++ Redistributable. They previously reported exit 53 and advised
  setting `worker.binary`.
- A remote worker's cache restore and save print a `RUNNING` line every 30
  seconds with the elapsed time and the bytes transferred so far, so a long
  save or restore no longer looks stalled.
- Windows binaries link the C runtime statically, so they run on a Windows
  machine without the Microsoft Visual C++ Redistributable. CLI 1.53.1 and
  earlier exit with `STATUS_DLL_NOT_FOUND` on such a machine.
- Linux remote commands raise their soft open-file limit to 65,536 when the
  inherited hard limit permits it. Higher soft limits are preserved. Verbose
  output shows the effective soft and hard limits.
- `onboard` writes GitHub Actions workflows for a Machine connection by default:
  the job gets `id-token: write` and no BoringCache secrets. `--github-secrets`
  and `--create-ci-tokens` still write the restore and save tokens. When a job
  has no `permissions` block, onboard adds one only if every action it uses is
  known not to need the GitHub token's other scopes and no step pushes;
  otherwise the workflow is left for you to grant `id-token: write` yourself.
- `doctor` accepts a workflow whose BoringCache job has `id-token: write` and no
  tokens. Its finding for a job with neither is now `missing_ci_authentication`,
  replacing `missing_restore_token`.
- When `onboard` leaves a workflow unchanged because it uses a build tool's
  cache, such as `Swatinem/rust-cache` or setup-go, it names the BoringCache
  mode to use instead of suggesting an archive profile.
- Repository plans written by the CLI leave out settings that keep their
  default value, such as `read-only = false`.
- Private GitHub merge queue jobs can save to queue-specific tags when enabled
  on the repository's Machine connection. The target branch can restore those
  caches after the queued commit merges.
- Observability JSONL records are written with one write call each, so records
  from concurrent processes sharing a file are not interleaved.
- `remote add ubicloud` accepts the console URL as `project-id`, lists the
  project's private subnets in the region, uses the only one or asks which to
  use, and says whether the subnet's firewall accepts TCP 443. When the
  project has no subnet, it says how to create one.

### Removed

- The `namespace`, `avrea` and `nomac` remote providers. A `.boringcache.toml`
  that still has such a remote keeps working for every command that does not
  select it, including `run --local`. A run that selects one, by `--remote`,
  as the default, as the only remote, from a profile or in `fallback-remotes`,
  stops before any remote work and says to remove the remote or change its
  provider. macOS and Windows workers run over SSH. `--env` still refuses to
  forward these providers' token variables.

## [1.53.1] - 2026-12-14

### Added

- Run Linux commands and shards in Cloudflare Containers with a named remote.
  Deploy a Worker in your account and choose a container image and instance
  type. The connection uses port 443.
- Run native macOS commands on disposable NoMac sessions with
  `boringcache run --remote`. The CLI checks that the session ends after the run.
- Use Ubicloud Linux workers for remote commands, shards, Docker and BuildKit.
  The caller needs a route to the worker on TCP port 443. If the caller stops
  unexpectedly, check Ubicloud and delete any remaining VM.

### Changed

- The CI workload broker reuses Cache and Artifacts capabilities for the same
  session and grant while more than a minute remains. It requests a fresh
  capability after session renewal or an identity error, and for each Registry request.
- `remote add ssh` connects to identify Linux and macOS hosts. To configure
  a host offline or use Windows, set `worker.platform` explicitly.
- Compute connections keep the same name and workspace arguments. The CLI
  help now calls them compute connections.

### Fixed

- The managed BuildKit image v0.35.2-bc.1 fixes a race when parallel build
  steps read dependency results. The daemon and buildctl include the
  [BuildKit 0.35.2 security updates](https://github.com/moby/buildkit/releases/tag/v0.35.2).
  The image uses Go 1.27.5 and x/net v0.64.0.
- A remote run on a macOS SSH host now installs the worker CLI. CLI 1.52.0
  through 1.53.0 stopped at `remote prepare worker` with
  `chmod: --: No such file or directory` unless `worker.command` or
  `worker.binary` was set.
- Azure remotes check boot readiness before sending the workload. A Run
  Command response without a key leaves direct verification available, and a
  confirmed guest startup failure is reported promptly.

## [1.53.0] - 2026-12-10

### Added

- Start AWS on-demand workers during preparation with `remote reserve`. Claim them
  with `--reservation` for native commands, BuildKit commands, shards and remote
  adapters. Each eligible AWS remote needs a fixed `boringcache:lane` tag and
  independent cleanup. Use `remote release` to release an unused reservation
  or retry unconfirmed cleanup.
- Native Linux remotes can prepare the Docker socket before source transfer
  with `worker.docker = true`. Set `worker.compose = true` to check for the
  Compose plugin too.
- BuildKit commands accept `--checkout` to fetch the caller's pinned public
  HTTPS commit and preserve its shallow Git index inside the build.

### Changed

- Local native runs report a named check when the workspace becomes known.
  Remote native runs include the check name when registering the session.
- AWS workers can prove their TLS key through AWS STS. EC2 console output
  remains a fallback. Capacity retries reuse the worker release and matching
  image lookup. Once the run connects, the worker powers off if it loses its
  caller for a minute.
- `boringcache tags` includes live tool-cache tags, their stored bytes and
  timestamps. Hit counts are unavailable for these tags.
- Single BuildKit command receipts include cache entries with transfer sizes
  and durations. Use matching caller and worker versions for remote receipts.
- Archive save evidence distinguishes completed, superseded, skipped,
  quota-rejected, pending and failed entries.
- Eager Bazel, Bazel REAPI, Moon, Pants, Buck2 and sbt runs prefetch blobs in
  eligible tags up to 2 GiB when recent reads are unavailable.
- GitHub merge queue checks follow the configured local fallback policy.
  The setup skill also checks Dockerfiles for reusable build outputs.

### Fixed

- `remote add --set` accepts remote settings and dotted worker keys.
  `doctor --remote` checks the release needed to boot an AWS or Azure worker
  before allocation. With a workspace compute connection, `--connect` also
  reports whether cloud sign-in and read access succeeded.
- Failed EC2 console reads allow a pending STS proof to finish. Denied AWS
  launches report the requested instance, market, image, subnet and disk
  settings. AWS and Azure capacity fallback uses the provider's error code.
- Native BuildKit workers install and verify the pinned QEMU helpers for
  cross-platform build steps. Managed BuildKit checks the Docker object name
  when an inspect or removal fails.
- BuildKit keeps unchanged Cargo crates fresh when the command starts outside
  its workspace. Cargo pruning handles reported outputs removed by the build.
- `run --image --fail-on-cache-miss` uses the configured Machine connection
  when checking required entries. Workflow validation reports invalid trust
  settings.

## [1.52.1] - 2026-12-07

### Fixed

- Native `run --checkout` keeps the shallow Git checkout on the worker so commands
  such as `git ls-files` can read the index.

## [1.52.0] - 2026-12-07

### Added

- Run native commands on disposable macOS and Windows SSH workers with
  `boringcache run --remote`.
- Add AWS and Azure workspace compute connections for remote runs. Use `remote add --connection` and `doctor --remote NAME --connect` to check cloud access.
- Pass `boringcache run --check NAME` to name a native or BuildKit command's result in Runs and its receipt. The check records the selected source digest when available and a commit SHA when the native caller observed a clean local checkout. Add `--receipt` to keep the local JSON or `--publish-results` to retain the receipt and logs as an Artifact. BuildKit records the digest of its frozen source and the verified command exit.
- `boringcache run` returns `--output` files from BuildKit commands, on this machine's builder and on remote workers, including when the command fails. The run receipt records whether each output returned.
- BuildKit commands accept `--shards N`, a profile `shards` setting and `--shard I/N` with `--remote`. Each shard runs on its own machine and follows the remote's `max-workers` and `queue-shards` settings, as native shards do. Every BuildKit shard, on this machine or on a remote, writes its own `receipt.json`, logs and declared outputs to the results directory.
- BuildKit commands accept `--fail-on-cache-miss`, which looks up each mounted cache entry before the command starts and exits 1 without running it when an entry has no ready saved copy or cache-mount offload is unavailable, and `--publish-logs` without `--publish-results` for one command or one shard. Options BuildKit commands still refuse now print the reason for each one.
- BuildKit commands compute an operation key and record it in Runs, as native commands do. The key adds the image digest BuildKit resolved and the worker platform to the command, working directory, source digest and `--key-env` values. The image name is not an input: `--image` with a tag or with the digest it resolves to gives the same key, and a moved tag gives a new one. `.boringcache.toml` is part of the source, so editing a profile's `image` changes the key. BuildKit commands accept `--explain`, which prints the key after the command, and `--key-env`. Each shard of a sharded run gets its own key in its `receipt.json`. `boringcache runs compare` compares two BuildKit receipts with the same key.

### Changed

- The Bookworm base images include mise 2026.12.5.

### Fixed

- Relative times say `1 minute ago`, `1 hour ago` and `1 day ago` instead of `1 minutes ago`, `1 hours ago` and `1 days ago` in `registry tags`, `registry list`, `status`, `tags`, `ls`, `inspect` and the other listings.

### Security

- Update `serde_json` to 1.0.157 to address two JSON parsing advisories.

## [1.51.0] - 2026-12-06

### Added

- `boringcache turbo`, `nx`, `moon`, `sbt`, `go`, `gradle`, `maven`, `cargo`, `ccache`, `sccache`, `buck2`, `pants` and `nix` accept `--remote NAME`. The command runs as `boringcache run --remote NAME -- boringcache <adapter> …`: the whole adapter command runs on the worker and restores and saves its cache there. The worker command carries the read-only, publish or stage role the caller resolved. A `run --remote` command that is itself one of these adapters now also receives cache credentials, as a run with a cache entry does; other adapters are refused there with the same reasons. Only `bazel` (use `bazel-reapi --remote`) and `xcode` (needs macOS) refuse `--remote`, with the reason. The `nix` adapter checks for `nix` before the command starts, so Nix must already be on the SSH host, in the worker image or in the AMI an AWS remote sets with `image`, with `nix` in a directory on the worker's `PATH` such as `/usr/local/bin`. The `buck2` adapter inserts its flags after the command's program, so the command starts with `buck2`.
- `doctor --json` recommends the embedded setup skill for CI findings. `runs explain --json` recommends the embedded debug skill when the run has evidence of recurring cache misses. Both use `agent_next` to report the skill, reason, and evidence identifiers.
- `boringcache remote add PROVIDER [NAME]` checks caller credentials and adds a remote to `.boringcache.toml`. Use `--dry-run` to inspect the proposed config and `--json` for structured output. After adding, it lists a missing workspace or BoringCache credential, then prints a `--dry-run` preview of the first run and the live command.
- `boringcache workspace usage -w NAMESPACE/WORKSPACE` shows bytes stored by each enabled product and when BoringCache measured them. It requires an admin token and supports `--json`.
- Use `boringcache runs analyze` and `boringcache runs sessions` for recent cache session reports. The top-level commands still work with the same arguments and JSON output.
- `boringcache artifact retention ID --days N` keeps an artifact N days from now, and `--permanent` keeps it until it is deleted. A save token can extend retention up to the workspace default; shortening it, going beyond the default or `--permanent` needs an admin token. Published Artifacts are refused, because they never expire.
- `boringcache artifact pull --name NAME [DESTINATION]` and `artifact show --name NAME` use the newest available artifact with that exact name, so a script does not have to look up the `art_` id first.
- `boringcache registry` manages Registry images. `registry list` (or `ls`) shows repositories with tag counts, sizes and the latest tag; `registry tags REPOSITORY` lists tags with their digests; `registry show REPOSITORY:TAG` shows the image a tag names; `registry untag REPOSITORY:TAG` removes one tag and keeps the image; `registry rm REPOSITORY@DIGEST` deletes one image and the tags that point to it. `untag` and `rm` need an admin token. Each takes `-w` and `--json`. `registry login`, `push`, `pull`, `sign`, `attach`, `tag` and `index` are the same actions as under `docker`, which still work.
- Use `boringcache skills contract --json` to read the installed CLI's command and output contract. Use `boringcache skills install [DIRECTORY]` to install the embedded skills, or add `--full` to include their instructions, references, and contract. `doctor` checks for missing or changed skills in an installation and accepts `--skills-dir` for another installation directory.
- `boringcache auth status` shows the API URL, the signed-in account, the default workspace and where it came from, and whether the restore, save and admin tokens work. It exits 1 when no restore-capable token works.
- `boringcache auth logout` removes the token saved on this machine and lists any environment token, token file or Machine connection that still authenticates. `boringcache auth login` runs the same sign-in as `boringcache login`.
- `boringcache auth --token-stdin` reads the token from standard input, so it does not appear in shell history or process listings.
- `boringcache workspace` lists, shows, creates and chooses workspaces: `workspace list` (or `ls`), `workspace show`, `workspace create NAMESPACE/WORKSPACE [--name NAME]` and `workspace use`. `boringcache workspaces` still lists workspaces.
- `boringcache config unset KEY` returns `api_url`, `default_workspace` or `read_only` to its default.
- `-w`/`--workspace` names the workspace on `ls`, `tags`, `status`, `analyze`, `sessions`, `misses`, `inspect`, `rm`, `doctor`, `runs list`, `workspace show` and every `token` command. With `-w`, `rm`, `inspect` and `token show/revoke/rotate` take only the tags, entry or token id as their argument. Passing the workspace both ways is an error.
- Shorter aliases: `artifacts` for `artifact`, `tokens` for `token`, `artifact ls` and `artifact rm`, `token ls`, and `runs ls`. `onboard --workspace` also takes `-w`.
- Use `boringcache skills list` to find the setup and debug skills, and `boringcache skills show <name> [file]` to read their instructions and references offline.
- Set `local-nvme = true` on an AWS remote to format the instance's blank instance-store NVMe disk before the worker is ready and use it as worker storage at `/mnt/boringcache`, as Azure remotes do. The CLI never selects EBS volumes, and it refuses a disk with partitions, mounts or a filesystem signature. The default is `false`.
- Set `disk-gb` on an Azure remote to size the root disk, from 32 to 4,095 GiB.
- Set `disk-iops` and `disk-throughput` on an AWS remote to provision its gp3 root disk above the included 3000 IOPS and 125 MiB/s. The CLI checks AWS's gp3 limits before launching. Omitting both keeps the current disk.
- Set non-secret environment variables for native remote commands and shards in `[worker-defaults.env]` and override them per remote in `[remotes.NAME.worker.env]`. Explicit `--env NAME` values take precedence. Use `run --dry-run --json` to see each candidate's variable names and where their values come from.

### Changed

- Managed Docker and BuildKit builds use BuildKit `0.35.1-bc.1` and buildctl `0.35.1`. The daemon reports cache-mount save failures and lets the CLI wait for pending saves on a persistent builder.
- The Bookworm base images include mise 2026.12.2.
- Remote commands and builds register their run in the selected workspace before starting a worker. If the workspace refuses the credential or the service is unavailable, the CLI stops before allocation. A run configured with local fallback can continue on the caller.
- `boringcache docker` ends a cache tag with the BuildKit platform the image is built for, such as `TAG-linux-arm64`, instead of the operating system and version of the machine running the CLI. A `docker buildx build` or `docker build` takes the platform from `--platform`, then `DOCKER_DEFAULT_PLATFORM`; otherwise, and for `docker buildx bake` and `docker compose` builds, it is `linux/` plus this machine's architecture, or the worker's with `--remote`. Planning does not contact Docker. An Apple silicon Mac running Docker Desktop or Colima and an arm64 Linux machine now save and restore one `TAG-linux-arm64` cache, where each used its own suffix before (for example `TAG-macos-26-arm64` and `TAG-ubuntu-24-arm64`); an amd64 machine uses `TAG-linux-amd64`. Builds still read the cache saved under the earlier suffix, so the first build after upgrading can reuse it; machines share the new tag once each runs this release. A Bake or Compose file that builds for another platform, or a Docker VM that emulates another processor, gets a tag that names this machine's architecture; set `no-platform = true` or a separate tag for those builds. `boringcache buildkit` tags are unchanged.
- A restore no longer waits for a save that has not finished. When a tag's only save is still uploading, or was cut off and never finished, `restore` counts the tag as a miss at once and reports `Cache miss for <tag>; a save of it has not finished`. Before, it retried for about 31 seconds and then failed with `Cache resolution failed`, which `--fail-on-cache-error` turned into a failed job. A tag with an earlier finished save still restores that save. The local archive proxy answers such a tag with 404 `archive_proxy_archive_miss` instead of 425 with `Retry-After`.
- `remote add aws` checks that a selected security group has an inbound rule for TCP port 443 and stops, naming the groups, when none does. It no longer prints the AWS account ID, so its output can go into CI logs.
- `run --publish-logs` and `--publish-results` mask credentials before upload. The log, `run-stdout.log`, `run-stderr.log`, the published receipt and published command arguments show `***` in place of environment variable values other than a fixed list of ordinary ones, credentials the CLI uses, values given by `::add-mask::` lines in the output, values after credential-named flags, and known credential formats such as private keys, JWTs, provider tokens, passwords in URLs and Authorization headers. Each value is also masked in the encodings GitHub Actions masks. If masking cannot be verified, nothing is uploaded and publication fails. A log line that would pass the 16 MiB limit is left out whole. Declared outputs and terminal output are unchanged.
- Remote workers on the worker link (AWS, Azure, Avrea, Luxor, Namespace, Daytona and SSH hosts) use up to four connections for build traffic instead of one. Docker, BuildKit and Bazel forwards go to the connection with the fewest open streams. A command's source chunks go over all four connections at once when the worker needs at least 8 MiB in more than one chunk; when those streams cannot open, the source uses the command connection as before. Commands keep their own connection. On SSH hosts the extra connections are sessions on the existing SSH connection, never new logins. An extra connection that cannot open, for example on an SSH host that allows fewer sessions, leaves the run on the connections it has. Workers need command protocol 11.
- Cache entries that a BuildKit command (`run --image` or a BuildKit profile) mounts are saved under the entry's tag and platform instead of under the image, so a changed or rebuilt image restores them. Every entry is kept across image changes, including installed dependency directories such as `vendor/bundle` or `node_modules`; keep installed dependencies in the image and use entries for files the command can regenerate, such as compiler output. Mounts saved by earlier releases were keyed by image and are not restored, so the first writable run after upgrading starts each entry empty and saves it under the new key.
- BuildKit commands report cache entries in plain lines under the command's output, such as `Restored cache entry deps in 1.3s`, `No saved copy of cache entry deps; it starts empty` and `Saving cache entry deps`, instead of the builder's `boringcache cache mount …` lines; `--verbose` still shows those. After the command exits, the run prints `Saved cache entry deps: uploaded 291 B in 2.9s` for each entry whose save it saw finish; a run on this machine waits for saves only with a managed BuildKit release that reports them. A run whose entries will not be saved says why before the command starts: `--read-only`, `--skip-save`, shards, the machine's restore-only default, no credential that can save, an untrusted pull-request change, or a Machine connection that allows only restores.
- BuildKit commands (`run --image` and BuildKit profiles) run privileged. When the image user is root, the command has every capability, so it can run Docker and Compose, mount filesystems, use devices and change network settings on the builder. A non-root image user gets no capabilities, as with Docker's `--privileged` and `--user`; `sudo` in the image can still raise them. The image pull and checkout copy stay unprivileged. Both BuildKit daemons the CLI starts allow BuildKit's `security.insecure` entitlement; a `docker` or `buildkit` build gets it only when its own command asks with `--allow security.insecure`. The CLI warns before a privileged command on an SSH remote, whose changes remain after the run, and on the caller's own machine before the first privileged command each builder runs, including a builder that a `docker` or `buildkit` build created, except on a GitHub-hosted runner or a self-hosted runner acknowledged as disposable. Later commands on that builder do not repeat the warning, and a recreated builder warns again. `run --dry-run` prints `Privileged: yes`, and its JSON includes `"privileged": true`. The local managed builder restarts once to pick up the new daemon setting, and a source build needs the matching runner from `make runner-dev`.
- Azure remotes can start as soon as the caller verifies the worker's Azure-signed identity. Run Command can supply the key if it returns before direct proof is available.
- Daytona workers on the default sandbox image keep attempt files and BuildKit state on the sandbox's ext4 disk at `/var/lib/containerd` instead of the overlay root, where a cache mount holding a Docker data directory fails. Set `worker.storage-path` to use another path. A remote with its own `image` keeps the host's default locations.
- A fork or unknown pull request that asks for a remote no longer runs on the caller by default. With the default `fallback = "fail"`, `run`, `docker`, `buildkit` and `bazel-reapi` stop before reading credentials and name the setting; with `fallback = "local"` the command runs on the caller without BoringCache caching, as before. Outside GitHub Actions this applies to every pull or merge request the CI provider reports, including one from the same repository.
- `run --remote` needs a BoringCache credential on the caller for every run, including a command with no cache entries, so the run is recorded in the workspace. Without one it stops before allocating compute and names `boringcache login`, a BoringCache token in the environment, or `boringcache ci connect`; `--dry-run` shows the same reason. A local `run` without cache entries still needs no credential.
- A remote command with no cache entries and no cache proxy no longer sends BoringCache tokens or a Machine connection lease to the worker. `--dry-run` already showed no credential for such a command; the worker now matches it.
- `boringcache --help` lists `run`, `remote` and `runs` together under RUN, after GETTING STARTED. The description says the CLI runs build commands locally, in CI or on a remote machine with a shared build cache, Artifacts and a private container registry. Command names and flags are unchanged.
- AWS and Azure workers connect to the caller over TLS on TCP port 443 instead of SSH. Before upgrading, allow port 443 from the caller in the AWS `security-group-ids` or the Azure source CIDR rule; workers no longer listen on port 22. The AWS subnet or Azure VM also needs outbound HTTPS so the worker can download BoringCache. Only released CLI builds can start these workers. Azure's `ssh-source-cidr` is now `source-cidr`; the old name is still accepted.
- Avrea, Luxor, Namespace and Daytona workers run commands and Docker, BuildKit and Bazel builds over the same TLS connection as AWS and Azure, carried inside the provider's SSH session, so the worker opens no port. From the same caller, a command took 26 ms instead of 47 ms on Avrea, 98 ms instead of 211 ms on Namespace, 100 ms instead of 193 ms on Daytona and 160 ms instead of 316 ms on Luxor. A command stopped by a signal exits 128 plus the signal number (143 for SIGTERM) on every provider. The SSH user must be root or allowed `sudo -n`, as before. Daytona native commands without `known-hosts-file` still run through Daytona's Toolbox API.
- Borrowed SSH hosts use the same connection inside their SSH session, so builds on them no longer need the server to allow Unix socket forwarding (`AllowStreamLocalForwarding`). Each run writes a key to `/run` on the host and removes it with the temporary worker CLI when the run ends, including after Ctrl-C. If the caller is killed outright, the worker stops the command and the key stays until the host reboots; only that run trusted it.
- When an AWS or Azure worker fails to start, the error names the step that failed (download, local NVMe or listener) and its last line of output. The worker downloads a released BoringCache from `artifacts.boringcache.com` first and from the GitHub release if that fails, and checks the download against the SHA-256 the caller expects. A canary that was never released downloads from GitHub.
- Remote workers and the BuildKit cache-mount worker use only the exact release of the calling CLI. A remote run with a missing release stops with an error that names it, and local cache-mount offload reports it and continues with the ordinary BuildKit cache. Before, a canary build used the stable release with the same version number, which could be a different build. A remote worker now reports the release built into it, and an installed worker from another build is replaced.
- A remote command, prepared image command or Docker/BuildKit build that fails or is cancelled returns once the provider accepts deletion of its machine, as a completed one already did. Docker and BuildKit builds now return the same way after they complete. Azure accepts when the resource group reads `Deleting` or is gone, so Ctrl-C no longer waits about three minutes for the group to disappear. The CLI prints the machine and its recovery reference. Failed allocations, queued shards and `doctor --connect` still wait until deletion is confirmed.
- `onboard` suggests a workspace name from the project folder and shows local build commands and adapter guides after setup. If approval expires, `onboard` and `login` tell you which command to run again.
- `doctor` reports whether the save token and workspace checks passed.
- `boringcache rm` deletes the exact stored tag name it is given, as `boringcache tags` and `boringcache inspect` list it. It no longer adds the platform or Git branch suffix that `save` adds, so deleting `deps-linux-amd64` no longer looks for `deps-linux-amd64-linux-amd64`. `--no-platform` and `--no-git` are still accepted and change nothing. When a tag is not found, `rm` names the `boringcache tags --filter` command that lists stored names. `rm --json` prints each tag's result.
- `boringcache tags` prints full tag names instead of cutting them at 32 characters, and `boringcache workspaces` prints full workspace names.
- The restore and save commands that `boringcache inspect` suggests add `--no-platform --no-git`, so they name the inspected entry exactly.
- The managed sccache recommendation is 0.20.1, which includes the Windows response-file fix for long Rust command lines. The Cargo and sccache adapters now default to `SCCACHE_ALLOW_INCREMENTAL=1` so explicitly incremental builds can still cache non-incremental crates.
- AWS and Azure local NVMe working storage is formatted without reserved blocks and mounted with `noatime`. Sizes with several local NVMe disks use one RAID 0 array across all of them instead of only the first.
- A remote with local NVMe rejects a `worker.storage-path` other than `/mnt/boringcache`, which it previously accepted while still formatting and mounting the NVMe disk. The text `--dry-run` output shows NVMe working storage on the `Machine:` line.
- A local NVMe failure on AWS includes the worker's reason in the error. Azure local NVMe detection also accepts `Microsoft NVMe Direct Disk` without a version suffix.
- AWS remotes accept `disk-gb` up to 16,384 GiB, the gp3 size limit, instead of 200 GiB. `bin/remote-aws-policy` accepts the same range and still bounds the role to the configured size.
- Azure remotes with `local-nvme = false` run builds on a 256 GiB Premium SSD root disk by default instead of a 32 GiB Standard SSD. With local NVMe the root disk stays a 32 GiB Standard SSD.
- Remote `--dry-run` reports which BoringCache credential the worker would receive: a CI workload identity, environment tokens, a saved token, or none. When the run would restore only, the read-only line gives the reason. The preview does not contact BoringCache.
- A remote run without a CI workload identity or a restore-capable token stops before allocating compute. The error names both ways to provide one.
- The CLI creates the mount and PID namespaces for remote commands, remote adapters, Bazel actions and native BuildKit itself instead of running the image's `unshare`, so the result no longer depends on which `unshare` the image ships; BusyBox `unshare`, for example, rejects `--kill-child`. Native BuildKit no longer needs `sh` or `mount`. Remote workers still need util-linux `findmnt` for the storage check. The worker check now runs the namespace step and reports a worker that cannot create the namespaces.

### Removed

- The `command-prefix` run profile key. Put the wrapper in `command`, for example `command = ["mise", "exec", "--", "./bin/test"]`; a command passed after `--` runs as given. A profile that still sets the key fails to load.
- The `bootstrap` key on AWS remotes. Put workload tools in the AMI set by `image`; `local-nvme` still prepares instance-store disks. A remote that still sets the key fails to load.
- The experimental `setup` and `setup-inputs` run profile keys and the `run --setup` and `--setup-input` flags. A BuildKit command now gets its tools from its image: build an image from a Dockerfile, for example with `boringcache docker --publish-image`, and set `image` to it. A profile that still sets either key fails to load. Profiles without them keep their saved cache mounts. In `run --dry-run --json`, `setup_cache` is now `cache_transfers`, and `setup` and `setup_inputs` are gone.

### Fixed

- Updated the Rust pinning dependency `pin-project-lite` to 0.2.19.
- A remote run no longer stops with "Selected inputs changed" when a file is created or deleted beside the selected source while it is compressed, such as an editor swap file or a log. A run still stops when a selected file changes or disappears, and the error now names that file.
- When a publisher trust provider fails before it reads its request, the error gives the provider's exit status and diagnostics. Before, depending on timing, it could say only that writing the request failed.
- A CI job whose Machine connection allows only restores, such as a pull request, runs adapter and BuildKit commands without saving. Before, `run --image` with a cache entry started the builder and then stopped with exit 78 and `This CI workload has restore-only access`, without running the command. A BuildKit command now says `Cache entries will not be saved: a run for an untrusted pull-request change only restores them`.
- `boringcache auth logout` leaves `~/.boringcache/config.json` without a token, and the CLI no longer treats that file as a credential. Before, a run with only `BORINGCACHE_RESTORE_TOKEN` counted itself as able to save and its restores failed with `No authentication token configured`. Now it restores with the restore token and skips saves. Settings in the file, such as the default workspace, still apply.
- When a script runs an sbt adapter command, for example `boringcache sbt -- bash ci/build.sh`, the adapter stops the sbt server with `sbt` from `PATH`. Before, it ran `bash shutdown`, which failed with a warning and left the server running. A program whose name starts with `sbt`, such as `sbtn` or `./sbtx`, still stops the server itself. When `sbt` is not on `PATH`, the warning says so.
- Avrea, Luxor and Daytona machines are deleted when the provider refuses the first deletion request only for the moment. Cleanup sends the request again for up to 30 seconds when it gets no answer or an answer that can change (HTTP 408, 409 or 429, or a server error other than 501 and 507), and then names the provider's last answer. Before, one such answer left the machine running. A stopped 20-shard Avrea run left 12 VMs, and in a reproduction Avrea answered a deletion sent before the VM was ready with HTTP 409, then accepted it seconds later. A Daytona run on a lossy network left 20 sandboxes, and the cleanup warnings that were read named a failed inspect request.
- The remote connect step connects again for up to 60 seconds when the worker's SSH server resets the connection before login, waiting longer before each attempt (1 to 4 seconds, times a random factor between 1 and 2) so shards that were reset together do not connect again at the same moment. Luxor's shared SSH gateway reset 1 to 3 of every 10 shard connections, and each reset stopped the whole `run --shards` run. At 20 shards, three attempts 1 and 2 seconds apart still lost up to 4 shards in a run; with the spread, three 20-shard Luxor runs lost none.
- When a shard stops before start because another shard failed, and its machine is not confirmed deleted, the warning and `shards.json` give the provider's reason. Before, they showed only `deletion not confirmed`.
- The summary after `run --shards N` lists every shard that needs another run, including shards that were stopped or never started. Before, it printed a retry line only for shards whose command failed.
- When the provider has no capacity for another machine during `run --shards N`, the shard waits for another shard of the run to delete its machine and then asks again, and the run keeps one machine fewer at a time from then on. When no other shard of the run holds a machine, the shard fails with the provider's answer. Machine time in `shards.json` does not count the wait. Avrea's HTTP 409 on VM creation, which it returns when the organization's VM or vCPU cap is full, now counts as a capacity refusal, so it also moves on to `fallback-remotes`. Before, the refusal stopped every shard that had not started; a 20-shard Avrea run stopped when the per-user cap of 20 VMs was full.
- A shard that fails before start because the provider had no capacity, a provider request got no answer, or the worker reset every SSH connection before login no longer stops the other shards; the retry line names it. Any other failure before start, and any failure whose machine the provider did not accept for deletion, still stops the shards that have not started.
- Avrea, Luxor and Daytona refusals give the provider's own words after the HTTP status and error code, for example `Avrea create VM returned HTTP 409: Organization … cannot fit 32 more vCPUs under its cap of 256 VM vCPUs`. Only a top-level `detail`, `message` or `error` text is used. Credentials are removed, the text is cut to 300 bytes, and it is left out when it contains the provider token. An HTTP 401 still shows only which credential to use.
- On a remote worker, a native command's HOME is also mounted over the worker account's home directory, so Gradle and other tools that look up the account's home use the same files as tools that read HOME. Before, Gradle on a root worker read `/root/.gradle`, never loaded the Gradle adapter's init script, and ran every task without the BoringCache build cache, with no warning. The host's own account home is unchanged; files under it are hidden from the command.
- A failed BuildKit cache-mount restore or save now prints a warning naming the cache mount and the reason, for example `Failed to save cache mount docker-data: …`. Before, the CLI printed nothing of its own, and a `run` command's save error appeared only in the BuildKit daemon log. With `--fail-on-cache-error`, the warnings are printed before the existing error.
- A `run` command on this machine's Docker-managed builder waits for its cache-mount saves before it exits. Before, it exited while they were still running, so it could not report a failed save, and `--fail-on-cache-error` exited 0. This needs the managed BuildKit image with patch 103.
- An adapter run that publishes with a save or stage token checks the token before the build starts. When the token cannot write, or a cache tag the run would write is outside the token's tag scope, the run stops under `--fail-on-cache-error` and warns otherwise. Before, the refusal appeared only when the cache was exported at the end of the build.
- Verbose proxy logs no longer carry a warning for every background upload held for the final save while cache storage reads are slow; they carry one info line when the pause starts. A stream resumed because it is slow is logged as a resume rather than a failed download, and a large layer fetched with ranged streams by default no longer reports a 0.0 Mbps probe.
- `boringcache workspaces` no longer stops with a panic on a long workspace display name that contains multi-byte characters.
- When the Cargo workspace is one directory of a larger repository, `boringcache cargo` restores source timestamps only for the workspace and the files its build reads, so Git no longer re-reads every unchanged file in the repository after the command.
- An AWS worker whose local NVMe preparation fails stops the attempt and names the failed step, without waiting for the 600-second startup deadline.
- An AWS or Azure worker that starts but cannot be reached from the caller now stops after 60 seconds with the connection error and names the rule to check: `security-group-ids` must allow TCP port 443 from the caller on AWS, and `source-cidr` must include the caller's public address on Azure. Before, an unreachable AWS worker waited for the 600-second startup deadline and reported a generic timeout.
- Native `boringcache run --remote` commands start with `LANG=C.UTF-8`. This aligns locale-dependent ccache keys with builds that use the same locale. Pass `--env LANG` to use the caller's value.
- A remote run that requests `--write` or `--stage` without a credential that allows it prints a warning and restores only. Before, it switched to restore-only without saying so.
- A CI run whose Machine connection approves a different workspace than `.boringcache.toml` or the configured default warns once and names both. The approved workspace is still used.
- A first Docker or BuildKit run no longer logs a warning for each platform tag that has no cache manifest yet. Other startup manifest failures still warn.
- A remote worker that installs BoringCache from a release names the release it installed in the install line and its errors. The `--dry-run` preview names the release the caller requests. Before, both showed the package version, such as 1.50.2, for a canary build. For a Namespace remote with a `worker-image`, the preview names the image's CLI instead of saying the caller's release is installed on first use.
- A remote worker applies the caller's `RUST_LOG` filter. Before, any debug directive, such as `RUST_LOG=error,boring_cache_cli::serve::http::handlers=debug`, made the whole worker log at debug. `boringcache run --remote` commands receive the same `RUST_LOG`, as local `boringcache run` commands do.
- Debug startup logs for `boringcache docker` list the managed BuildKit cache endpoint only. Before, they listed every adapter's endpoint and labelled the tags as generic cache tags.
- `bazel-reapi --remote` actions run on workers whose image has no util-linux `setpriv`, such as Namespace's default image. The worker CLI drops each action's privileges itself, so the worker no longer needs `setpriv`, `env` or `mount`. Before, every action on Namespace failed because BusyBox `setpriv` rejects `--reuid`.

## [1.50.2] - 2026-12-02

### Added

- Set `fallback-remotes` on an owned remote to try up to four other remotes in order when a provider reports a capacity failure and the failed attempt has no remaining allocation. This works with remote `run`, `run --shards`, `docker`, `buildkit`, and `bazel-reapi`. Authentication and configuration errors, cancellation, and unconfirmed cleanup stop the attempt.

### Changed

- Managed ccache setup selects ccache 4.14.4. Bookworm base images include mise 2026.12.0.

### Fixed

- Remote allocation errors report available provider error codes for capacity, quota, and SKU failures.
- Cancelling a remote command or build starts provider cleanup for an owned worker without waiting for graceful SSH teardown. Borrowed SSH hosts still use graceful teardown.

## [1.50.1] - 2026-12-01

### Added

- Daytona native `run --remote` and `doctor --remote --connect` use HTTPS when the remote has no `known-hosts-file`. Setting that file selects SSH. Docker and BuildKit continue to use the regional SSH gateway.
- Use `run --publish-logs` or set `publish_logs = true` in a run profile to save command output as an Artifact. Viewing logs in Runs requires compatible server support.
- Use a GitHub workflow remote to run an approved profile on a GitHub-hosted runner. A BuildKit profile can run multiple shards in the same job.

- Set a shared worker binary and timeout in `[worker-defaults]` in `.boringcache.toml`. Individual remotes can override them.

- Use `run --shard I/N` to run one numbered shard, or `run --shards N` to run every shard. The command receives `BORINGCACHE_SHARD_NUMBER` and `BORINGCACHE_SHARD_COUNT`. Native fan-out uses remote workers. Local BuildKit fan-out uses one Docker-managed builder. Each fan-out writes a summary and per-shard logs.

- Use `run --remote NAME --checkout HTTPS_URL` to fetch a clean public Git commit on the worker. The caller sends only its sanitized configuration.
- Use `runs compare --receipt PATH --baseline-receipt PATH` to compare executor timings and archive restore outcomes from two run receipts locally.

- Azure workers for `run`, `docker` and `buildkit` use the caller's Azure CLI login. The default worker is a `Standard_F8ads_v7` VM with local NVMe working storage.

### Changed

- Remote command previews list the selected archive entries, base tags and scope before the worker resolves the final tags. Prepared BuildKit previews report that worker readiness has not been checked.
- Adapter help shows options for the selected adapter. Use `run --buildkit --local` to run on this machine’s Docker-managed builder. Cache tags use that builder’s Linux platform.
- Fan-out progress shows the longest-running shard's elapsed time, current runner stage and log directory. The summary shows how to retry a failed shard.

### Fixed

- Update curve25519-dalek to 5.1.0 for [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).
- Remote worker self-installation now sends a `BoringCache-CLI/<version>` User-Agent when fetching release checksums and falls back from a missing canary release tag to the matching stable release tag (`v<version>`), matching the BuildKit cache-mount worker downloader.
- Turborepo clients such as 1.13.4 can upload remote cache artifacts without declaring their length. The proxy validates declared lengths and includes rejected upload headers in cache write error counts.

## [1.50.0] - 2026-11-28

### Added

- `boringcache docker` and `boringcache buildkit` report how long the managed builder took to start or be reused, including image pull time. The CLI waits 100 ms between failed Buildx readiness checks and stops retrying after 30 seconds. A check already in progress can finish.
- Luxor remotes allocate a Linux session for Docker, BuildKit and remote commands. Set `LUXOR_API_KEY` on the caller. Configure the session with `cpus`, `memory-mb` and `disk-gb`.
- Avrea remotes create Linux VMs by `size` and optional `os-version` for Docker, BuildKit and remote commands. Set `AVR_TOKEN` and `AVR_ORG` on the caller. The CLI verifies the VM’s published SSH host key and requests deletion when the workload ends. Use Namespace’s `architecture` option or an existing SSH host when you need to select an ARM64 worker.
- After restoring a Cargo target, `boringcache cargo` reports each restored workspace build-script output, for each profile, that watches a path in the checkout's Git metadata which changed after the output was written or is missing, with both times. If the build uses that output, Cargo reruns the script and rebuilds its package and dependents even on the same commit; the restore, the build and its outputs are unchanged. It reads build-script runs in both Cargo target layouts, including the per-unit layout Cargo 1.100 builds by default, reads only the checkout's Git metadata without following symlinks, and stops checking a watched directory after 10,000 entries.
- Experimental remote `run --buildkit` uses a pinned Ubuntu 24.04 base. A profile can select BuildKit with `buildkit = true`, a `setup` script or an `image` of its choice. BuildKit caches setup using its declared input files and executes the command every time. Setup and commands use BuildKit's default worker network, and `--env` forwards explicit non-reserved variables to the command without entering cached setup layers. Setup and the command run as the Linux image's configured user. Named cache mounts require a root image user. File output delivery and receipts are pending. Linux and macOS packages include the execution helpers. Private BoringCache images use the caller’s workspace token or CI workload identity. Dry-run validates the image, forwarded environment names and setup files. Worker timeouts return exit 124 and identify the setting to change.

- `boringcache gha` sends a cache report when it stops, so Insights shows hits, misses and bytes for its runs.
- `bazel-reapi --remote NAME` keeps Bazel on the caller and provisions a Linux worker for REAPI execution and caching. Read-only builds keep new inputs and results local to the invocation; cacheable writable results use the shared cache. Linux ARM64 workers require `ISA=arm-a64` and AMD64 workers require `ISA=x86-64`. The worker must provide util-linux `setpriv`.
- Remote workers can use scoped renewable BoringCache access from the caller's CI broker. Prepared working storage keeps command data, native BuildKit state and Bazel actions on a selected filesystem with stable tool paths.
- Run profiles can set `command-prefix` to prepare an environment around an explicit or saved command. Local runs and remote workers apply it once after restore, keeping the invocation directory, streams and exit status.
- Run profiles can set `remote` to run on a configured remote without `--remote`, and `directory` to select the profile for a plain `boringcache run -- COMMAND` from that directory, including from a package with its own `.boringcache.toml`. `--local` runs on this machine instead. Older CLIs reject these configuration keys.
- Experimental Linux ccache options forecast native cache outcomes for prepared CMake/Ninja targets using GCC or Clang, or collect compiler CPU and maximum process RSS during a build. Forecasting requires a fresh planning tree with all compiler inputs ready and object files absent.

### Changed

- On every host with at least 4 GB of memory, startup warm width follows one rule: up to 1,000 requests, with two open files per request after 512 for idle connections. The separate defaults of 2,000 requests on GitHub-hosted runners, 100 on other NVMe machines and 50 elsewhere are removed. When the soft open-file limit is below the 2,512 files that 1,000 requests need, such as the 256 of a default macOS shell, the proxy raises it as far as the hard limit allows, and the wrapped command inherits the raised limit. A warm of 1,000 or more objects averaging 64 KiB to 1 MiB starts at 64 requests and can widen to the shared 192 MiB in-flight bound instead of stopping at 256. On a Mac, a warm of 30,002 objects (39 MB) took 9.5–11.9 s instead of 127–129 s, and a 1,955-object, 778 MB Go warm took 11.3–11.6 s instead of 13.4–14.3 s.
- Adaptive transfer admission (startup warm, on-demand reads, archive restores, OCI blob reads and save uploads) judges a wider setting only by requests that started at the new width, against the average of the windows spent at the previous width. When those requests raise neither bytes per second nor completions per second by 5%, admission returns to the previous width and waits 4 seconds before widening again. A failed request halves the width only when it started after the last cut, so a burst of slow responses from one width cuts it once. After a transport failure, admission widens in steps of a quarter and no longer doubles for the rest of that workload.
- Cargo target pruning removes, at any target size, an older build of a unit that a dependency or version change replaced, and rustc incremental sessions older than the newest in each directory. A target that switches back to a removed build keeps both builds after one rebuild. The summary prints sizes in binary units, with exact bytes in `boringcache prune cargo --json`.
- Schema-v1 run and adapter previews retain `proxy.oci_hydration` with the value `metadata-only`. OCI layer bodies are fetched on demand.
- When a writer first reports at shutdown after more than 32 read-only sessions, the next session keeps its warm history if the last retained report at or before the writer’s start records the same KV version. This also works when cleanup runs between a writer’s batches. The CLI recognizes the accepted report even when the readers advanced its generation.

- Startup warm trials follow how much of the recent trials the build read. Each warm-set observation reports the bytes of new-output trials it was offered and the bytes of those the build read, whether warmed or fetched on demand. The next trial budget is twice the trial bytes the build is expected to read: for each of the last 32 observations from sessions that were not read-only, its read share applied to trial bytes up to the size it was offered, plus all trial bytes beyond that size, which have no read evidence yet. The highest result is used. A build that reads its trials once in several runs, as the Go Hugo benchmark does, keeps them. The 8 MiB Nix and 128 MiB compiler and task-cache minimums are unchanged. Before, the budget was twice the recent-read bytes whether or not trials were read, and the Nix Zed benchmark warmed 2.16 GB of trials that no run read. Servers and clients without the new fields keep the earlier rule. Session summaries add `startup_prefetch_trial_expected_read_bytes` when the budget comes from those shares.
- Eager proxy startup keeps warming after it reports ready. When the startup warm is still running after 295 seconds, the proxy reports ready as before and the warm continues in the background until it finishes or the proxy shuts down. Before, the proxy stopped the unfinished downloads and served those objects from storage for the rest of the build, and a Bazel action-cache hit checked each output that was not local in storage. The startup warm also selects no more than the local blob cache can hold; a larger selection warms the smallest objects that fit. Before, a Codex Bazel tag selected 214 GB for a 64 GiB cache and downloaded objects that the cache then evicted. The storage download limit now adds the warm's width, plus up to 16 second downloads it starts for stalled objects, to the on-demand ceiling, so a warm that continues in the background cannot hold the permits a build read waits for. Before, one limit sized for the larger of the two served both. A startup warm of objects larger than 16 MiB on average keeps at least four downloads running, or one per object when there are fewer, and still narrows under storage pressure. Before, objects averaging more than 32 MiB warmed one at a time; the Pants benchmark warmed 62 missing objects averaging 54 MB at a width of one, taking 26 to 82 seconds.
- Bazel, Bazel REAPI, Pants, Buck2, sbt and Moon sessions learn from warm-set history. The startup warm takes the current action results and their Tree and Directory metadata, plus the objects the last one or two sessions read, instead of every output the action results reference. Outputs outside that set download when the build asks for them. Without history the warm is the action results and metadata, and a failed current-version load no longer falls back to warming the whole tag. A session that reads back an object it wrote before publishing it now records that read for the next session's warm. A session whose startup warm reaches the readiness deadline while it scans action results still reports its reads. The run summary names this policy `action-results-recent-reads`.
- Bazel HTTP and REAPI action-cache hits check their outputs against the cache index the proxy loaded at startup, instead of sending a storage request for each output on every hit. When storage returns 404 for a listed object, or the server reports it missing, the proxy treats that object as absent for the rest of the session, reports it so the server can confirm it and accept a new upload, and checks each remaining output in storage once. Bazel runs an action locally when it cannot download that action's outputs, and retries the build once through `--experimental_remote_cache_eviction_retries` when a later action needs an output that is gone. Other adapters treat an object that storage reports missing the same way and report it for repair. A storage 404 followed by a link refresh that the server also answered as missing returned a 500 error to the client; it now returns a 404 miss.
- The cache proxy sizes its local upload spool from free disk: a quarter of the free space on the spool's filesystem at startup, between 256 MiB and 64 GiB, instead of a fixed 2 GiB. HTTP cache writes, REAPI uploads, Bazel worker outputs and write-through uploads share that budget, and a file linked into several places counts once. A write that finds the spool full asks for a flush and waits, up to 5 seconds for HTTP cache writes and 30 seconds for worker outputs, before it is refused with the existing status. Unknown-length HTTP writes reserve bytes incrementally before writing chunks, Turborepo writes reserve body and metadata sidecars together, both HTTP and REAPI HTTP/2 listeners fit per-stream windows inside the 32 MiB connection window, cancelled partial ByteStream writes close their spool file handles while preserving committed offsets, and queued ByteStream writes retain offset-zero status if their deadline expires before admission. Before, a build that wrote more than 2 GiB between flushes logged `KV spool budget exceeded` and skipped those uploads even with free disk. `BORINGCACHE_MAX_SPOOL_BYTES` still sets the budget.
- Daytona remotes (`provider = "daytona"`) use Daytona's current platform at api.daytona.com and need a project API key from app.daytona.com in `DAYTONA_API_KEY`. Local commands still accept repositories that declare a legacy Daytona `snapshot`. To use that remote, remove `snapshot` for the default image or set `image` to an image registered in the Daytona project. Daytona does not publish host keys for its regional SSH gateways, so the gateway's key must be in `known-hosts-file` or your SSH known hosts.
- Git and platform scoping follow the configured policy even when a cache tag contains words such as `-main` or `-pr-`. Distinct branch names such as `feature/a` and `feature-a` use separate keys. Jobs on a newly separated branch can restore from the default branch and then populate the new key. Use `--no-git` for an intentionally shared Git tag and `--no-platform` for portable cache data.
- The bundled TLS root certificates that the CLI adds to the platform's trusted roots for API and storage connections come from webpki-root-certs 1.0.12, updated from 1.0.11.
- Every cache session that asked for a key reports the objects it read for warm-set prediction, including `--read-only` sessions, sessions whose command exits non-zero and sessions whose startup warm reaches its deadline. The next session warms what the last two sessions read. A session that published nothing reports its reads without its new writes. Read-only sessions report only to servers that accept reads from restore tokens. A report that loses a concurrent race with another session is logged at debug level.

- Remote runs include nonignored new source files and report lifecycle timings; source compression overlaps machine startup after admission checks. Completed on-demand AWS runs return when AWS accepts termination, while startup failures and cancellation retain confirmed cleanup.
- Local Cargo target snapshots preserve hardlinked build outputs on Unix while keeping each worktree's files separate.
- The Go cache helper used by `boringcache go` and `boringcache run` answers Go's cache requests as each one completes instead of one at a time, up to 64 at once. If Go closes the response pipe, the helper exits 141 and cancels pending requests even while stdin remains open. Reads fetched on demand no longer wait behind each other. Each put body is held in memory once while it uploads and is written for Go, and decoded put payload in flight is limited to 256 MiB.
- When `boringcache cargo` starts from a restored target snapshot of the current sources, the sccache proxy serves cache entries on demand instead of downloading its warm set before the build. Without a snapshot, warm-up is unchanged. A `--phase restore` run reports that decision in its phase evidence, and the dry-run plan carries the matching on-demand proxy command, so a separately started proxy can follow it.
- If `boringcache ci run` cannot start its OIDC session, it warns and runs the command without BoringCache credentials. The command keeps its exit status. Pass `--fail-on-cache-error` to stop before the command runs. In the uncached command, `ci trust --json` confirms that saved logins and token files are disabled.

### Removed

- Remove experimental immutable KV snapshots. Tool caches continue using signed KV batches and current-version publication.
- The OCI and Docker cache proxy no longer downloads layer bodies before BuildKit asks for them. It no longer prefetches the next layers in a manifest after a read, no longer acts on BuildKit materialize hints, and no longer has the hidden `--oci-hydration bodies-before-ready` startup mode. Startup still indexes the selected cache manifests. Released managed BuildKit images still send hints; the proxy accepts and ignores them. Session summaries no longer include `buildkit.cache_need_planner` or the body-prefetch counters.

### Fixed

- When the cache API is unavailable while the proxy starts, the startup warm now finishes in the background once the API answers, instead of leaving the build to fetch every object on demand one request at a time. The proxy retries after 1 second, doubling up to 30 seconds, waits while the API breaker is open and stops when the wrapped command exits. A temporary index or download URL failure schedules recovery. An access denial ends recovery, and objects the server reports missing stay on demand. When one download URL batch fails, the warm keeps the batches already in flight instead of discarding them. On a Mac, a 30,002-object Go build with a 10 second API outage at startup finished in 45 s with every read a hit; before, it had read 427 objects after 132 s. Session metadata reports `startup_prefetch_recovery_attempts`, `startup_prefetch_recovered_blobs` and `startup_prefetch_recovery_cold_blobs`.
- Managed Bazel workers limit each Linux action’s processes and threads according to worker capacity.
- Managed Bazel actions preserve declared environment variable names with hyphens.
- Managed Bazel workers copy verified inputs from the session cache into private action files in batches. Cancellation waits for the active file copy to finish. Worker process launches wait for copies to close their writable input files.
- With `--fail-on-cache-error`, adapters that publish through the local cache proxy stop publishing after the server refuses the workspace or token with HTTP 403 or 404, such as a token that can read the workspace but not write to it, or rejects the publication with another client status that a retry cannot change, such as 400, 413 or 422. A 401 is still retried, because a renewed session can restore access. The proxy prints the server's reason once, accepts later cache writes without storing them, as it does in read-only mode, and tries the held writes once more at exit before failing the command. Before, it re-sent the whole pending set every few seconds until exit and filled the local spool, so the build tool waited on retried uploads. Remote Bazel execution keeps uploading action inputs while those writes are held. An input that cannot fit in the spool space they leave fails at once with `FAILED_PRECONDITION`, naming its size, the space left and the held bytes, instead of waiting until Bazel's deadline and holding up the smaller inputs queued behind it.
- `boringcache docker`, `boringcache buildkit` and `--remote` builds no longer fail with "setting config file is not supported for remote driver" when the Buildx config directory contains `buildkitd.default.toml`. BoringCache registers its builders in its own Buildx config directory and passes it to the wrapped command as `BUILDX_CONFIG`. Local Docker runs that select no `buildkitd.toml` use that default file for the managed worker, as Buildx does for builders it creates, and print its path; a default that cannot be loaded or conflicts with the managed worker's settings is skipped with a warning. Errors from starting, restarting or connecting to the managed daemon name the BuildKit config file in use. A persistent builder whose registration points at another Docker engine or port is registered again against its running daemon. Inspect the managed builder with Buildx commands such as `docker buildx history` by setting `BUILDX_CONFIG=~/.boringcache/buildkit/buildx`. Builder entries left by earlier versions stay in the user's Buildx store until removed with `docker buildx rm`.
- Docker and BuildKit report the resolved tag length and the OCI limit when Git or platform suffixes make a cache reference too long.
- Archive dry runs that plan to publish report invalid resolved tags. Archive saves report invalid tags before uploading those entries.
- Managed Bazel actions that omit `HOME` get a private, writable home directory for build tools such as Meson.
- REAPI uploads wait for spool capacity and resume from their saved offsets. Managed Bazel execution selects the transfer encoding supported by the worker when a repository enables remote cache compression.
- The Docker adapter pulls a missing pinned managed BuildKit image itself, retrying up to three times, before starting the builder. A transient registry error such as `unknown blob` no longer fails the build on the first attempt.
- `--native-tool-evidence-json` is written after every native unit source attaches. The file carries the run's unit summary and every listed unit, including ccache compilations and Cargo crates. Go, Bazel and Maven commands write their work units instead of reporting the export as unsupported. When sccache statistics are unavailable, the file contains the proxy-observed counts the run reports. A requested export warns when the command produced no native evidence.
- `run --remote` fork placement and local fallback, and fork runs of `docker`, `buildkit` and `bazel-reapi --remote`, start the local command without Namespace, Daytona, AWS or GitHub OIDC environment variables.
- Concurrent Docker cache publications in one proxy reuse shared layers after their upload receipts commit, avoiding duplicate uploads that can invalidate pending receipts.
- API errors retain validation details and recovery instructions while redacting credentials. CI connection errors explain how to connect each repository or project separately.
- Inspection commands (`analyze`, `candidates`, `check`, `inspect`, `ls`, `misses`, `runs`, `sessions`, `status` and `tags`) no longer start a CLI session, so they do not appear as runs in Insights.
- CI broker renewal preserves its workspace and cannot increase its current grant.
- Selecting the same run profile twice applies it once.
- `--env` without a remote is reported after profile placement, so a profile that sets `remote` can forward variables without `--remote`.
- Remote run receipts use a captured-tree subject, retain the caller's HEAD as context, and omit an unverified clean status.
- Remote `--output` delivery no longer places outputs whose symlinks resolve outside that output. It refuses archive entries below a symlink or file and symlink targets that use `..` after a directory name, and it does not place a declared output that is a symlink or is reached through one. Links from one declared output to another, and links into the rest of the working tree such as npm or Yarn workspace links in `node_modules`, are also refused. The caller keeps its existing copy of a refused output, and a command that exited 0 exits 79.
- Bazel worker slots remain occupied through output capture and cleanup, bounding concurrent disk work.
- `ci connect` and OIDC onboarding name both Workspaces when an approval moves a CI workload from another Workspace, and state when the workload's access to the earlier Workspace ends. They name the workload by its repository or project name when the server sends one.
- Remote cleanup failures mark successful runs incomplete while preserving failed command/build status and verified returned outputs.
- Unix wrapped commands register signal listeners before launch, so an inherited ignored SIGINT does not prevent cancellation from reaching the child.
- Cancelled remote allocations report unconfirmed cleanup and any saved recovery reference.
- AWS remote attempts report completion and cleanup using fields accepted by Runs. Failed preparation still records the command when its workspace has been resolved.
- Remote Docker and BuildKit startup reports provider cleanup failures when an SSH connection cannot be opened, while preserving the original startup error.
- `boringcache rm` prints `Deleted cache tag: <tag>` or `No cache tag found: <tag>` for each tag. Previously both lines appeared only with `-v`, so a deleted tag and a tag that did not exist both exited 0 without output.

## [1.48.2] - 2026-11-15

### Added

- Candidate AWS remotes allocate on-demand or one-time Spot workers through caller AWS CLI credentials, verify guest-generated SSH host keys and disable metadata before source transfer. Cleanup reconciles owned requests and instances; uncertain cleanup retains credential-free recovery information.
- `runs units --session-id SESSION` lists recorded work for one cache session; `--kind cache_lookups` lists its keyed cache operations. Filters and cursor pagination read the existing session-units API with restore credentials. JSON retains the records, evidence state, collection limits and next cursor, with the selected workspace in `workspace.full_path`; missing timing stays absent. Pages without an evidence state fail explicitly.

### Changed

- Managed Docker and BuildKit builds use BuildKit 0.35.0-bc.1 with patched Go and Alpine runtime dependencies. The managed buildctl client is 0.35.0.
- Managed ccache downloads select 4.14.3. The supported minimum remains 4.13.6.
- Remote commands use ordinary host directories for source, HOME, scratch and the CLI, so host Docker bind mounts read transferred files. Source and HOME paths are configurable, existing attempt paths are refused, private directories use mode 0700, and failed directory creation removes its partial result. The candidate requires matching command protocol 6 callers and workers.
- Fork source runs commands and Docker/BuildKit steps locally without BoringCache caching or image publication, regardless of provider credentials or write flags. Connected remote doctor checks refuse fork or unknown source provenance. Trusted `run --remote` attempts fall back locally when preparation fails before start authorization; `fallback = "fail"` stops instead. Once the caller attempts to authorize execution, a failed or disconnected attempt never runs locally again. Cancellation never triggers fallback.

### Fixed

- Cache proxy reads of a key whose flush is in progress no longer return 404 while the flushed body moves into the local read cache. Nix publication could read reference metadata during that interval, so `nix copy` could reject a path because a reference it had just uploaded was not valid.

- Docker Nx builds use an owned cache directory inside the disposable scratch mount, so Nx 24.0.6 accepts the directory without disabling its trust checks.
- AWS bootstrap scripts retain their declared interpreter. Remote command argument errors stop before local fallback can run the command. Commands and builds check configured worker files before allocating compute.

## [1.48.1] - 2026-11-15

### Added

- Archive restores read file timestamp metadata compressed with zstd. Archive saves write it compressed once the BoringCache API turns this on; the API keeps it off for now. On a 13,745-entry Cargo target the compressed metadata was a tenth of the uncompressed size, so a save whose timestamps changed uploads less. CLI 1.48.0 and earlier cannot restore entries saved with compressed metadata.
- The proxy session summary reports `kv_demand_url_max_in_flight`, the most on-demand download-URL requests the proxy had in flight at once.

### Changed

- After an action-cache hit, Bazel, Buck2, Moon, Pants and sbt check that each output is in storage through the same adaptive download admission as on-demand reads, instead of at most 10 checks at once per proxy. Bazel checks as many outputs of one action at once as that admission allows, instead of 16.
- When an on-demand read completes and every queued read fits within the admission's 128 MiB in-flight byte target, the proxy admits the whole queue, up to its ceiling, instead of widening by a quarter every half second. Large bodies and storage resource pressure still widen gradually, as does a queue whose width was cut after throughput fell, until throughput recovers.
- The proxy sends up to 8 on-demand download-URL requests at once (one per CPU, or two per CPU on CI) instead of one. Reads that arrive while every request is in flight still share one batch.

### Fixed

- Cargo source files with the same timestamp now receive a stable order before native and Docker builds. This prevents build-script fingerprints from changing with directory order after a target restore. A target saved with older tied timestamps can rebuild once before a new save records the stable order.
- Split Cargo restore/save phases no longer re-upload an unchanged target first saved from source files with matching timestamps.
- Cargo target directories created by BoringCache now carry Cargo's cache-directory tag, so `cargo clean --target-dir` accepts them and backup tools can exclude them. Targets that already existed before the command retain their tags.
- Bazel sessions read their spawns from Bazel's compact execution log. The adapter adds `--execution_log_compact_file` instead of `--execution_log_json_file` and `--noexecution_log_sort`, so Bazel no longer writes a JSON record with every input of every spawn when the build ends. With CLI 1.48.0, a build of the gRPC repository with 3,789 spawns took about 12 seconds to exit after Bazel printed "Build completed", against 2.7 seconds with CLI 1.47.0. The flag needs Bazel 7.4 or later; the adapter runs `bazel --version` with the command's environment and leaves the command unchanged when the version is older, cannot be read or takes more than 10 seconds to report, and the session reports the reason instead of spawns. A log larger than 256 MiB compressed or 1 GiB uncompressed is reported as too large, and a session lists at most 100,000 spawns.
- Moon, Pants, Buck2, sbt and Bazel over REAPI accept nine metadata hints again. In 1.48.0 the client name counted as one more hint, so a command with nine failed with "Proxy metadata hints support up to 9 unique keys", and with fewer it could take the slot kept for the cache tag. The client name is now added after every hint 1.47.0 sent, only into a free slot, and gives that slot up to the cache tag.
- Maven sessions run with `-fae`, `-ff`, `-fn` or Maven 4's `-fos` read the build cache report again. 1.48.0 read those options as `-f` with a file name and looked for the report in the wrong directory.
- Go sessions no longer count the built-in `unsafe` package as a cache hit, and they list a link whose output was already current as up to date. Test runs and vet checks that ran no command are listed with an unknown outcome instead of skipped, because Go's action graph does not say whether they ran or came from Go's test cache.
- Nix sessions no longer list NAR file transfers as cache lookups; narinfo lookups are still listed.
- A session's lookup list is marked truncated when the proxy drops a keyed operation because its event queue is full. In 1.48.0 the list looked complete.

## [1.48.0] - 2026-11-13

### Added

- Check remote configuration and credential sources with `doctor --remote`, or prepare a worker explicitly with `--connect`; repeat `--tool` for required host executables.
- A `[profiles.<name>]` table in `.boringcache.toml` can list `outputs` beside `entries` and `command`. `boringcache run --profile <name>` declares them as if each were given with `--output` before the outputs on the command line, so the run checks and reports the files its command produces. An archive phase (`--phase`) and adapters that reference a profile ignore them. Older CLIs reject a `.boringcache.toml` that sets `outputs`.
- Run receipts record who produced them in `issuer` (`kind: caller`, `authentication: none`) and give each problem in `verdict.reasons` a code, such as `command-failed`, `output-missing`, `output-not-delivered` or `cleanup-failed`, so a reader can tell a command failure from an output delivery or cleanup failure. `verdict.problems` keeps the same sentences. A reserved `extensions` object holds data from other producers; the CLI writes none and keeps one it receives from a remote worker. The format stays `boringcache.run-receipt.v1`; earlier receipts remain valid.
- Every adapter session reports its build tool's work in one unit evidence block: the unit kind, whether collection worked, what the source can establish, whole-command counts in the tool's own units and the 20 slowest observed units. Tools that report only totals, such as sccache and ccache, report those counts, and tools whose unit reports BoringCache does not collect yet, such as Nix, report that gap instead of zero work. Gradle task and BuildKit step detail moves into this block; their earlier session lists keep their counters.
- Go sessions list every build action from Go's action graph: package, mode, timing, CPU time, whether it ran or came from Go's cache, and the chain of dependencies that finished last. The adapter adds `-debug-actiongraph` to `go build`, `install`, `test`, `run` and `vet`, after a leading `-C` directory flag; Go's action IDs, and so its cache keys, do not change.
- ccache sessions list every ccache invocation from its statistics log: hit or miss, local or remote cache, and why a call was not cacheable. ccache logs no per-call timing.
- Bazel sessions list every spawn from Bazel's execution log: target, mnemonic, runner, whether a remote or disk cache served it, exit code and timing. The adapter adds `--execution_log_json_file` and `--noexecution_log_sort` after `build`, `test`, `run` and `coverage`; action keys and Bazel's analysis cache do not change, and a command is left alone when it already sets an execution log, or when a bazelrc file Bazel loads for it mentions an execution log option, because Bazel accepts only one. On Windows those files include `%ProgramData%\bazel.bazelrc` and both `%USERPROFILE%\.bazelrc` and `%HOME%\.bazelrc`. Command lines, environment variables and inputs are not recorded.
- Maven sessions list every module from the build cache's report: built, or restored from the local or remote cache, with the module's input checksum. Nothing is added to the Maven command, and the report has no per-module timing.
- Moon, Pants, Buck2, sbt and Bazel over REAPI name their client in session evidence instead of the shared runtime.
- Each session also records every cache lookup its tool made through BoringCache, with the cache key's digest, hit or miss, bytes and latency, and uploads them beside the session's work. Nix sessions, which report no work of their own, now list every cache decision.
- Each session that lists units also uploads every unit, not only the 20 slowest, as a compressed unit file in the workspace's cache storage. The file covers every Gradle task event, BuildKit vertex and Cargo, Turbo and Nx unit. It is uploaded after the session report and kept for 90 days, and every unit can be listed for the session. A failed upload never fails the command.
- Turbo and Nx sessions list their slowest tasks with timing and whether a local or remote cache served them. Turbo sessions also record the chain of tasks in which each was the dependency that finished last before the next started.
- `boringcache cargo` records Cargo unit timings with the default sccache compiler cache. It adds `--timings` after `build`, `check`, `test`, `bench`, `run`, `rustc`, `doc`, `rustdoc` and `fix` when the command's Cargo is 1.60 or later, checked with the command's own environment so `RUSTUP_TOOLCHAIN` or `PATH` set for it select the same Cargo, reads Cargo's report after the command, and removes the report it added before the target can be saved. The session reports the slowest compiled or run units with crate, version, target and features, the fresh-unit count, the chain of units in which each was the last dependency to finish, and the time ready units waited for a job slot. The build log gets one summary line. The flag does not change rustc arguments, Cargo fingerprints or compiler-cache keys. Commands that pass a JSON `--message-format` keep their stdout unchanged and record no units; commands that pass `--timings` keep their report.

### Changed

- Managed Docker and BuildKit builds use BuildKit `0.34.2-bc.1`. Gradle task reports include the executing build step, worker and platform; this reporting context does not change cache keys. The managed `buildctl` client is `0.34.2`.

- With `--fail-on-cache-error`, a failed proxy cache read now exits 78 when the wrapped command succeeds. Ordinary misses, successful transfer retries and failed command exit codes are preserved.

- Remote commands see stable `/tmp/source`, `/tmp/home` and `/tmp/tmp` paths backed by separate directories for each attempt. The command cannot see the worker host's existing `/tmp`. Selected Cargo target entries use content-based source-freshness checks without a Git index, including in nested Cargo adapter commands. A remote command rejects a Cargo target archive whose entry is not typed `cargo-target`; set `kind = "cargo-target"` on that entry. Unchanged inputs reuse target state; backdated changed inputs force a rebuild. Source changes during the command skip target publication. Optional local target snapshots are skipped in the private workspace.
- Remote commands transfer source through the same content-defined chunk and parallel compression engine as cache save/restore. The worker verifies and extracts chunks as they arrive. Source preserves exact timestamps, executable bits and contained links, with limits of one million entries and 64 GiB for both the archive and its encoded content. Small contexts skip missing-chunk negotiation. Logs and declared output archives use binary payloads. This requires a matching worker with command protocol 4; source reuse is limited to one worker session.
- Gradle Docker tool caches retain named tasks from completed build commands, including failed builds. Reports keep native invocation identity and include Docker step, platform and worker context when the builder supplies it; reused layers produce no new task events.

- Remote commands retain returned outputs and record cleanup problems when caller cleanup fails. Successful commands with incomplete cleanup exit 79; failed command statuses are preserved. Definitively rejected Namespace create requests do not report an unresolved worker deletion.
- Local and remote commands in a selected workspace can run without cache entries or receipt flags. A command whose cache entries cannot be inferred now runs instead of failing with "No cache entries resolved". Remote commands use the shared workspace selection and require cache credentials only for a cache plan.
- Remote commands and builds check PID/mount namespace permissions before source transfer or BuildKit startup.
- Remote command and Docker previews show the selected machine, authentication requirements, worker installation and whether the machine is deleted or retained. Previews explicitly report that readiness has not been checked.
- Namespace remotes accept `NSC_TOKEN_FILE` and Namespace runner credentials, or use existing `nsc` login/federation when no explicit token is set. Invalid explicit credentials stop the attempt. Rotating bearer-token files are reread during allocation and cleanup; credentials stay on the caller.
- Gradle setup plans collect task evidence across separate build commands. Proxy shutdown retains invocation identities, task outcomes and bounded slow-task details, including evidence from failed builds.
- `boringcache run --key-env NAME` no longer needs `--receipt`, `--output` or `--explain`, because every command run computes the operation key. It cannot be combined with `--phase`.
- With `--remote`, the caller checks the worker's receipt against the receipt format before it places declared outputs. A receipt that does not match is reported as a delivery failure, and outputs are not placed. When the caller cannot write the receipt, that problem is reported with the run's other problems instead of replacing them.

### Fixed

- A cache miss no longer waits while the proxy reloads its list of the tag's entries. When the list is due for a reload, the proxy answers the miss from the list it already has and reloads in the background; misses that arrive during the reload are also answered from that list, and requests after it finishes use the reloaded list. A failed background reload is logged and does not make a `--fail-on-cache-error` run exit 78. A reload that takes longer than 30 seconds is abandoned, and the next one waits for the refresh interval, 30 seconds or 12 seconds for a tag with no entries, instead of starting on the next miss. Previously the request waited for the whole list to download, which took 10 to 18 seconds for a tag with 82,000 to 94,000 entries, and requests that arrived meanwhile could each start another download. ccache's storage helper gives up after 10 seconds without data, so those requests counted as remote storage timeouts, and `--fail-on-cache-error` runs exited 78 after a successful build. A proxy that has not finished loading the list still waits for it. Requests waiting on that load now keep waiting while it receives data instead of each starting another download after 15 seconds; if it receives nothing for 15 seconds, one waiting request starts a new download and the others wait for that one. A request that gives up no longer cancels the load for the requests still waiting on it.
- Managed Docker builds that mount a cache at the Cargo target directory without a mount-cache plan run their `RUN` step unchanged. Previously BuildKit counted every cache mount at that directory as managed and wrapped the step with the Cargo freshness worker, which is installed only when `--mount-cache` or the adapter `mount-cache` setting is enabled, so the step failed at the missing worker. CLI 1.47.0 and its BuildKit `0.34.0-bc.4` image have this failure. The Cargo freshness worker now wraps a step only when the target mount has a mount-cache plan and the worker binary is installed.
- Go cache export files remain available until the wrapped command finishes, so callers such as golangci-lint can read paths returned by a completed Go subprocess. Helpers no longer delete those files when they exit. Go mode in GitHub Actions requires the paired Action update when overriding its pinned CLI version.
- Archive saves accept up to 512 MiB of restore metadata (each entry's path and modification time) instead of 128 MiB. A Cargo target with 412,844 entries exceeded 128 MiB, and its save failed after the build with "Invalid archive metadata descriptor". CLI 1.47.0 and earlier cannot restore an entry with more than 128 MiB of metadata. A save above the new limit reports its entry count, metadata size and the limit.
- Compiler and task caches keep their startup download selection when a job ends with commands that never ask the cache for a key, such as cargo-fuzz or Make runs that only reuse local outputs. Previously two such commands replaced the selection, and the next job's first build downloaded every object on demand. Commands that ask the cache and find nothing still update the selection.
- Bazel, Buck2, Moon, Pants and sbt action-cache hits whose outputs need a storage location now share batched download-URL requests. Previously the proxy sent one request per action, up to hundreds at once, which slowed each response.
- Nx task evidence is collected when Nx keeps its cache in a per-workspace directory under `~/.nx`, as Nx 24.0.3 can by default. Those runs previously reported no task counts.
- Failed cache restores and API requests name the underlying transport error, such as a refused connection, a timeout or a connection closed before the response. Previously a restore that exhausted its retries reported only "Failed to request CAS blob download URLs", and the local request log recorded only "API request failed after 3 attempts".

## [1.47.0] - 2026-11-04

### Added

- Saved Cargo targets record the Cargo home that built them. Cargo records each dependency by its absolute path under the Cargo home, so a target restored where that path differs rebuilds every dependency; the CLI now warns when that happens and names both paths. `boringcache cargo` keeps using the Cargo home Cargo would use. To share targets between machines, set `CARGO_HOME` to the same absolute path, such as `/usr/local/cargo`, before installing Rust.
- `run --remote NAME` executes cache restore, a command and cache save on a named Linux remote. It transfers Git-tracked working-tree files, streams output and preserves the command's exit status. `--env NAME` forwards selected workload variables. Commands use existing SSH, Namespace or Daytona remotes and remove temporary source and HOME after completion.
- Docker and BuildKit remotes can allocate ephemeral Daytona sandboxes with `provider = "daytona"`. Supply `DAYTONA_API_KEY` on the caller and configure CPU, memory, disk, region and a trusted gateway host key. Custom sizing needs no manual snapshot preparation; advanced profiles can select an image or an existing fixed snapshot. The CLI requests a hard expiry, creates temporary SSH access, and confirms sandbox deletion after completion, failure or handled cancellation. Provider credentials stay on the caller.
- `boringcache run` checks declared outputs and records an execution receipt. `--output PATH` names a path the command must produce. `--receipt PATH` writes a JSON receipt with the operation key and its inputs, the source commit or working tree, the platform and executor, the command outcome and exit code, durations, cache entries, output digests and a `verdict`. `--explain` prints the key inputs before the command and the receipt summary after it. `--key-env NAME` adds a variable to the key; the receipt stores a digest of its value. A failing command keeps its exit code. When the command exits 0 but a declared output is missing or the receipt cannot be written, `run` exits 79 and `verdict.problems` lists each reason. After `run` or an adapter command forwards SIGINT or SIGTERM it never exits 0: a command that exits 0 after the signal makes it exit 130 or 143 and saves no cache unless `--save-on-failure` is set. Each `--output` must be a distinct path, and a receipt cannot be written inside a declared output. With `--remote`, declared outputs return from the worker and are placed only when they match the digests the worker recorded; any other output fails the run with 79. A receipt records what one run observed. It is not a signed attestation, and `run` always executes the command.

### Changed

- Runs records command outcomes without cache activity and shows execution results separately from cache health. `run --publish-results` retains the receipt, bounded logs and declared outputs as an Artifact; remote workers link to their caller.

- `boringcache run` hashes operation-key inputs while cache entries restore and finishes the key before starting the command. Untracked files below cache entry paths are excluded from the key. With `--explain`, key inputs print after restore and before the command.
- `boringcache run --explain` describes a cache entry that restored nothing by what happened to its path, such as `kept the existing files in vendor/bundle; no saved entry` or `no saved entry; vendor/bundle had no files`, instead of `not found`. A run configured not to save prints `Cache save: off for this run (read-only)` or `(--skip-save)`. The receipt records `target_had_files` for an entry that was not found and `cache.save_skip_reason`.

- `boringcache ccache` checks for ccache 4.13.6 or newer and ccache-storage-http 0.8 or newer before it starts the proxy, as `boringcache system requirements ccache --check` and `mode: ccache` already did. Without a helper, ccache used its built-in HTTP storage, which ccache 4.14 deprecates.

### Fixed

- Gradle task reporting reads its output destination during execution, so a new report path does not invalidate the configuration cache. A task-report write failure warns without changing the build's exit status.
- Remote `run` accepts commands with `--receipt`, `--output` or `--explain` when no cache entries are selected, matching local runs. Returned outputs preserve empty directories and unpack sparse files, including compiled binaries, without rejecting their archive entries.

- The ccache prerequisite check looks for `ccache-storage-http` where ccache does: its `libexec_dirs`, the ccache executable's directory, then PATH. It previously checked only PATH, so it could reject a helper that ccache uses or accept one that ccache does not launch.
- After a wrapped build, `boringcache ccache` stops the storage helper for that build's remote storage, including Linux installations with ccache symlinked onto PATH. The stop command previously ran without the build's `CCACHE_REMOTE_STORAGE`, so it left the helper running until the helper's idle timeout. ccache statistics and helper shutdown are each limited to 10 seconds.
- Tool-cache reconciliation waits for this proxy's active write-through uploads before reserving the same blobs again. An upload that remains active after the bounded wait defers publication and keeps its pending bytes; failed uploads still use final reconciliation.
- Cargo target pruning reuses the inventory collected for the completed build and avoids repeated size scans when no outputs are removed. JSONL evidence reports pruning time separately from the adapter shutdown tail.
- Keep storage provisioning and verification guidance in CLI errors so a workspace awaiting storage is not reported as a generic service outage.
- API requests that receive HTTP 501 Not Implemented fail without retries. A server returns 501 when it does not support the request, so retrying added about 3 seconds per request and never got a different result.
- `--publish-image` removes `-t` and `--tag` from the Docker command and prints a warning. Buildx pushed those names as well, and a push the workspace could not accept failed the build. Remote builds remove them before connecting to the server.
- Remote builds name the CLI version, not its release tag, when they install BoringCache on a server.
- Large cache objects on slow storage connections no longer restart from the beginning. When a second fresh connection is also slower than the slow-download threshold, a verified download reads the rest of the object over parallel byte ranges; when ranges cannot be used, it lowers the threshold to a fifth of the rate its connections reach instead of reconnecting again. A proxy blob download that fails or is cancelled keeps the bytes it received, and the next read of that blob resumes from them. A proxy blob download fails only after 60 seconds without receiving bytes, instead of 60 seconds after it starts. Another request for the same KV or OCI blob waits while the first download is still receiving bytes, and sccache and ccache reads no longer time out while their blob download is still receiving bytes. A Bazel build with every action cached previously downloaded one 173 MB output from the beginning four times on a runner with 11–45 Mbps storage connections.
- Parallel cache downloads keep a full byte sample when another range finishes and changes the connection's throughput threshold. A small range could otherwise retry after its next chunk even while making progress. Progress deadlines are unchanged.

## [1.46.0] - 2026-10-29

### Added

- Gradle task evidence includes bounded task names, durations, outcomes, and native execution-reason categories. Task times can overlap, and execution reasons do not establish a remote cache-miss cause.

### Changed

- Archive graph saves upload completed compressed chunks while preparing later chunks. Early and final storage uploads share one adaptive width per save command, up to 64 uploads or `BORINGCACHE_SAVE_MAX_CONCURRENCY`. The width starts at the CPU-based save width, grows while completed upload throughput rises and shrinks when it drops. It is also limited to the number of uploads the measured rate completes in about 3 seconds, and never below the starting width, so a capped link does not queue uploads until they are retried. Final reservation retries missing blobs before publication. Save metrics include early transfers; preparation and upload durations can overlap. Staging still retains all new chunks until the save finishes.

### Fixed

- Proxy runtime shutdown no longer emits a false runtime-stall error after a successful build.

- BuildKit slowest-vertex rankings consider all observed vertices, including those beyond the retained-detail limit.

- Local Cargo snapshot copy restores can run concurrently across worktrees without skipping a snapshot because another restore is reading it. Snapshot capture and eviction remain exclusive.

- Tool-cache publication immediately refreshes its upload plan once after a rejected upload receipt, reusing blobs that another uploader has completed. Repeated conflicts retain pending writes and use the existing retry delay.

## [1.45.0] - 2026-10-27

### Added

- Docker and BuildKit remote targets can allocate ephemeral Namespace workers directly from the CLI. Configure machine size and region in `.boringcache.toml` and supply `NSC_TOKEN` locally or in CI. Provider credentials stay on the caller. Existing Runs show remote details through CLI sessions; existing SSH hosts remain caller-owned.
- On servers that enable CLI sessions and immutable KV versions, tool-cache uploads stage during the build and publish a complete key-to-blob document at session completion. Readers can reuse keys from retained versions. Failed publication preserves the previous version, and older servers continue using the existing KV protocol.
- `runs show` and `runs explain` display per-session cache preparation from compatible servers: the selection reason, available read/trial measurements and native Xcode or BuildKit evidence. Missing measurements stay unreported. Selected bytes are distinguished from transferred bytes. Reports retain native REAPI command names separately from telemetry tool names, and local session summaries carry the same session ID as the API.
- Docker and BuildKit accept `--remote NAME` to build on an existing Linux server over SSH. The local buildctl or Buildx client connects to the remote daemon through a native BuildKit session, including contexts, secrets, SSH forwarding and local outputs. BoringCache does not create or delete these existing SSH servers. The worker runs native BuildKit, so Docker Engine is not required there. `--remote` without a name uses the only remote or the one with `default = true`. The CLI installs its own release on the worker on first use and verifies it against the release `SHA256SUMS`; a non-root SSH user needs passwordless sudo. Cache tags use the worker's platform. The worker keeps BuildKit state per workspace and cache tag between builds and uses fresh state while another build holds it. SSH uses the caller's OpenSSH configuration, shares one connection per build, forwards the worker's BuildKit socket over it, and accepts `identity-file` and `known-hosts-file`; the server must allow Unix socket forwarding.
- A `[profiles.<name>]` entry in `.boringcache.toml` can set `command`, as a string split like shell words or as an argv array. `boringcache run --profile <name>` then restores the profile, runs that command and saves, without `-- <COMMAND>`. A command after `--` replaces it and `--phase` ignores it. An empty command is an error, and so is selecting two profiles that each set a command without passing one after `--`. Earlier CLIs reject a repo config that sets this field.
- An `[entries.<name>]` table can set `no-platform = true` to save and restore that entry without the OS and architecture tag suffix. Use it for portable content such as crate or package sources, so CI, agent sandboxes and dev containers on different distros share one entry while toolchains and installed dependencies stay platform-scoped. `run --dry-run` prints `--no-platform` on the affected commands. Earlier CLIs reject a repo config that sets this field.

### Changed

- `boringcache run` and adapter commands no longer warn when a built-in entry's default directory does not exist, such as `~/.cargo/git` for a project without Git dependencies. `--verbose` still reports the skip. A missing path set by `path`, `path_env` or a manual `TAG:PATH` still warns, and `--fail-on-cache-error` still fails.
- Cache saves report each failure on its own warning line. Entries that failed for the same reason share one line that names every tag.
- `boringcache save` reads the server's features and the state of every tag it saves in one start request, instead of reading features, the previous version, its blobs and the tag pointer separately. With the publication change below, a save that uploads makes four API requests instead of seven for a new tag or nine for a changed one. An unchanged save makes one instead of six when the tag already names the same verified version and that version was used in the last hour; otherwise it makes three, publishing again to refresh the last use. These counts exclude the completion report sent when CLI sessions are enabled. Publication uses the tag version from the start request and retries once against the current version when another job published in between. Servers without the start request keep the previous requests.
- When the server supports it, a CAS save sends its last blob receipts and its manifest receipt with the tag publication instead of committing them in two separate requests.
- Whole-archive restores no longer send a HEAD request before downloading. Storage URLs are signed for GET, so S3-compatible storage rejected it with 403 on every restore. The archive size comes from the API, or from the existing ranged GET probe when the API has none, and the storage region and cache status come from the download response, as the restore report already did.

### Fixed

- Downloads can return to a previously progressing source when its fallback fails, within the existing retry budget. A digest mismatch after combining sources restarts the download before accepting it; a source that fails verification on its own is excluded for that download.
- Nix no longer reuses cached narinfo across adapter sessions. Positive and negative narinfo cache lifetimes are both zero, so a later session checks the current cache metadata.
- Immutable KV caches can reuse a healthy current version and publish fresh results when older history is damaged, without reading past possible deletions. Bazel action writes retain their CAS dependencies, HEAD probes do not publish versions, and required Xcode publication errors propagate at completion.
- Immutable KV publication preserves learned warm sets and Cargo compiler-cache trial suppression. Warm hints follow the exact published version, and concurrent publication makes stale hints fall back to current-version warming.
- OCI layer downloads keep delivering received bytes during parallel range recovery instead of waiting for each complete range. Slow storage can still limit download speed; retries, byte order and final digest verification are preserved.
- Docker and BuildKit show preparation before starting a build. Remote builds report BuildKit-style stages, elapsed times and startup failure or cancellation. Cancellation prints an acknowledgement before stopping the command and cleaning up.

- `boringcache ls` shows complete tags instead of cutting them at 21 bytes, which could split a multibyte tag.
- Docker and BuildKit run evidence counts a step loaded from the cache once. A step that BuildKit reported to two status readers, once before its cache load finished and once after, counted as two steps, so build reports showed extra total and cached steps.
- Docker and BuildKit run evidence reports the time spent pulling and extracting the layers of a step loaded from the cache, as `load_duration_ms` on that step and `loaded_count` and `load_duration_ms` in the totals. It needs a managed BuildKit image that emits `vertex_load` trace records; earlier images report no load time.

## [1.44.0] - 2026-10-23

### Added

- `boringcache buildkit --runtime native` runs patched BuildKit directly on root Linux amd64 and arm64 hosts without Docker. It downloads verified binaries from the pinned managed image, isolates helper credentials per invocation, and supports layer, mount and tool caches. Explicit local `buildctl --addr` or `BUILDKIT_HOST` connects to a compatible external daemon for layer caching and image publication without changing its lifecycle.
- Adapter dry-run JSON includes proxy and cache-check commands and a lookup-hit source. Cache-check JSON includes direct archive and KV hit results, and Cargo restore evidence reports `target_restore` and `cache_hit`.
- `boringcache run --phase restore` and `boringcache run --phase save` run the restore and the save of a profile or entry list as separate steps without a command, for CI systems that restore before a job's commands and save after them. Both phases resolve the same entries, exclusions and tag scope, and a save phase after a restore phase republishes entries that did not change without re-encoding them. `--stage` stages the save instead of publishing it, `--lookup-only` checks availability in the restore phase without downloading, and `--phase-evidence-json` writes a JSON summary that includes `cache_hit`.
- `boringcache restore` accepts repeatable `--exclude-pattern` values. Pass the patterns that the later `boringcache save` of the same entries uses, so that save can reuse what the restore wrote.
- `boringcache run --dry-run --json` lists the supported archive phases in `archive_phases`.

### Changed

- Cache uploads no longer create or renew producer operations. Uploads and publication use the existing staging and receipt APIs.

- Upload receipts echo the server-issued upload identity when available. Cache, Registry and Artifact uploads remain compatible with servers that omit it.
- Cache and Registry blob receipts are committed while a batch uploads, within ten seconds of each finished blob, instead of after the last blob. When the server rejects a receipt because its upload permission expired or the object was replaced, the CLI stages the uncommitted blobs once more and uploads them again. Manifest, archive and Artifact uploads report that cause and ask to run the command again.

- Docker image publication checks and reserves layers already stored in the destination Registry repository before requesting their bytes from BuildKit. Image updates such as `COPY --link` can reuse those layers without downloading them onto the publishing machine. Missing or unconfirmed Registry content still requires an upload, and publication remains strict. After a failed or timed-out Registry check, the remaining layers in that session upload without Registry checks.

### Fixed

- BuildKit cache-mount saves fail when the storage allowance prevents publication, instead of reporting an unpublished save as successful.
- File uploads retry a stalled or persistently slow first attempt on a fresh connection, within the existing retry budget. Later uploads reuse the replacement connection pool. Multipart cancellation drops its body reader, and conditional publications retain their existing timeout and reconciliation.
- Slow-download thresholds adjust as other downloads finish or start. Range recovery retains received bytes and the existing retry limit, while a stricter throughput threshold waits for a fresh sample before retrying.

- Image publication after a cache hit uploads layers stored only in Cache instead of acknowledging a remote Cache mount that Registry cannot use.

- Cache-proxy setup failures retain the selected BuildKit daemon. Requested image publication fails when its required cache credentials or proxy setup are unavailable.
- On-demand adapter plans emit valid proxy arguments. Split archive phase evidence reports unsuccessful saves, withheld Cargo targets and missing credentials without claiming publication or a cache hit.

- Cargo freshness records ignore files excluded from the target archive, including `.rustc_info.json`, so an unchanged fresh-runner restore/save can reuse the exact archive graph.
- `boringcache cargo --phase save` reads the reuse state that `--phase restore` recorded, so archive entries that did not change since the restore are republished without re-encoding them.

## [1.43.3] - 2026-10-22

### Changed

- The managed Docker builder selects BuildKit 0.34.0-bc.1 with Go 1.27.3 and updated CA certificates. Managed buildctl installation selects 0.34.0.
- Managed ccache installation selects 4.14.2, including upstream fixes for storage-helper credential logging, temporary-directory races and Windows file identity. The supported ccache floor remains 4.13.6.
- Archive and Artifact compression use zstd-rs 0.14.3 with bundled libzstd 1.5.7.

### Fixed

- Missing-path diagnostics preserve filenames when a temporary directory contains `eyj`; JWT credentials and signed URLs remain redacted.
- Archive restores in `run` and adapter commands record their reuse state under the entry's `exclude` patterns and `--exclude-pattern` values, the same exclusion list the following save uses. A save on a new runner after restoring an entry with exclusions now reuses unchanged chunks from the restored graph instead of rebuilding the whole archive with `no_published_reference`.
- Archive saves on Unix stage new chunks under the user cache directory when `TMPDIR` is unset and the system temporary directory is a separate filesystem with less free space, such as a memory-backed `/tmp`. The user cache location must be outside the directory being saved; if it is unavailable, staging uses the system temporary directory. An explicit `TMPDIR` still decides the location. When staging fills, the error names the staging directory, the bytes of new chunks written and that filesystem's free and total space.
- Cargo target pruning on Linux and macOS counts a hard-linked file once, so Cargo's uplifted binaries no longer count twice toward `target-budget`, and eviction counts only the bytes that removing the selected groups frees from the target. The over-budget warning splits preserved bytes into outputs in active use, groups without unchanged usage evidence and files outside recognized unit groups, and says when the outputs in active use alone exceed the budget. `boringcache prune cargo --json` adds `active_bytes`, `unproven_bytes` and `scope`.
- Archive and native CAS saves now report a skipped publication when the server keeps a newer snapshot, instead of counting it as saved. `--force` can republish previously stored content while checking that another writer has not replaced the observed tag.
- Archive saves qualify receipts for recently written files after rechecking their settled timestamps, allowing a later unchanged run to reuse the saved graph. Missing or ineligible receipts no longer trigger an unnecessary input-tree scan. Wrapped commands using `--skip-restore` now start native file observation before the server archive format is resolved.

### Security

- Reject the compromised eMudhra certificate chains, including cross-signed paths, and remove the affected trust roots from the bundled certificate store.

## [1.43.2] - 2026-10-19

### Changed

- Docker cache-mount archive saves can find published or restored chunks through a new temporary mount path. Restored chunks remain reusable under a different tag, and corrupt local lookup records no longer prevent valid fallback reuse. File and digest verification remain required.
- Docker startup reuses one Buildx builder inventory and bootstraps an existing managed builder once.

### Fixed

- Docker tool caches discard legacy output-cache mounts when their policy is remote-only or ephemeral. Local read/write mounts, dependency caches and required tool state keep their existing behavior.

## [1.43.1] - 2026-10-19

### Security

- Update rustls to 0.23.46 to include upstream TLS security fixes.

## [1.43.0] - 2026-10-18

### Added

- JSONL diagnostics record why each archive save could not republish its previous archive unchanged, with the previous and new snapshot identities, and how the time after a wrapped command exits divides between archive saves and proxy shutdown.

### Changed

- Saving a restored archive directory that the build left unchanged republishes the previous version after checking file metadata against the restore's record, without encoding the directory again. Restore now records trusted file evidence after the restored files' timestamps settle; previously every save after a restore processed the whole directory and published it again. Changed files, including writes through hard links outside the directory, still take the verified save path.
- `boringcache cargo` stops warming compiler-cache objects from the previous build when that build published a new target directory version. The restored target already contains those outputs. Builds that cannot restore the target fetch the objects on demand.

- Archive restores write files in parallel and set file modification times while writing, instead of in a second pass over the restored tree.
- Archive restores build the local layout index in parallel and emit an `archive_extract` JSONL event with writer and wait timings.
- Archive restores size their file queue and layout index work from available memory. The same pnpm restore completes in a 1-CPU, 512 MB container where 1.42.2 is killed; the layout index is skipped when memory is too low to build it.

### Fixed

- Archive saves that fail because the runner's disk or quota is full say so, name the temporary directory that holds new archive chunks and its free space, and point to `TMPDIR` (`TMP` on Windows) for a larger filesystem.
- Startup warming includes objects that the previous build wrote under new cache keys, including bodies that were already stored under other keys. Reproducible Maven builds and similar tools no longer fetch those objects one at a time on the next build.

## [1.42.2] - 2026-10-16

### Fixed

- Archive saves recheck file metadata before reusing a restored graph, including changes made through hard links outside the cache directory.
- Archive saves verify previous chunk digests when file metadata changes without changing the archive layout. Matching chunks avoid repeated chunking and compression. Filesystems without trusted per-file stat evidence, including Windows, retain layout records for this verification.
- Archive restore timings include local reuse setup and expose its receipt, layout-index, and filesystem-monitor phases in JSONL diagnostics.
- Docker cache exports reserve existing blobs correctly when cache producer tracking is enabled, avoiding unnecessary layer uploads. Manifest aliases publish with independent operation identities.

## [1.42.1] - 2026-10-15

### Changed

- Successful cache operations are quiet by default across commands and adapters. Use `--verbose` for operation details on stderr or `RUST_LOG=boring_cache_cli=debug` for technical diagnostics. Requested reports, JSON, credentials, and wrapped program output remain available.
- Cache failures remain visible when a build succeeds, with repeated proxy failures reported once per session. Successful credential renewal is debug-only.
- Closing a pipe that receives command results exits quietly with status 141 instead of panicking.

## [1.42.0] - 2026-10-14

### Added

- `boringcache docker sign` publishes OCI signatures with local cosign or Notation keys; `docker attach` publishes OCI attachments. Standard signing tools can discover and verify the signatures.
- Shared Notation certificate publisher trust for Cache, compiler/KV, Artifacts and Registry, with pinned roots, signer identities and explicit offline revocation policy.
- `boringcache docker tag` preserves exact image manifests, and `docker index` assembles published platform manifests within a repository.

- Shared cosign local-key publisher trust for Cache, compiler/KV, Artifacts and Registry, with policy-pinned public keys and offline verification.

- Docker tool-cache receipts report the local cache policy the CLI set up for
  each tool as `local_cache`: `remote-only`, `ephemeral`, `tool-state` or
  `local-copy`. The field does not reflect a setting in the build that
  overrides it, such as `TURBO_FORCE`.
- `boringcache docker login` lets stock Docker and buildx get BoringCache
  Registry credentials. It installs `docker-credential-boringcache` next to the
  CLI and registers it for the Registry host in Docker's `config.json`. Stock
  Docker and buildx use these credentials to pull images; publish images with
  `boringcache docker push`. Under a Machine connection each credential request
  gets a new five-minute Registry capability with the session's grant. Without a
  Machine connection the helper uses the save token, or the restore token when no save token is set. A broker
  failure fails the request without falling back to a stored token. The helper
  rejects `docker login` password storage and ignores `docker logout`.
- `boringcache docker pull` names `boringcache docker login` when the Docker
  pull it runs fails.

- Cache session reports describe the machine: CPU model, available CPUs,
  memory limit, disk size and free space of the working directory, and whether
  GitHub hosts the runner. Reports also say when the CLI runs under emulation,
  such as an x86_64 binary on an ARM host or Rosetta on macOS, and name Linux
  guests of Apple's hypervisor `Apple virtual CPU`. On Linux they also include host CPU, disk and
  pressure-stall activity between CLI start and the report. Hostnames and
  environment values are not sent. The local session log now includes the same
  runner and machine fields.
- Track cache uploads and publications under one producer when the server
  advertises lifecycle support. Saves and writable proxies renew ownership
  for named unfinished operations independently of telemetry. Publication settles
  temporary ownership atomically; retries return the original result after later
  tag changes or process end. Expired work uses a new operation under the same
  authenticated process. Archive merges use a new operation for each changed
  snapshot; HTTP retries keep the same operation. Older servers continue using
  the existing write protocol.

- Eager startup predicts independent cache bodies from the last two completed
  sessions and gives new writes one warm trial. The default learns across
  runners when the server supports warm generations. Retention and on-demand
  lookup remain independent; incomplete history uses the current-version set.

- Cache session summaries report how each build used the blobs that proxy
  startup selected, including blobs already in the local cache:
  `startup_prefetch_used_blobs` and `_bytes` count startup
  blobs the build read, `startup_prefetch_unused_blobs` and `_bytes` count the
  rest, and `startup_prefetch_unplanned_blobs` and `_bytes` count blobs the
  build read that startup did not select. `startup_prefetch_demand_waits`,
  `startup_prefetch_demand_wait_ms` and `startup_prefetch_demand_max_wait_ms`
  count reads that waited for a storage download. Startup downloads and
  existence checks are not counted as reads. Bazel and REAPI action-cache hits
  still keep every referenced output in the cache, but only the bodies the
  proxy read are counted as used. Xcode is not covered: its startup copies
  blobs into the Apple CAS store through the same reads as the build, so its
  reads are reported as unplanned.

### Changed

- Reuse unchanged archive contents automatically when the server advertises v3;
  remove `BORINGCACHE_ARCHIVE_SELECTIVE_READS`. Restores still reconstruct the
  complete tree. Missing or unsupported local evidence uses a full read.
  Jobs sharing v3 archive tags require CLI 1.33.0 or later.

- `boringcache docker --tool-cache turbo` sets `TURBO_CACHE=remote:rw`
  (`remote:r` when read-only) in Docker builds. Turbo 2.3.0 and later then
  store task outputs only in BoringCache and no longer fill `.turbo/cache` or
  a cache mount over it; earlier versions ignore the setting. A `--cache` flag
  on the turbo command takes precedence. Turbo exits with "Cannot set `cache`
  config and other cache options" when the command also uses the deprecated
  `--no-cache`, `--remote-only` or `--remote-cache-read-only` flags, or sets
  `TURBO_REMOTE_CACHE_READ_ONLY=true` in a build that can write; Turbo 2.3.0
  also rejects `--force`, which 2.4.0 accepts. Remove `--remote-only` and replace the
  other flags with `--cache`, for example `--cache=remote:r`. `boringcache
  turbo` outside Docker is unchanged.
- With the next managed BuildKit image, `boringcache docker --tool-cache nx`
  and `--tool-cache maven` point the tool's local cache at a directory that
  each `RUN` step gets empty and that BuildKit removes when the step ends, so
  neither the image layer nor a cache mount keeps a second copy. With the
  current managed image, Nx and Maven keep their own local cache and receipts
  report `local-copy`. A cache location set in the directory where
  `boringcache` runs keeps the tool's own directory: `cacheDirectory` in
  `nx.json`, or `maven.build.cache.location` in `.mvn/maven.config` or
  `.mvn/jvm.config`.
- A `TURBO_CACHE` or `NX_CACHE_DIRECTORY` value the Dockerfile sets takes
  precedence over the value `--tool-cache` injects when the build sources the
  tool-cache env file without the managed BuildKit image, or uses the next
  managed image. With the current managed image, the injected `TURBO_CACHE`
  replaces a Dockerfile value.
- Archive exclude patterns from `exclude` lists and `--exclude-pattern` use
  `.gitignore`-style matching. `*` and `?` no longer match `/`, so `release/*`
  matches only entries directly inside `release`. `**` matches any number of
  directories, `[a-z]` and `[!a-z]` match one character, `\` makes the next
  glob character literal, and `!pattern` includes again a path that an earlier
  pattern left out; the last matching pattern decides. A directory pattern with
  an inner slash, such as `vendor/generated/`, now matches only from the top of
  the saved directory; write `**/vendor/generated/` to match it at any depth.
  Root patterns such as `./build/` are case-sensitive on Windows too. A
  malformed pattern stops the command before it runs. Command-line patterns
  follow an entry's own patterns in order, so `--dry-run --json` lists a
  repeated pattern twice. Built-in Cargo exclusions are applied after user
  patterns, so `!` cannot include them again. Unlike Git, `?` and character
  classes match Unicode characters, and only a segment of exactly `**`
  spans directories. Named classes such as `[[:digit:]]` are rejected; use
  `[0-9]` instead.
- Local records of unchanged archive saves from earlier CLI versions do not
  apply to the new matching rules. The first save of each archive entry on a
  machine that kept those records packages the directory again.

- Proxy startup no longer requests storage download URLs for blobs already in
  the local cache, and sizes its download concurrency on the blobs it still has
  to fetch. This applies to the current-version warmup, Bazel and REAPI
  action-result planning, and Xcode warmup.
- Eager startup can request a stalled storage download again. After every
  missing startup blob has been scheduled, a blob up to 8 MiB whose request is
  outstanding and has received no response headers or body bytes for one second
  is requested a second time, and the first complete, verified copy is kept.
  Waiting between retries does not count. Each startup wave allows one extra
  request per 100 scheduled blobs, rounded up, with a maximum of 16. Startup
  waits for the selected downloads to finish; incomplete warmup reports the
  missing blobs and serves them on demand. Cache session summaries report
  `startup_prefetch_hedges` and `startup_prefetch_hedge_wins`. Download records
  in the observability log include admission, response-header, first-byte,
  largest-gap and body times, and mark a second request with `hedge=1`.
- Cargo target pruning observes external plugins on Unix. `boringcache cargo
  fuzz build` and `boringcache cargo fuzz run` start the plugin with a temporary
  `cargo` shim first on `PATH`, so each Cargo command the plugin runs gets
  `--message-format=json-render-diagnostics` and its JSON stays out of the
  plugin's output. Pruning combines the usage of every recorded command, such as
  the `cargo build` and `cargo run` that `cargo fuzz run` starts. The target is
  preserved when one of those commands fails, is still running when the plugin
  exits, uses a non-JSON format or runs another plugin, when a command with its
  own JSON format runs beside another Cargo command, and when the plugin starts
  no Cargo command through `PATH`. A background Cargo command that starts
  before pruning takes Cargo's build lock also preserves the target. Cargo
  commands that a plugin starts through `$CARGO` or an absolute path are not
  seen.
- Managed Docker Cargo steps that run several Cargo commands with the added
  message format combine their usage and prune instead of preserving the
  target. A command with its own JSON format still preserves the target unless
  it is the step's only target-using Cargo command.
- Cargo target pruning recognizes the per-unit `build/<package>/<hash>/`
  target layout that nightly Cargo uses by default, including profiles that
  also contain classic `.fingerprint` and `deps` outputs. Nightly targets were
  previously preserved without pruning.

### Fixed

- `boringcache docker push` now compresses layers that Docker exports
  uncompressed. Docker Engine's classic image store, which GitHub-hosted
  runners use, exports every layer uncompressed, so earlier pushes stored and
  served the full uncompressed size. Layers are compressed with zstd while
  the export is read and upload during the export once the image manifest
  confirms them. In local tests capped at runner bandwidth, the PostHog image
  stored 1.87 GB instead of 6.36 GB, pushed in 49–53 s instead of 109 s, and a
  stock `docker pull` took 47 s instead of 80 s. Pulling zstd layers needs Docker Engine 23 or later,
  containerd 1.5 or later, or a current Podman or CRI-O. Images pushed from a
  daemon that exports compressed layers are unchanged.

- Keep Xcode cache connection settings out of Swift compiler arguments so
  fresh sessions and read-only restores can reuse project Swift compilation.

- Add opt-in Xcode 27 compiler path mapping for equivalent builds in different
  checkout and DerivedData directories. Xcode 26 still requires matching real
  paths. Mapping changes runtime source-file literals to virtual paths; existing
  behavior remains the default. Report the selected mapping strategy and the actual explicit build
  directory in cache evidence.

- Use managed BuildKit 0.33.1-bc.3, which prevents canceled uploads of image
  metadata after cache export, fixes concurrent cache-key snapshots and updates
  runtime security dependencies.

- Accept compatible project-selected sccache, ccache and HTTP helper versions
  in prerequisite checks instead of requiring the audited download pins.
  Report the installed version, preserve supported floors, and enforce exact
  explicit tool-version requests, including buildctl.

- Docker session write totals now include cache layers that BuildKit uploads in
  one request. Previously these sessions counted only the manifest, so a build
  that stored gigabytes of layers reported kilobytes written.
- Session summaries report layers and KV objects that the proxy uploads in the
  background before publication. Docker layers appear under
  `storage.writethrough` and `storage_writethrough_upload_bytes`; KV objects
  under `kv_upload_writethrough_uploaded_blobs` and
  `kv_upload_writethrough_uploaded_bytes`. The final KV flush reports
  `kv_upload_uploaded_bytes`. Publication upload counters and durations are
  unchanged.
- KV write-through failures and storage-pressure skips report under
  `kv_upload_writethrough_failure_*` and `kv_upload_writethrough_pressure_skip_*`
  instead of the Docker `oci_engine_*` counters.
- Saves and writable proxies continue using the existing write protocol when
  producer admission is disabled after capability discovery, before a producer
  has started. Writes already bound to a producer keep their ownership checks.
- Cache operation renewal retries transient failures after 15 seconds instead
  of waiting another five minutes, and restores the normal interval after success.

- `ci run` no longer stops a long build when OIDC session renewal fails. Renewal
  starts when half of each session's lifetime remains and retries temporary
  provider and BoringCache failures until it succeeds, including after the
  session expires. An expired session cannot issue new credentials. The wrapped
  command keeps running; `ci run` reports when authentication became unavailable
  and when it was restored, and exits with the command's status. Previously,
  renewal began 30 s before a five-minute session expired, and two 503 responses from GitHub's
  token endpoint stopped a 77-minute Docker build. No path falls back to a
  static credential. On Unix, `ci run` preserves the 30-second shutdown deadline
  after SIGINT or SIGTERM, including during session renewal and expiry.

- Avoid repeated upload-progress warnings when progress output is disabled.
  Upload errors and byte accounting are unchanged.

## [1.41.0] - 2026-10-09

### Added

- Opt-in Go source freshness for wrapped commands: set
  `source-freshness = true` under `[adapters.go.options]` to preserve unchanged
  tracked-input timestamps across checkouts at the same path. This can retain
  Go test-result cache hits for tests reading repository files. Action setup
  and Docker tool-cache injection require this option to remain disabled.

### Fixed

- sbt remote caching now stores and restores action outputs larger than 1 MB.
  sbt sends them through ByteStream with resource names that start with `/`
  when the instance name is empty; the REAPI endpoint rejected those names, so
  sbt rebuilt the affected actions on every run.
- Release unused glibc allocator pages before `run` and wrapped adapters start
  their command, reducing memory retained after archive restores on GNU/Linux.
- OCI download rates now include admission waits, response waits, retries, local writes and
  verification. Session summaries and events distinguish elapsed download
  rates from body-read wait rates and retain sub-millisecond timing.

## [1.40.2] - 2026-10-08

### Added

- Retain BuildKit CPU, I/O and memory admission counters, bounded body-spool
  measurements, available-memory minimum and sampled daemon RSS when reported
  by the managed image, including checkpoints from failed builds.
- Record the archive process's peak resident memory in `archive_graph_phase.v1`
  events and in the archive worker result.

### Changed

- Cargo target pruning no longer needs `--message-format=json`. A wrapped
  command without a message format gets `--message-format=json-render-diagnostics`
  after its subcommand when `cargo <command> --help` lists it (`cargo clippy`
  uses the `cargo check` options). The CLI reads Cargo's JSON and does not print
  it, so build output looks like a plain Cargo run. Aliases whose expansion is
  all options qualify; aliases with `--` or positional arguments and external
  plugins run unchanged and are not observed. An explicit JSON format still
  forwards stdout unchanged. `cargo doc` records usage instead of warning.
- Managed Docker Cargo target mounts no longer need
  `--message-format=json | tee "$BORINGCACHE_CARGO_MESSAGE_FILE"`. While pruning
  is enabled, the worker puts a `cargo` shim first on the RUN command's `PATH`,
  adds the message format to eligible commands and keeps the JSON out of the
  build log. A Cargo command in the step that is not observed and can use the
  target keeps the target for that step. Cargo invoked by absolute path is not
  seen. Steps with multiple target-using Cargo commands preserve the target,
  including commands with an explicit JSON format. The explicit `tee` form
  still works. A descendant keeping stdout open after Cargo exits stops
  observation after five seconds and preserves Cargo's exit status.

### Fixed

- Include delivery mode, source and edge location in Docker storage read events
  and verbose archive restore output when storage response headers provide them.
- Forward application JSON output without waiting for a newline after Cargo
  finishes building, and preserve procedural-macro JSON with an unknown
  `reason` when the message format is added automatically.

- Preserve Cargo build-script invalidation when ignored or generated directory
  inputs change. Reuse initialized submodule sources and rebuild dirty ones,
  including changes inside nested submodules that a parent `.gitmodules`
  marks as ignored. Submodule enumeration works with Git releases before 2.36.
  A checked-out submodule whose Git directory is missing stops the command
  with the submodule path and the commands that repair it.
- Verify standard-library sources against a snapshot taken before the first
  successful build, allowing the first read-only warm build to reuse them.
  Skip that snapshot when a restored target shows the previous build did not
  compile the standard library.
- Cache Cargo's separate build directory and recognize its build locks during
  pruning. Cargo recreates final outputs from the restored intermediate files.
- Report the absence of usage observation in Cargo cache phases and distinguish
  completed archive restores from missing or failed phase evidence. Restore
  phase entries name the planned tag as `resolved_tag`, including restores from
  a fallback tag, and report `restore_result` as `restored`, `not-found`,
  `failed` or `skipped`, with a `skip_reason` for skipped targets.
  Resolution errors and uploads still pending after retries report `failed`;
  failed restores cannot report an unchanged phase.
  `--phase-evidence-json` also works for a wrapped command, which writes its
  restore accounting before the command runs.
- Measure cgroup v2 memory headroom by working set (`memory.current` minus
  `inactive_file`). Clean page cache in a memory-limited container no longer
  reduces download admission or archive concurrency.
- Retain managed Docker cache-mount worker timeout reasons and the latest
  worker failure in run summaries, including failures after the sample limit.
- Count a managed Docker cache-mount save or restore as complete when its
  worker reported success before being stopped during exit. Remove a failed
  restore's partial files from the mount instead of building on them.
- Let managed cache-mount manifest commits finish within their request and
  retry budget. Remove worker temporary archives and restore staging after
  forced stops, including stops after a successful save.
- Reserve reused Docker cache blobs before acknowledging them to BuildKit. Keep
  reused local bodies until publication and upload again when remote reuse is
  unavailable.
- Retry GitHub Actions and BoringBuild OIDC token requests that fail to
  connect, time out, or return HTTP 408, 429 or a retryable 5xx response, up to
  five attempts with bounded backoff and `Retry-After`. Other responses still
  fail on the first attempt.
- Retry a transient workload-session exchange at `ci run` startup with a fresh
  assertion, as renewal already does. A stalled first exchange times out after
  10 seconds so it can retry before the broker-readiness deadline. Startup stops
  after 60 seconds and never falls back to static credentials.
- Keep cache downloads at full width when Linux I/O pressure comes from other
  work. Startup warmup after an archive restore no longer drops to one request
  while writeback from that restore finishes. Downloads still slow down when
  their own disk writes, including buffered flushes, stall or memory is low.
- Start cache warmup for working sets of small and medium objects at 64
  requests instead of 20. Bazel and REAPI warmups no longer inherit a lower
  starting width from a small planning pass unless that pass slowed down.
- Load the full cache index and the current working set concurrently when a
  cache proxy warms up, so the first downloads start sooner. Empty caches,
  failed index loads and fallback tags do not wait for an unused current
  working-set request.

## [1.40.1] - 2026-10-07

### Changed

- Add native REAPI adapter help examples, read-only commands, and links to the
  Bazel REAPI, Moon, Pants, Buck2, and sbt setup guides.

### Fixed

- Retry failed connections during OIDC workload-session exchange up to five
  times with bounded backoff. Keep assertion delivery single-use and stop on
  HTTP rejections or failures after sending the assertion. Preserve upstream
  HTTP status when the local broker reports a rejected renewal.
- Retry transient session-renewal failures with a fresh assertion each time,
  honoring bounded backoff and `Retry-After` before the current session expires.
- Select the managed pnpm store with pnpm 11 and 12 environment variables,
  while retaining store selection for older versions.
- Explain that an occupied restore target was preserved and requires an empty
  target directory, without changing strict restore failure behavior.

## [1.40.0] - 2026-10-06

### Added

- Add `runs list/show/explain/compare` with human output and versioned JSON for run evidence, suggested actions, and baseline comparisons.

- Add managed native `bazel-reapi`, `moon`, `pants`, `buck2`, and `sbt` caching with shared REAPI setup, typed repo options, and cleanup. Keep `bazel` on HTTP and download top-level Bazel outputs by default.

- Add Docker tool caches for `moon`, `pants`, `buck2`, `sbt`, and explicit
  `bazel-reapi`, with native configuration, command-scoped authentication,
  target selection, and read-only controls. `bazel` keeps HTTP support.

- Add offline `boringcache prune cargo` with preview and JSON output containing
  one `schema_version` field. A default 40 GiB target budget applies after observed
  Cargo commands with non-terminal output. Terminal commands inherit their
  streams. Nested or overlapping commands run without pruning. Protect groups containing symlinks and preserve the child
  exit status when descendants hold output open. Pruning also applies to
  read-only runs and runs without archive saves. Retain active and
  unknown outputs and report unmet budgets. Override `target-budget` or set it
  to `0` to disable pruning. Use
  `--target-scope` to protect outputs across several commands. GB and GiB both
  use binary bytes, matching other cache size settings. The job-window
  policy is removed.

- Add an opt-in Linux OverlayFS backend for local Cargo snapshot restores, with private worktree writes, mount recovery and explicit local cleanup.

- Record REAPI RPC outcomes, bounded client-reported names, and
  gRPC body bytes in the existing request-metrics JSONL output.

### Changed

- Multipart CAS uploads use the server's planned part size, so a final partial
  part does not make earlier S3 parts smaller than the required minimum.

- A cache save rejected because the cache storage allowance is full is reported
  once as `Skipped cache save for …`, publishes nothing, and keeps the command's
  exit status, including with `--fail-on-cache-error`. The previous version
  stays available. The proxy stops uploading a rejected batch and prints one summary at shutdown.
  HTTP 507 responses are no longer retried.

- Cargo target pruning requires explicit `--message-format=json` output. Commands and plugins that emit a complete Cargo build stream can record usage without a command-name allowlist. Command arguments and output are preserved; missing or incomplete evidence skips pruning.

- Managed Docker Cargo target mounts can record JSON through the worker-provided `BORINGCACHE_CARGO_MESSAGE_FILE` and prune before publication using the same local usage and budget rules.

- Use managed BuildKit `v0.33.1-bc.1` and buildctl 0.33.1, with containerd
  2.3.6, Go 1.26.8, and the PCRE2 10.49 security fix.

- Adapter commands keep their previous cache tag when no tag is configured,
  and print the resolved name with the setting to add to `.boringcache.toml`.
  Explicit configuration and `--tag` take precedence. Dry-run JSON includes
  `tag_source`; Cargo without a compiler cache needs no adapter tag.

- `.boringcache.toml` rejects unrecognized keys with an `unknown field` error
  instead of ignoring them. Entry keys accept `path-env` and `default-path`
  like other kebab-case keys; `path_env` and `default_path` still work, and
  `audit --write` now writes the kebab-case spelling.

- `BORINGCACHE_TELEMETRY_DISABLED=0` (or `false`, `no`, `off`) no longer
  disables telemetry. Any other value still disables it.

- `boringcache config get token` prints a masked preview and the token source.
  Add `--reveal` to print the full token. `config get token --json` now
  requires `--reveal`; its output is unchanged when the flag is present.
  Token previews fully mask short and non-ASCII values in both `config get`
  and `config list`.

### Removed

- Remove Kache and mbx Cargo compiler integrations and managed-tool installs.
  Cargo target snapshots and sccache remain supported.

- Remove the terminal `dashboard`. Use `status`, `runs`, and the focused inspection commands.

- Remove the development-only environment, checkpoint, snapshot, agent-continuation
  and remote execution commands. Cache, Artifacts and Registry remain supported.

- Remove the `boringcache check --exact` flag. It had no effect: `check`
  already resolves only the effective scoped tag. BoringCache One releases
  before v1.20.0 pass it, so those releases need their default CLI or an
  Action upgrade.

### Fixed

- Allow concurrent sbt adapters to share global settings without file conflicts or applying another invocation’s cache configuration. Preserve Windows path separators when selecting global settings and plugins through `SBT_OPTS`.

- Configure a local Docker build when onboarding finds a root Dockerfile,
  including when the optional CI scan is skipped. Preserve existing commands.

- Check token access before interactive onboarding uses a repository workspace;
  leave repo configuration unchanged when access cannot be verified.

- Identify unsupported GitHub cache paths and provide manual migration steps.

- Identify write-only sessions as stored, explain Workspace selection in inspection reports, align `doctor` with project Workspace selection, and preserve session tool insights in JSON.

- Allow a new conditional metadata update after a verified read of a remote
  conflict winner, while rejecting stale comparisons and invalidating dependent
  local writes. Unrelated metadata publications continue after a conflict.

- Preserve Cargo outputs when a plugin emits multiple build streams in one invocation.

- Run managed Docker commands with their message file and original exit status when pruning usage metadata cannot be read.

- Reserve reused cache blobs before publication so concurrent cleanup cannot
  remove them during upload. Rebuild an archive once if reused chunks disappear
  before reservation, and report failed upload receipts before attempting to
  publish the cache. GitHub Actions-compatible cache saves reserve reused blobs
  through the same path.

- Keep KV preload membership unchanged until every publication batch commits.
  Abandoned attempts do not consume the recent-publication window, and
  superseded publishers receive a conflict. Warmup does not renew retention
  on servers that support read reporting. Strict runs fail when current-version
  publication fails.

- Keep the KV read-reporting compatibility decision for each API client, so
  failed capability discovery does not delay every download-URL batch.

- Verify standard-library source snapshots against successful Cargo builds before
  restoring timestamps for `-Z build-std` targets. The first snapshot requires
  one additional rebuild. Backdated edits, symlinks, and failed source recording
  cannot preserve trusted target fingerprints.

- Preserve Cargo fingerprints for MSVC executables and shared libraries whose
  output names have no hash, so target retention can prune stale dependencies.

- Keep accepted CAS files visible while background publication moves them
  between local stores, including cancelled flushes. Bazel HTTP and candidate
  REAPI validation no longer reject an available output during spool cleanup.

- Finish reading Docker image exports before closing their output pipe, so
  valid tar padding cannot cause a successful export to fail with SIGPIPE.

- Reuse the HTTP proxy's warmed index, download URLs, local blobs, and
  dependency checks for REAPI reads. Bazel eager startup now also
  warms REAPI action results and their reachable CAS dependencies.

- Use the HTTP proxy's local spool, background write-through, batched
  publication, and shutdown settlement for REAPI writes. Accepted
  writes are immediately readable through the same proxy. Uploads rejected by
  a full pending spool remain resumable.

- Allow the REAPI endpoint to write and resume uploads on Windows.
  Spool files now use write access so interrupted writes can be truncated
  before resuming at the committed offset.

- Bound connection shutdown for the REAPI cache endpoint with the
  proxy's five-second drain policy. Stalled client streams and backend requests
  are cancelled so queued cache publications can reach their shutdown phase.

## [1.33.0] - 2026-09-25

### Added

- Verify customer-controlled Sigstore publisher attestations for Archive,
  Archive Graph, and OCI cache entries. Repository policy selects exact GitHub
  repository, workflow, ref, and event identities, including a reusable
  workflow through `job-workflow-ref`; a protected SHA-256 pin authenticates the
  policy bytes. Setting that pin requires the exact policy it names, so removing
  `[trust]` from a checkout cannot turn verification off. A cache entry can carry
  attestations from several authorized publishers, and restore accepts the entry
  when any of them satisfies the policy. Publishing content that already carries
  a trusted attestation reuses it instead of signing again, and publishing
  content that carries none attests it even when the upload itself is skipped.
  Rejected entries become cache misses by default, and strict policy can fail
  the operation. Cryptographic work remains in a bounded external provider, so
  the CLI adds no Sigstore or cloud KMS SDK. The policy also supports a
  BoringBuild OIDC publisher whose signed token binds the exact subject kind
  and digest, with a customer-pinned issuer key, forge origin, repository,
  workflow, ref, and event. Protected remote compiler/KV reads, native
  Artifacts, the GitHub Actions-compatible Cache and Artifact service, and
  `boringcache docker pull` apply the same policy. Results created in the same
  local proxy process remain reusable. `boringcache check` does not report
  unverified remote KV rows as usable.

### Fixed

- Experimental archive selective reads honor format changes on unchanged saves
  and run explicit full-read verification instead of republishing a pointer.
  Files on other devices are read in full rather than trusted through the
  selected root filesystem.

- Restore enabled local Cargo target snapshots into empty targets even when the
  selected profile contains only dependencies. These runs preserve populated
  targets and do not capture snapshots or transfer remote target archives.

- `boringcache cargo` and `boringcache sccache -- cargo …` preserve the caller's
  `CARGO_TARGET_DIR`, including when it is absent. Target archive selection no
  longer adds an absolute override to Cargo's environment. sccache includes
  `CARGO_TARGET_DIR` in Rust cache keys, so Rust entries remain readable when
  jobs select different Cargo cache layers. Existing keys written with an
  automatically added target directory will need one new cache write.

## [1.32.0] - 2026-09-22

### Added

- Opt-in local Cargo target snapshots for empty worktrees, with independent
  files and a disk budget.

- Accept provider-issued multipart receipts when a storage upload succeeds
  without an ETag, enabling Azure Blob block uploads while preserving S3
  completion behavior.

### Fixed

- A brokered Machine connection now supplies its approved workspace for archive,
  Cargo, sccache, Docker, GHA compatibility, and direct commands. Conflicting
  explicit workspaces fail. Local and static-token use keeps the repository
  workspace. Older supervisors that cannot report the approved workspace
  require an upgrade.
- Keep macOS filesystem observation markers outside the source checkout so they
  do not prevent Cargo target publication.
- Prevent archive restores from hanging after a large blob downloads successfully
  while later blobs fill the memory buffer. Early extraction errors also stop
  waiting downloads and report the original error.
- Cache prefetch and KV demand reads now share archive download concurrency policy. Recovered
  slow-read retries retain their byte progress without independently halving
  concurrency, and retained bytes enter throughput measurements only once.
  Startup prefetch no longer collapses to one download because of an elevated
  CPU load average; memory and I/O pressure still limit admission. Download
  defaults and archive transfer planning also stop using CPU load history.

## [1.31.0] - 2026-09-18

### Added

- Publish any single file at an immutable public path with
  `boringcache artifact publish`. Publication works with managed or BYOC
  storage and reuses Artifact workload identity, provider checksums, and signed
  Artifact receipts. Static tokens require admin access. The command checks
  public response headers after upload; `--verify-download` also downloads and
  hashes the public object.
- Address Docker and BuildKit cache mounts under their own namespace with
  `--mount-namespace` (repo plan `mount-namespace`), so two jobs that need
  independent image graphs can still share cache mounts: give each job its own
  `--tag` and both the same namespace. A bare value covers every mount and
  `MOUNT_ID=NAMESPACE` addresses one `--mount=type=cache` id, so a shared
  registry can sit beside separate target directories. Mounts you do not name
  keep the tag's identity. Requires `--mount-cache`.
- Publish a shared cache-mount namespace without losing another job's files.
  A job that finds the namespace published since its own restore merges the
  published files it does not have, keeps its own copy of every shared path,
  and commits against the snapshot it merged. A job that loses that race
  merges again and retries instead of skipping its save. A publication the
  server declines to promote fails the save rather than reporting success, and
  the merge restore honors the same signed-cache-hit requirement as the job's
  own restore. Deleted files are not propagated between jobs.
- `boringcache cargo --phase restore` and `boringcache cargo --phase save` run
  one cache phase around a job's own Cargo commands instead of wrapping a single
  command. A phase runs no Cargo command and ignores `[adapters.cargo].command`,
  so a job that runs several Cargo commands caches all of them. The restore
  phase records whether the checkout was clean in a job-scoped document under
  the system temporary directory, keyed by the target path, so the save phase
  cannot publish a target restored into a dirty checkout that was later tidied
  up. The record stays out of the target directory, so a restore miss leaves
  the target empty for the retry. That record only withdraws publication; the
  save phase still checks the checkout itself.
  `--phase` is Cargo-only, rejects a command, and rejects
  `--skip-restore`/`--skip-save`. A cache phase with no token reports the
  missing token instead of trying to run an empty command.
- `--phase-evidence-json` writes a `cache_phase_evidence.v1` document for a
  cache phase: its duration, transferred and logical bytes, snapshot and
  transfer durations, entry count, and whether the publish moved any bytes.
  A publish that transferred nothing is reported as unchanged.

### Changed

- Download stable BoringCache release assets from
  `artifacts.boringcache.com` first, with the exact GitHub release as a
  same-version fallback. Installer downloads use bounded timeouts and retries.
- `gha` takes its workspace from the approved workload binding when the broker
  reports one, so a separately configured workspace cannot drift out of
  agreement with the binding. An explicit `--workspace` remains valid for the
  static token mode and as an override, and one that disagrees with the binding
  refuses readiness instead of being attempted.
- `gha` reports a backend refusal as a typed Twirp error naming the workspace
  and the operation: 401 as `unauthenticated`, 403 as `permission_denied`, and
  404 as `not_found`. Only transport failures and unexpected responses remain
  `internal`. Cache actions previously saw a bare 500 with no cause.
- `gha` makes one bounded workspace check at startup. A workspace the workload
  capability cannot see now publishes a refusal to its ready file and exits,
  so the supervisor can run the job without a cache instead of answering every
  cache call with an error.
- Record whether managed BuildKit step timing was reported, still pending, or
  unavailable after the build command. Cache-session reports can distinguish
  interrupted builds from builds with complete vertex timing.
- Collect aggregate task outcomes for Turbo, Nx, and Gradle adapter commands
  and attach them to cache-session summaries. Run reports separate remote or
  build-cache hits, local hits, already-current tasks, skipped tasks, executed
  tasks, and failures without storing task names or cache keys.
- Add runner OS and architecture, CLI version, and post-build publication drain
  duration to structured cache-session summaries so run reports can separate
  environment and save work from the remaining workflow span.
- Verify BoringCache-signed in-toto/DSSE publication receipts after Artifact
  uploads and before Artifact restores. Older Artifacts without a receipt
  remain usable with a warning, and JSON output reports the verification
  result.
- Update the managed ccache HTTP storage helper to `0.10`.
- Update mise in the runtime and build base images to `2026.9.7`.
- Update the managed Docker builder to BuildKit `v0.33.0-bc.4`. One
  daemon-wide limit admits one to four cache-mount archive worker processes
  from the BuildKit CPU budget and reports active, queued, peak, and wait
  metrics.
- A live OCI stream that fails to reopen and keeps its original response no
  longer reports the reopen attempt's sleep and header wait as a peer pause,
  so other proxy-session reads do not widen their slow-read windows for it.
- Size adaptive buffers and concurrency from cgroup v2 memory limits and live
  usage on Linux. Ancestor limits are included, and `memory.high` reduces new
  allocation admission without being treated as the hard memory limit.
- Keep OCI and KV demand, prefetch, sequential, and ranged storage reads within
  one proxy-session request budget. Slow-read recovery now considers concurrent
  peer throughput and pauses. Archive and CAS restores retain their separate
  command-wide adaptive budget. OCI range rescue fans out to its configured
  stream count under that session budget and no longer runs a per-rescue
  byte-shaped adaptive limiter.
- Download and unpack an archive cache in one phase instead of waiting for
  every blob before extraction starts. Blobs are fetched in the order the tar
  stream consumes them, each chunk is decoded as soon as its own blob lands,
  and restore reports unpacked bytes with speed and ETA while the remaining
  blobs arrive. Storage pressure produced by a restore's own extraction no
  longer reduces that restore's download concurrency.

### Fixed

- Retry a transient brokered workload capability refresh with bounded backoff
  instead of failing the publication. A single gateway or server error during a
  long build no longer discards the whole build's cache export. A denied
  capability is still reported immediately and is never retried.
- Bound the first automatic eager-startup burst for large small-object caches,
  wait for a reduced limit to take effect before reducing it again, and carry
  Bazel's learned action-result limit into closure hydration.
- Recover a stalled `artifact pull` by refreshing its signed download request
  after repeated zero progress and restarting the verified representation from
  byte zero when the refreshed range also stalls.
- Write tracing diagnostics to stderr so `RUST_LOG` output does not corrupt
  structured command output on stdout.
- Apply and verify valid ad hoc code signatures after assembling the universal
  macOS CLI and Xcode adapter release assets.

## [1.30.4] - 2026-09-10

### Fixed

- Reuse archive graph decoder threads and zstd contexts across chunks to reduce
  large archive restore materialization time.

## [1.30.3] - 2026-09-10

### Fixed

- Align BuildKit smoke and end-to-end test defaults with the managed
  `v0.33.0-bc.2` image.

## [1.30.2] - 2026-09-10

### Changed

- Update the managed Docker builder to BuildKit `v0.33.0-bc.2`. Cache-mount
  archives use stable, readable mount names across workers. Archives saved
  under older mount names remain stored but are not selected by the new names.
- Update mise in the runtime and build base images to `2026.9.4`.
- Adapt automatic download and prefetch admission to live OS memory and I/O
  pressure, including when fewer requests are needed than at startup. Range
  downloads share the same admission policy.
- Overlap archive verification and decoding with extraction. Adapt decoder
  admission to measured delivery, live memory and I/O pressure within the CPU
  and operator limits; join workers before cleanup when extraction stops.

- Reuse Cargo target tags across package version, manifest, and lockfile changes.
  Target tags retain the configured Git/platform scope; Cargo rebuilds affected
  crates when their inputs or compiler change. Existing remote snapshots
  with a graph suffix remain under their old tags and are not selected by the
  new key. Populated local targets remain usable. No automatic target rotation
  or pruning is added.
- Honor `CARGO_INCREMENTAL=1` for Cargo target entries and preserve incremental
  directories in archive saves when enabled. The default remains `0`; use
  `compiler-cache = "none"` for incremental compilation. The rustc query cache
  and obsolete BoringCache artifact receipt remain excluded.

### Fixed

- Use retained byte progress to adapt shared download admission after a slow-body
  probe retries. A probe no longer independently halves capacity for unrelated
  objects; transport failures and native resource pressure retain their backoff.

- Use the same download recovery for archive chunks and proxy files. Retry
  stalled response headers within bounded budgets, honor bounded server retry
  delays, and refresh rejected cached URLs without restarting the retry budget.
  Keep startup prefetch within that budget and use actual retries to adapt its
  concurrency. After recovery opens a fresh connection, subsequent downloads
  use its replacement pool. Print terminal transport causes without signed
  storage URLs.

- Retry slow archive and OCI chunk downloads even when the chunk or resumed
  remainder is small. Check throughput within two seconds of collecting bytes,
  keep completed downloads, and report recovered download retries accurately.
- Recover slow live OCI reads and proxy file downloads, including slow resumed
  tails and sequential fallback after range rescue fails. Use the shared
  progress policy after every reopen and avoid repeating a failed range fan-out.
  Preserve byte progress and let the final attempt finish while its idle
  deadline and integrity checks remain active.

- Preserve changed source timestamps after successful Cargo commands so repeated
  `--skip-save` builds can reuse their local artifacts.
- Compress and stage identical chunks only once within each archive save.
- Use Action 1.30.1 in generated GitHub Actions workflows and workflow diagnostics.

## [1.30.1] - 2026-09-09

### Added

- Configure managed Docker and BuildKit workers with a native `buildkitd.toml`.
  The CLI discovers the nearest file within the project; `--buildkitd-config`
  or an adapter's `buildkitd-config` repo setting selects another file.
  Workers are recreated when settings or referenced registry certificates change.
- Limit the managed BuildKit worker's CPU quota and CPU affinity with
  `BORINGCACHE_MANAGED_BUILDKIT_CPUS` and
  `BORINGCACHE_MANAGED_BUILDKIT_CPUSET_CPUS`.

### Fixed

- Use Action 1.30.0 in generated GitHub Actions workflows and workflow diagnostics.


## [1.30.0] - 2026-09-09

### Changed

- Update the managed Docker builder to BuildKit 0.33.0 with the BoringCache
  backend, retaining an immutable image digest and existing cache behavior.

### Fixed

- Use Action 1.21.0 in generated GitHub Actions workflows.

## [1.21.0] - 2026-09-08

### Added

- Configure archive exclusions with `exclude` in `.boringcache.toml` entries,
  or add patterns with `--exclude-pattern` when an adapter such as Cargo saves
  archive entries.

### Fixed

- Publish Artifacts from OIDC jobs using authenticated workload provenance,
  including providers whose job identity differs from the job name.
- Report missing Docker cache references without implying the entire build has
  no cache, and explain cache startup waits and retries in plain language.
- Refresh OIDC credentials inside Docker cache-mount workers throughout long
  builds, preserving restore-only permissions and normal cache publication.
- Refresh product credentials on HTTP retries and use Registry-scoped OIDC
  credentials for Docker image publication.
- Share compiler cache Git and platform scoping between Cargo and sccache while
  keeping Cargo archive scoping independent.
- Bound captured-output draining after a command exits, so background processes
  retaining its output pipes cannot leave the cache lifecycle waiting forever.
- Update the embedded zstd library to 0.14.0 while retaining the existing
  archive format and canonical cache identity.
- Keep archive and CAS restore download concurrency steady across overlapping
  transfers, while retaining immediate backoff when a transfer fails.
- Record archive save and restore phase timings and available resource counters
  so slow local processing can be distinguished from network transfer time.

## [1.20.5] - 2026-09-07

### Fixed

- Keep native CI cache startup reliable across normal control-plane and broker
  response latency by clamping each workload capability to the remaining
  parent session lifetime.

## [1.20.4] - 2026-09-06

### Fixed

- Accept server-issued workload capabilities across normal request latency by
  clamping their local lifetime to the remaining parent session lifetime.
- Start the Actions compatibility service in restore-only mode whenever the
  brokered workload session is restore-only, so Workspace publication policy
  narrows a job without failing runner readiness.
- Explain when a valid CI workload is restore-only and direct users to a
  trusted job or the Machine connection publication policy instead of showing
  only a local broker 403 response.

## [1.20.3] - 2026-09-04

### Added

- Enroll native BoringBuild workload identity with
  `boringcache ci connect --oidc-provider boringbuild`, using the job's
  controller-issued renewable assertion and browser-approved Workspace
  selection without a stored BoringCache secret.
- Acquire renewable CircleCI OIDC assertions with `--oidc-provider circleci`
  through the in-job Environment CLI, BoringCache's audience, and CircleCI's
  root issuer, without a CircleCI API token or stored BoringCache secret.
- Use GitLab.com's job-scoped `BORINGCACHE_OIDC_TOKEN` directly with
  `--oidc-provider gitlab`, binding immutable job namespace/project identity
  while keeping merge-request and fork source jobs restore-only.

### Changed

- Keep native GitLab's private broker session for the bounded lifetime of its
  job assertion, up to one hour, while continuing to issue five-minute product
  capabilities and recheck live publication policy on every issuance. This
  lets ordinary GitLab jobs run without exposing or replaying their OIDC token
  and keeps existing providers compatible with released clients.

## [1.20.2] - 2026-09-03

### Changed

- Checkpoint cumulative proxy diagnostics every five minutes while continuing
  to deliver completed cache-operation rollups every 30 seconds, bounding
  retained session state and repeated reporting work in long builds.

### Fixed

- Keep Windows archive monitor requests on bounded blocking connections so a
  partially delivered local observation cannot prematurely stop unchanged-cache
  reuse.
- Route archive monitor failures through the configured diagnostic output so a
  fail-closed reuse decision retains its actionable cause.
- Preserve each cache-operation rollup's idempotency identity across delivery
  retries so a transient reporting failure cannot duplicate its counters.

## [1.20.1] - 2026-09-03

### Added

- Let Docker and BuildKit repo plans own optional native tool-cache and
  cache-mount composition used by local runs and the thin GitHub Action.

### Fixed

- Preserve managed Docker Cargo target reuse when an unchanged source tree is
  materialized with newer mtimes.
- Forward `SCCACHE_IDLE_TIMEOUT` into Docker-native sccache builds so long link
  phases do not let the compiler-cache daemon exit early.

## [1.20.0] - 2026-09-02

### Added

- Publish customer-facing CLI release notes from this changelog as part of every release.
- Add `boringcache system requirements <adapter> --check` so automation can
  fail before cache setup when a required helper is missing or incompatible.
- Let an interactive administrator enroll an exact provider-neutral OIDC
  issuer through `boringcache onboard` without creating a fallback CI token.
- Add `boringcache ci run` to acquire renewable provider OIDC assertions,
  supervise one runner-local workload broker, and run Cache or Artifact
  commands without exposing or falling back to static BoringCache credentials.
- Add `boringcache ci connect` with browser-approved Workspace selection and
  in-memory enrollment for native CI providers, plus explicit stdin enrollment
  for registered issuers and automation. Neither path creates a reusable
  BoringCache credential.
- Acquire renewable Buildkite OIDC assertions with `--oidc-provider buildkite`
  and no hand-written token command, forge connection, or BoringCache secret.
- Acquire renewable GitHub Actions OIDC assertions with
  `--oidc-provider github-actions` and the job's native `id-token: write`
  permission, without a GitHub App or stored BoringCache secret.

### Changed

- Resolve GHA cache workspace from the committed repo plan when `gha-cache`
  receives no explicit workspace, and include that resolved workspace in the
  service ready document consumed by GitHub integrations.
- Name credentials created by the provider-neutral onboarding path for CI
  instead of GitHub Actions.
- Update the managed ccache HTTP storage helper to 0.9.
- Tell users to install adapter prerequisites through their normal project or
  workflow setup instead of claiming that BoringCache One installs them.

### Fixed

- Accept exact version output from tools such as `ccache-storage-http` that
  return a nonzero status for their version probe.

## [1.19.7] - 2026-08-29

### Added

- Allow a workflow job to download artifacts produced by another job in the same workflow run while keeping cross-run access denied.

### Fixed

- Retry temporary cache publication conflicts without misreporting them as permanent tag conflicts.

## [1.19.6] - 2026-08-28

### Changed

- Promote the exact tested CLI candidate bytes into the public release instead of rebuilding platform artifacts during publication.

### Fixed

- Preserve project-selected Maven extension versions when enabling Maven cache support.

[Unreleased]: https://github.com/boringcache/cli/compare/v1.61.0...HEAD
[1.61.0]: https://github.com/boringcache/cli/compare/v1.60.0...v1.61.0
[1.60.0]: https://github.com/boringcache/cli/compare/v1.59.0...v1.60.0
[1.59.0]: https://github.com/boringcache/cli/compare/v1.58.0...v1.59.0
[1.58.0]: https://github.com/boringcache/cli/compare/v1.57.0...v1.58.0
[1.57.0]: https://github.com/boringcache/cli/compare/v1.56.1...v1.57.0
[1.56.1]: https://github.com/boringcache/cli/compare/v1.56.0...v1.56.1
[1.56.0]: https://github.com/boringcache/cli/compare/v1.55.1...v1.56.0
[1.55.1]: https://github.com/boringcache/cli/compare/v1.55.0...v1.55.1
[1.55.0]: https://github.com/boringcache/cli/compare/v1.54.0...v1.55.0
[1.54.0]: https://github.com/boringcache/cli/compare/v1.53.1...v1.54.0
[1.53.1]: https://github.com/boringcache/cli/compare/v1.53.0...v1.53.1
[1.53.0]: https://github.com/boringcache/cli/compare/v1.52.1...v1.53.0
[1.52.1]: https://github.com/boringcache/cli/compare/v1.52.0...v1.52.1
[1.52.0]: https://github.com/boringcache/cli/compare/v1.51.0...v1.52.0
[1.51.0]: https://github.com/boringcache/cli/compare/v1.50.2...v1.51.0
[1.50.2]: https://github.com/boringcache/cli/compare/v1.50.1...v1.50.2
[1.50.1]: https://github.com/boringcache/cli/compare/v1.50.0...v1.50.1
[1.50.0]: https://github.com/boringcache/cli/compare/v1.48.2...v1.50.0
[1.48.2]: https://github.com/boringcache/cli/compare/v1.48.1...v1.48.2
[1.48.1]: https://github.com/boringcache/cli/compare/v1.48.0...v1.48.1
[1.48.0]: https://github.com/boringcache/cli/compare/v1.47.0...v1.48.0
[1.47.0]: https://github.com/boringcache/cli/compare/v1.46.0...v1.47.0
[1.46.0]: https://github.com/boringcache/cli/compare/v1.45.0...v1.46.0
[1.45.0]: https://github.com/boringcache/cli/compare/v1.44.0...v1.45.0
[1.44.0]: https://github.com/boringcache/cli/compare/v1.43.3...v1.44.0
[1.43.3]: https://github.com/boringcache/cli/compare/v1.43.2...v1.43.3
[1.43.2]: https://github.com/boringcache/cli/compare/v1.43.1...v1.43.2
[1.43.1]: https://github.com/boringcache/cli/compare/v1.43.0...v1.43.1
[1.43.0]: https://github.com/boringcache/cli/compare/v1.42.2...v1.43.0
[1.42.2]: https://github.com/boringcache/cli/compare/v1.42.1...v1.42.2
[1.42.1]: https://github.com/boringcache/cli/compare/v1.42.0...v1.42.1
[1.42.0]: https://github.com/boringcache/cli/compare/v1.41.0...v1.42.0
[1.41.0]: https://github.com/boringcache/cli/compare/v1.40.2...v1.41.0
[1.40.2]: https://github.com/boringcache/cli/compare/v1.40.1...v1.40.2
[1.40.1]: https://github.com/boringcache/cli/compare/v1.40.0...v1.40.1
[1.40.0]: https://github.com/boringcache/cli/compare/v1.33.0...v1.40.0
[1.33.0]: https://github.com/boringcache/cli/compare/v1.32.0...v1.33.0
[1.32.0]: https://github.com/boringcache/cli/compare/v1.31.0...v1.32.0
[1.31.0]: https://github.com/boringcache/cli/compare/v1.30.4...v1.31.0
[1.30.4]: https://github.com/boringcache/cli/compare/v1.30.3...v1.30.4
[1.30.3]: https://github.com/boringcache/cli/compare/v1.30.2...v1.30.3
[1.30.2]: https://github.com/boringcache/cli/compare/v1.30.1...v1.30.2
[1.30.1]: https://github.com/boringcache/cli/compare/v1.30.0...v1.30.1
[1.30.0]: https://github.com/boringcache/cli/compare/v1.21.0...v1.30.0
[1.21.0]: https://github.com/boringcache/cli/compare/v1.20.5...v1.21.0
[1.20.5]: https://github.com/boringcache/cli/compare/v1.20.4...v1.20.5
[1.20.4]: https://github.com/boringcache/cli/compare/v1.20.3...v1.20.4
[1.20.3]: https://github.com/boringcache/cli/compare/v1.20.2...v1.20.3
[1.20.2]: https://github.com/boringcache/cli/compare/v1.20.1...v1.20.2
[1.20.1]: https://github.com/boringcache/cli/compare/v1.20.0...v1.20.1
[1.20.0]: https://github.com/boringcache/cli/compare/v1.19.7...v1.20.0
[1.19.7]: https://github.com/boringcache/cli/releases/tag/v1.19.7
[1.19.6]: https://github.com/boringcache/cli/releases/tag/v1.19.6
