# AGENTS.md

EasyScanPKG is a Bash + Python (stdlib-only) helper toolkit that wires a local
(or remote) **SonarQube** server into Cursor/Codex: it spins up a local
SonarQube Community + PostgreSQL Docker stack, bootstraps tokens, runs the
SonarScanner CLI, and exports an agent-ingestible issue checklist.

Standard dev commands are documented in `README.md` and `CONTRIBUTING.md`:
- Unit tests: `python3 -m unittest discover -s tests -v`
- Offline readiness/lint: `./bin/easyscan-check --offline`
- Full readiness: `./bin/easyscan-check` (needs Docker + local server)
- Readable report from an exported checklist (no network): `./bin/easyscan-report --workspace "$PWD"` (writes `.sft/report/`)

## Cursor Cloud specific instructions

- **Python is stdlib-only.** There are no pip/npm dependencies to install. Unit
  tests (`python3 -m unittest discover -s tests -v`) and the offline check
  (`./bin/easyscan-check --offline --skip-tests`) run with just Python 3 and no
  Docker — this is the fastest inner dev loop and mirrors CI (`.github/workflows/ci.yml`).

- **Docker is pre-installed in the environment but the daemon is NOT running on
  startup** (this VM has no systemd). The full end-to-end flow (local SonarQube
  stack, scanner, MCP) needs Docker, so before running `sonar-local-up`,
  `sonar-scan`, `easyscan-check --require-local`, etc., start the daemon and set
  the Elasticsearch kernel setting SonarQube requires:
  - `sudo sysctl -w vm.max_map_count=262144`  (resets on reboot; required or the
    SonarQube container's Elasticsearch will fail to start)
  - Start `dockerd` in the background (e.g. in a tmux session): `sudo dockerd`
  - If `docker` needs sudo, either run as the `docker` group or
    `sudo chmod 666 /var/run/docker.sock` (the `ubuntu` user is already in the
    `docker` group; a fresh login/`newgrp docker` also works).
  - Docker is configured with the `fuse-overlayfs` storage driver and
    `containerd-snapshotter=false` in `/etc/docker/daemon.json` — this
    combination is required for Docker to run inside this VM. Do not remove it.

- **Local SonarQube lifecycle:** `./bin/sonar-local-up` starts the
  `sft-sonarqube` + `sft-sonarqube-db` containers (compose file at
  `docker/docker-compose.sonar-local.yml`), waits for the server to be UP on
  `http://127.0.0.1:9000`, auto-mints an admin token into
  `~/.config/sft/sonar-local.env`, and (by default) downloads/installs the
  **SonarOpenCommunity/sonar-cxx** plugin JAR into the extensions volume for
  Community C/C++ support (`cxx` language key — not commercial CFamily). Disable
  with `SFT_INSTALL_SONAR_CXX=0`. First boot + first cxx install can take several
  minutes (JAR download + Sonar restart). Stop with `./bin/sonar-local-down`
  (keeps containers; `--remove` deletes them, volumes are always kept).
  The cxx plugin is chosen from the `sft-sonarqube` container's own version; if
  another server answers on :9000, `sonar-local-up` refuses to start.
  Memory is capped by `SFT_SONAR_MEM_PROFILE` (default `low`, for 8 GB hosts)
  or `SFT_SONAR_MEM_LIMIT`; `SFT_SONAR_AUTOSTART=0` creates the containers with
  `restart: "no"`; `SFT_SONAR_ON_DEMAND=1` makes `easyscan-scan` and
  `easyscan-check --require-local` start the stack and stop it after the last
  lease (stop only). See README "Memory, autostart and on-demand mode".

- **Dogfood / self-scan:** stock `sonar-scan` exclusions hide `**/bin/**`. When
  scanning EasyScanPKG itself use:
  `./bin/sonar-scan --workspace "$PWD" --sources lib,bin,hooks --project-key local-easyscanpkg --exclusions '**/obj/**,**/node_modules/**,**/.git/**,**/__pycache__/**,**/.venv/**'`
  then `./bin/sonar-issues --local export --workspace "$PWD" --project-key local-easyscanpkg --refresh`.
  Note: `sonar-scan`'s post-scan issue printout can briefly read `0` due to indexing
  lag — re-query with `sonar-issues list` for the real totals.

- Config/state lives under `~/.config/sft/` (not in the repo). Secret files
  (`sonar.env`, `sonar-local.env`, `sonar-local-admin.json`) must never be committed.
  Plugin JARs cache under `~/.config/sft/plugins/` (also not committed).
  `http://127.0.0.1:9000`, and auto-mints an admin token into
  `~/.config/sft/sonar-local.env`. First boot takes ~40s after images are pulled.
  Stop with `./bin/sonar-local-down`. The generated local admin password is
  stored in `~/.config/sft/sonar-local-admin.json` (username `admin`); it is
  printed only with `./bin/sonar-local-up --show-password`.

- **Docker images** (`sonarqube:community`, `postgres:16-alpine`,
  `sonarsource/sonar-scanner-cli`, `sonarsource/sonarqube-mcp`) are pulled at
  runtime and cached in the VM image. If a fresh pod is missing them, they will
  be re-pulled automatically on first use (needs Docker Hub network access).

- **Run a scan (core flow):**
  `./bin/sonar-scan --workspace <PROJECT> --sources <dirs> --project-key <key>`
  runs the scanner over Docker `--network=host`. Omitting `--project-key` and
  `SONARQUBE_PROJECT_KEY` derives a repo-and-branch key and warns; there is no
  shared `local-scan` default. After the scan,
  `./bin/sonar-issues --local list --project-key <key>` /
  `./bin/sonar-issues --local export --workspace <PROJECT> --refresh` produces
  `.sft/issue-checklist.md` (schema `easyscan.issue-checklist/v2`, `source=sonar`).
  Note: `sonar-scan`'s own post-scan issue printout can read `0` due to a brief
  server indexing delay even when the analysis succeeded — re-query with
  `sonar-issues list` to see the real results.

- **Multi-scanner stage:** `./bin/easyscan-scan --workspace <PROJECT>` detects
  the project's file types and runs every installed scanner that applies (auto
  mode), each on only its own files, then merges into the same checklist. Preview
  with `--plan`; `--mode manual` restores "Sonar only unless `--enable`".
  Explicit `--enable`/`--disable`, `EASYSCAN_ENABLE_*`, `EASYSCAN_SCANNERS`, or
  `.sft/sonar-policy.json` → `scan.scanners` always beat auto. Dynamic adapters
  (`asan`, `ubsan`, `valgrind`, `drmemory`) only run with `--*-command -- <argv>`.
  CI runs `--fail-on-error --fail-on-severity medium`: a crashed tool or any
  finding at MAJOR (medium) or above fails the build, so fix findings (or mark
  a verified false positive inline, e.g. `# nosec B310 — reason`) before pushing.
  Use `lib/safe_io.py` (`urlopen`, `parse_xml`) instead of raw `urllib`/`ElementTree`.

- **Scanner tools** are host binaries installed by
  `./bin/easyscan-install-scanners` (apt → isolated pip venv → SHA-256-verified
  GitHub release). `install.sh`/`commission.sh` run it unless `--skip-scanners`.
  Non-distro tools land in `~/.config/sft/scanners/bin`, which the scanners search
  automatically. Check with `--status`. In this cloud VM apt and PyPI work, but
  GitHub release downloads and `semgrep.dev` are blocked by the egress policy, so
  `osv-scanner` will not install and semgrep's registry rules (`p/default`) fail —
  expected here, not a bug; CI (`scanner-harness` job) exercises both.

- Config/state lives under `~/.config/sft/` (not in the repo) and is not
  committed. Secret files (`sonar.env`, `sonar-local.env`,
  `sonar-local-admin.json`) must never be committed.
