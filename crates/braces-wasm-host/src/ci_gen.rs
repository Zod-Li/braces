use serde::{Deserialize, Serialize};

/// Supported vendor-neutral CI/Merge-Queue pipeline providers for `braces init-ci`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CiProvider {
    GithubActions,
    GitlabCi,
    LocalMergeQueue,
}

/// Emits a deterministic CI or local merge-queue workflow running open-standard `braces` gates.
#[must_use]
pub fn generate_ci_pipeline(provider: CiProvider) -> String {
    match provider {
        CiProvider::GithubActions => render_github_actions(),
        CiProvider::GitlabCi => render_gitlab_ci(),
        CiProvider::LocalMergeQueue => render_local_merge_queue(),
    }
}

fn render_github_actions() -> String {
    [
        "name: braces-deterministic-gate",
        "on:",
        "  pull_request:",
        "  push:",
        "    branches: [main]",
        "jobs:",
        "  braces_gate:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      - run: braces test-rules --path .",
        "      - run: braces check --path . --sarif braces.sarif",
        "      - run: braces dag --path .",
        "      - run: braces contracts --path .",
        "      - name: Upload SARIF 2.1.0",
        "        uses: github/codeql-action/upload-sarif@v3",
        "        with:",
        "          sarif_file: braces.sarif",
    ]
    .join("\n")
        + "\n"
}

fn render_gitlab_ci() -> String {
    [
        "stages:",
        "  - braces_gate",
        "",
        "braces_deterministic_gate:",
        "  stage: braces_gate",
        "  script:",
        "    - braces test-rules --path .",
        "    - braces check --path . --sarif gl-sast-report.sarif",
        "    - braces dag --path .",
        "    - braces contracts --path .",
        "  artifacts:",
        "    reports:",
        "      sast: gl-sast-report.sarif",
    ]
    .join("\n")
        + "\n"
}

fn render_local_merge_queue() -> String {
    [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "braces test-rules --path .",
        "braces check --path .",
        "braces dag --path .",
        "braces contracts --path .",
        "braces check-release-window --path .",
    ]
    .join("\n")
        + "\n"
}
