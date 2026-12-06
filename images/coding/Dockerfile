# kube-claw "coding" base image: Claude Code as the agent harness, plus git and
# the code-host CLIs (glab, gh, acli) an agent needs to review code, commit it,
# push a branch and open a merge/pull request. Register it as base image
# "coding" (the controller does this on startup) and point an agent at it.
#
# What makes it different from the other base images:
#
#   * CLAW_HARNESS=claude-code — claw-runner still owns the session (Slack
#     turns, progress, stop, secrets), but each turn is run by `claude -p`
#     instead of the built-in bash tool loop.
#   * Hooks (/etc/claude-code/managed-settings.json, root-owned so the agent
#     cannot edit them): a push guard, mid-task Slack message delivery, and a
#     commit-and-push-before-you-finish check. See hooks/*.sh.
#   * Credentials stay in files: a git credential helper and thin glab/gh/acli
#     wrappers read the materialized token at exec time, so it is never in the
#     agent's environment or context. See bin/.
#
# It needs more than the default run pod, so the controller sizes any agent on
# base image "coding" accordingly (workloads.BaseImageDefaults; override per
# agent with the claw.run/resources annotation). See docs/coding-agent.md.
#
# No compilers or language runtimes beyond python3 are baked in — build a
# project image `FROM` this one to add your toolchain.
FROM golang:1.26 AS build
WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X github.com/traego/kube-claw/internal/version.Version=${VERSION}" -o /out/claw-runner ./cmd/claw-runner && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X github.com/traego/kube-claw/internal/version.Version=${VERSION}" -o /out/claw-bootstrap ./cmd/claw-bootstrap

FROM debian:bookworm-slim
# Pinned tool versions (bump deliberately). acli publishes only a "latest"
# download, so it floats with the build date.
ARG CLAUDE_CODE_VERSION=2.1.337
ARG GLAB_VERSION=1.135.0
ARG GH_VERSION=2.106.1

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash ca-certificates curl file git git-lfs jq less make openssh-client patch procps \
        python3 python3-pip python3-venv ripgrep unzip xz-utils zip \
    && rm -rf /var/lib/apt/lists/*

# glab + gh from their release .debs (they land in /usr/bin; the wrappers in
# /usr/local/bin shadow them), acli as a bare binary kept off PATH behind its
# wrapper.
RUN set -eux; arch="$(dpkg --print-architecture)"; cd /tmp; \
    curl -fsSL -o glab.deb "https://gitlab.com/gitlab-org/cli/-/releases/v${GLAB_VERSION}/downloads/glab_${GLAB_VERSION}_linux_${arch}.deb"; \
    curl -fsSL -o gh.deb "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${arch}.deb"; \
    dpkg -i glab.deb gh.deb; rm -f glab.deb gh.deb; \
    mkdir -p /usr/local/lib/claw/libexec; \
    curl -fsSL -o /usr/local/lib/claw/libexec/acli "https://acli.atlassian.com/linux/latest/acli_linux_${arch}/acli"; \
    chmod 0755 /usr/local/lib/claw/libexec/acli; \
    glab --version; gh --version; /usr/local/lib/claw/libexec/acli --version

# Claude Code: the native installer puts a versioned binary under the installing
# user's home; copy it to a system path so it is there for any HOME (the run pod
# sets HOME=/workspace) and updates are off — the image is the version.
RUN set -eux; export HOME=/tmp/claude-install; mkdir -p "$HOME"; \
    curl -fsSL https://claude.ai/install.sh | bash -s "${CLAUDE_CODE_VERSION}"; \
    install -m 0755 "$(readlink -f "$HOME/.local/bin/claude")" /usr/local/bin/claude; \
    rm -rf "$HOME"; \
    claude --version

COPY --from=build /out/claw-runner /claw/runner
COPY --from=build /out/claw-bootstrap /claw/bootstrap
COPY images/coding/bin/ /usr/local/lib/claw/bin/
COPY images/coding/hooks/ /usr/local/lib/claw/hooks/
COPY images/coding/gitconfig /etc/gitconfig
COPY images/coding/managed-settings.json /etc/claude-code/managed-settings.json
RUN set -eux; \
    chmod 0755 /usr/local/lib/claw/bin/* /usr/local/lib/claw/hooks/*; \
    chmod 0644 /usr/local/lib/claw/bin/claw-wrap-lib.sh /etc/gitconfig /etc/claude-code/managed-settings.json; \
    for w in glab gh acli claw-auth-status; do ln -s "/usr/local/lib/claw/bin/$w" "/usr/local/bin/$w"; done; \
    useradd -u 65532 -m -d /home/nonroot -s /bin/bash nonroot

# HOME is /workspace in a run pod (set by the controller); /home/nonroot only
# matters for `docker run` smoke tests.
ENV HOME=/home/nonroot \
    PATH=/workspace/.local/bin:/home/nonroot/.local/bin:/usr/local/bin:/usr/bin:/bin \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    CLAW_HARNESS=claude-code \
    CLAW_TURN_TIMEOUT=20m \
    DISABLE_UPDATES=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    GIT_TERMINAL_PROMPT=0
USER 65532:65532
WORKDIR /workspace
ENTRYPOINT ["/claw/bootstrap", "/claw/runner"]
