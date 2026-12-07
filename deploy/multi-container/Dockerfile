# syntax=docker/dockerfile:1

# One image for every Qertum service, started with SERVICE=<name> (see entrypoint.sh).
# Used by deploy/multi-container/docker-compose.yml: one container per service. The
# single-container image (deploy/single-container) stays for homelab setups.

FROM mcr.microsoft.com/dotnet/sdk:11.0@sha256:df45bb838cf806ad4436aac1bf2246187824dd6b87c7c6d08b35238a33a57112 AS build
WORKDIR /src
ARG VERSION=dev
ARG SOURCE_REVISION=

# Copy the whole repo: the projects share many references and a partial copy is brittle.
COPY . .

RUN if [ "$VERSION" = dev ]; then set --; else test -n "$SOURCE_REVISION" && set -- "-p:Version=$VERSION" "-p:SourceRevisionId=$SOURCE_REVISION" "-p:QertumReleaseBuild=true"; fi && unset VERSION SOURCE_REVISION && \
    dotnet publish Qertum.IdentityService/Qertum.IdentityService.csproj -c Release -o /app/identityservice "$@" && \
    dotnet publish Qertum.ApiService/Qertum.ApiService.csproj         -c Release -o /app/apiservice "$@" && \
    dotnet publish Qertum.AcmeService/Qertum.AcmeService.csproj       -c Release -o /app/acmeservice "$@" && \
    dotnet publish Qertum.EstService/Qertum.EstService.csproj         -c Release -o /app/estservice "$@" && \
    dotnet publish Qertum.Web/Qertum.Web.csproj                       -c Release -o /app/webfrontend "$@" && \
    dotnet publish Qertum.QueueConsumer/Qertum.QueueConsumer.csproj   -c Release -o /app/queueconsumer "$@" && \
    dotnet publish Qertum.RestoreCheck/Qertum.RestoreCheck.csproj     -c Release -o /app/restorecheck "$@"

FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute@sha256:529e320c926237e4e65460db697c580d8f83c0c573bb340e6846a7e8d46cb8bf AS runtime

# tpm2-tools: LocalTpm key custody. Valkey (the cache) is its own container, not part of this image.
# The resolute base ships /usr/bin/pebble (a Go service manager) that nothing here runs; it only adds
# Go stdlib findings, so remove it.
# apt-get upgrade applies Ubuntu's security updates published since Microsoft last rebuilt the digest-pinned base
# (1.0.0-rc6: apt 3.2.0 had a fixable HIGH, CVE-2026-109518, that the publish-image Trivy gate refuses).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends tpm2-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /usr/bin/pebble

COPY --from=build /app /app
COPY LICENSE THIRD-PARTY-NOTICES.txt /usr/share/doc/qertum/
COPY deploy/multi-container/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY deploy/multi-container/healthcheck.sh /usr/local/bin/healthcheck.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/healthcheck.sh && mkdir -p /data /run/est

# CA state lives on /data. Compose mounts only identity/ into identity and web/ into the web key directory.
# The shared volume layout stays compatible with the single-container image and backup tools.
VOLUME ["/data"]

# web 8080 | identity 8081 | api 8082 | acme 8083 | est 8084 (queueconsumer has no endpoint)
EXPOSE 8080 8081 8082 8083 8084

# OCI image metadata. VERSION is passed by the publisher (`--build-arg VERSION=<tag>`).
ARG VERSION=dev
LABEL org.opencontainers.image.title="Qertum services" \
      org.opencontainers.image.description="Qertum, a self-hosted certificate authority with post-quantum support (ML-DSA, SLH-DSA, ML-KEM and composite certificates). One image for the multi-container layout, EST included: the SERVICE variable selects identityservice, apiservice, webfrontend, acmeservice, estservice or queueconsumer. Documentation: https://github.com/Qertum/qertum/wiki" \
      org.opencontainers.image.source="https://github.com/Qertum/qertum" \
      org.opencontainers.image.url="https://github.com/Qertum/qertum/wiki" \
      org.opencontainers.image.documentation="https://github.com/Qertum/qertum/wiki" \
      org.opencontainers.image.vendor="Qertum" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=5 \
    CMD ["/usr/local/bin/healthcheck.sh"]

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
