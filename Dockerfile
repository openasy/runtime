# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied. Runtime takes Falco's events from
# its agents and sends detections on to SIEM over HTTP; it needs no other tool (ADR 0066).
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV RUNTIME_DB=/data/runtime.db
VOLUME /data
EXPOSE 8080
