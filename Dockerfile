# One image for both Lambda functions; GITGUARD_ROLE picks ingest or scan.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
# gore2regex: gitleaks on RE2. Go's regexp is up to 10x slower and times out on
# repos that keep rewriting large generated files.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -tags gore2regex -trimpath -ldflags="-s -w" -o /gitguard ./cmd/gitguard

FROM public.ecr.aws/lambda/provided:al2023
# git is only used by the scan role, for clones and `git log -p`.
RUN dnf install -y git-core && dnf clean all
# Lambda's HOME is read-only; git wants a writable one.
ENV HOME=/tmp
COPY --from=build /gitguard /var/task/gitguard
ENTRYPOINT ["/var/task/gitguard"]
