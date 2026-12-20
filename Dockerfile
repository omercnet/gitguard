# One image for both Lambda functions; GITGUARD_ROLE picks ingest or scan.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /gitguard ./cmd/gitguard

FROM public.ecr.aws/lambda/provided:al2023
# git is only used by the scan role, for clones and `git log -p`.
RUN dnf install -y git-core && dnf clean all
# Lambda's HOME is read-only; git wants a writable one.
ENV HOME=/tmp
COPY --from=build /gitguard /var/task/gitguard
ENTRYPOINT ["/var/task/gitguard"]
