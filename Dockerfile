# Runtime only. The build context contains the exact binary tested by native.sh.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
LABEL org.opencontainers.image.source="https://github.com/Ekstrem/Chat.Rattle" \
      org.opencontainers.image.title="Messages · Rattle Budget CQRS"
RUN apt-get update && apt-get install -y --no-install-recommends libpq5 libssl3t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0555 messages_api /usr/local/bin/messages_api
USER 65532:65532
ENV MESSAGES_HTTP_PORT=8080 MESSAGES_PG_SOCKET=/run
ENTRYPOINT ["/usr/local/bin/messages_api"]
CMD ["--secure-budget"]
