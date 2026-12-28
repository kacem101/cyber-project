FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections \
 && echo "postfix postfix/mailname string mail.acme-lab.test" | debconf-set-selections \
 && apt-get update \
 && apt-get install -y --no-install-recommends postfix ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY configs/postfix/main.cf /etc/postfix/main.cf

# main.cf is mounted/baked at build; Postfix runs in foreground.
CMD ["postfix", "start-fg"]
