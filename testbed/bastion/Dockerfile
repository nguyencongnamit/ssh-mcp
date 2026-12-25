# Test bed jump host: OpenSSH that only forwards TCP to the target's port 22.
FROM debian:12-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server socat \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd \
    && rm -f /etc/ssh/ssh_host_* && ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key \
    && useradd --create-home --shell /usr/sbin/nologin ssh-mcp-jump && usermod -p '*' ssh-mcp-jump
COPY authorized_keys /home/ssh-mcp-jump/.ssh/authorized_keys
COPY 10-jump.conf /etc/ssh/sshd_config.d/10-jump.conf
RUN chown -R ssh-mcp-jump /home/ssh-mcp-jump/.ssh && chmod 0700 /home/ssh-mcp-jump/.ssh \
    && chmod 0600 /home/ssh-mcp-jump/.ssh/authorized_keys && sshd -t
# Port 4444 is the test bed's fake "C2": the target's planted implant
# (testbed/target/implant.sh) holds a connection to it, and the runtime
# evidence e2e tests must find that connection. Not part of a real bastion.
CMD ["/bin/sh", "-c", "socat TCP-LISTEN:4444,fork,reuseaddr EXEC:'sleep 86400' & exec /usr/sbin/sshd -D -e"]
